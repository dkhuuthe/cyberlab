//! Linux packet ring. One consumer, no references escape the owned block.
use std::{ffi::CString,io,mem,ptr, sync::atomic::{AtomicU32,Ordering},time::Instant};
use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
const BLOCK:usize=256*1024;
const COUNT:usize=16;
const LEN:usize=BLOCK*COUNT;
const SOL:i32=263;
const VERSION:i32=10;
const RX_RING:i32=5;
const STATISTICS:i32=6;
fn invalid()->io::Error {io::Error::new(io::ErrorKind::InvalidData,"invalid TPACKET_V3 block")}
fn word(b:&[u8],o:usize)->Option<usize>{Some(u32::from_ne_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?) as usize)}
fn half(b:&[u8],o:usize)->Option<usize>{Some(u16::from_ne_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?) as usize)}
fn packet(b:&[u8],off:usize,remaining:usize)->Option<(usize,usize,usize,bool)> {
 if off<48 || off.checked_add(48)?>b.len(){return None;}
 let next=word(b,off)?; let snap=word(b,off+12)?; let wire=word(b,off+16)?; let mac=half(b,off+24)?;
 let begin=off.checked_add(mac)?; let end=begin.checked_add(snap)?;
 if mac<48 || snap>wire || end>b.len(){return None;}
 if remaining>1 && (next<48 || next<mac.checked_add(snap)? || off.checked_add(next)?.checked_add(48)?>b.len()){return None;}
 Some((begin,end,next,snap<wire))
}
struct Ring {fd:OwnedFd,base:*mut u8,index:usize,owned:bool,offset:usize,left:usize,limit:usize}
impl Ring {
 fn open(name:&str)->io::Result<Self>{
  let name=CString::new(name).map_err(|_|io::ErrorKind::InvalidInput)?;
  unsafe {
   let idx=libc::if_nametoindex(name.as_ptr()); if idx==0{return Err(io::Error::last_os_error());}
   // Protocol zero prevents capture on unrelated interfaces before bind.
   let raw=libc::socket(libc::AF_PACKET,libc::SOCK_RAW|libc::SOCK_CLOEXEC,0);
   if raw<0{return Err(io::Error::last_os_error());} let fd=OwnedFd::from_raw_fd(raw);
   let version:i32=2;
   if libc::setsockopt(raw,SOL,VERSION,(&version as *const i32).cast(),4)<0{return Err(io::Error::last_os_error());}
   let req:[u32;7]=[BLOCK as u32,COUNT as u32,2048,(LEN/2048) as u32,64,0,0];
   if libc::setsockopt(raw,SOL,RX_RING,req.as_ptr().cast(),mem::size_of_val(&req) as libc::socklen_t)<0{return Err(io::Error::last_os_error());}
   let p=libc::mmap(ptr::null_mut(),LEN,libc::PROT_READ|libc::PROT_WRITE,libc::MAP_SHARED,raw,0);
   if p==libc::MAP_FAILED{return Err(io::Error::last_os_error());}
   let ring=Self{fd,base:p.cast(),index:0,owned:false,offset:0,left:0,limit:0};
   let mut addr:libc::sockaddr_ll=mem::zeroed();addr.sll_family=libc::AF_PACKET as u16;addr.sll_protocol=3u16.to_be();addr.sll_ifindex=idx as i32;
   if libc::bind(raw,(&addr as *const libc::sockaddr_ll).cast(),mem::size_of_val(&addr) as libc::socklen_t)<0{return Err(io::Error::last_os_error());}
   Ok(ring)
  }
 }
 fn block(&self)->*mut u8{unsafe{self.base.add(self.index*BLOCK)}}
 fn status(&self)->&AtomicU32{unsafe{&*self.block().add(8).cast::<AtomicU32>()}}
 fn release(&mut self){if self.owned{self.status().store(0,Ordering::Release);self.owned=false;self.index=(self.index+1)%COUNT;}}
 fn recv(&mut self,buf:&mut[u8],stats:&mut Stats)->io::Result<usize>{
  loop {
   if !self.owned {
    if self.status().load(Ordering::Acquire)&1==0 {
     let mut p=libc::pollfd{fd:self.fd.as_raw_fd(),events:libc::POLLIN,revents:0};
     let n=unsafe{libc::poll(&mut p,1,1000)};
     if n<0{return Err(io::Error::last_os_error());}
     if p.revents&(libc::POLLERR|libc::POLLHUP|libc::POLLNVAL)!=0{return Err(io::Error::other("packet socket poll error"));}
     if n==0 || self.status().load(Ordering::Acquire)&1==0{return Err(io::ErrorKind::WouldBlock.into());}
    }
    self.owned=true;stats.blocks+=1;
    let b=unsafe{std::slice::from_raw_parts(self.block(),BLOCK)};
    self.left=word(b,12).unwrap();self.offset=word(b,16).unwrap();self.limit=word(b,20).unwrap();
    if word(b,0)!=Some(2)||self.limit<48||self.limit>BLOCK||self.left>BLOCK/48 {self.release();return Err(invalid());}
   }
   if self.left==0{self.release();continue;}
   let b=unsafe{std::slice::from_raw_parts(self.block(),self.limit)};
   let Some((begin,end,next,truncated))=packet(b,self.offset,self.left) else {self.release();return Err(invalid());};
   let n=end-begin;
   let skip=truncated||n>buf.len();
   if !skip{buf[..n].copy_from_slice(&b[begin..end]);}
   self.left-=1; if self.left==0{self.release();}else{self.offset+=next;}
   if skip{stats.truncated+=1;return Err(io::ErrorKind::WouldBlock.into());}
   return Ok(n);
  }
 }
}
impl Drop for Ring{fn drop(&mut self){self.release();unsafe{libc::munmap(self.base.cast(),LEN);}}}
#[derive(Default)] struct Stats{packets:u64,bytes:u64,blocks:u64,truncated:u64,kernel_packets:u64,drops:u64,freezes:u64}
enum Backend{Ring(Ring),Legacy(crate::legacy_capture::Capture)}
pub struct Capture{backend:Backend,stats:Stats,last:Instant,prev_packets:u64,prev_bytes:u64,prev_cpu:f64}
fn cpu()->f64{unsafe{let mut t:libc::timespec=mem::zeroed();if libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID,&mut t)==0{t.tv_sec as f64+t.tv_nsec as f64/1e9}else{0.0}}}
impl Capture{
 pub fn open(name:&str)->io::Result<Self>{let backend=match std::env::var("IDS_CAPTURE").as_deref(){Ok("recv")=>Backend::Legacy(crate::legacy_capture::Capture::open(name)?),Ok("ring")|Err(std::env::VarError::NotPresent)=>Backend::Ring(Ring::open(name)?),_=>return Err(io::Error::new(io::ErrorKind::InvalidInput,"IDS_CAPTURE must be ring or recv"))};Ok(Self{backend,stats:Stats::default(),last:Instant::now(),prev_packets:0,prev_bytes:0,prev_cpu:cpu()})}
 pub fn recv(&mut self,buf:&mut[u8])->io::Result<usize>{let n=match &mut self.backend{Backend::Ring(r)=>r.recv(buf,&mut self.stats),Backend::Legacy(r)=>r.recv(buf)}?;self.stats.packets+=1;self.stats.bytes+=n as u64;Ok(n)}
 pub fn snapshot(&mut self,wall:u64)->String{
  let (fd,mode)=match &self.backend{Backend::Ring(r)=>(r.fd.as_raw_fd(),"ring"),Backend::Legacy(r)=>(r.fd(),"recv")};
  let mut v=[0u32;3];let mut len=12 as libc::socklen_t;
  let ok=unsafe{libc::getsockopt(fd,SOL,STATISTICS,v.as_mut_ptr().cast(),&mut len)}==0 && len>=8;
  if ok{self.stats.kernel_packets+=v[0] as u64;self.stats.drops+=v[1] as u64;if len>=12{self.stats.freezes+=v[2] as u64;}}
  let dt=self.last.elapsed().as_secs_f64().max(0.001);self.last=Instant::now();let c=cpu();let s=&self.stats;
  let pps=(s.packets-self.prev_packets) as f64/dt;let mbps=(s.bytes-self.prev_bytes) as f64*8.0/dt/1e6;let cp=(c-self.prev_cpu).max(0.0)/dt*100.0;
  self.prev_packets=s.packets;self.prev_bytes=s.bytes;self.prev_cpu=c;
  let rss=std::fs::read_to_string("/proc/self/status").ok().and_then(|x|x.lines().find(|l|l.starts_with("VmRSS:")).and_then(|l|l.split_whitespace().nth(1)?.parse::<u64>().ok()));
  format!("{{\"type\":\"CAPTURE_STATS\",\"timestamp\":{},\"backend\":\"{}\",\"packets\":{},\"bytes\":{},\"blocks\":{},\"truncated_skipped\":{},\"kernel_stats_ok\":{},\"kernel_packets\":{},\"kernel_drops\":{},\"freeze_count\":{},\"interval_seconds\":{:.3},\"pps\":{:.2},\"mbps\":{:.3},\"cpu_percent\":{:.2},\"rss_kib\":{}}}",wall,mode,s.packets,s.bytes,s.blocks,s.truncated,ok,s.kernel_packets,s.drops,s.freezes,dt,pps,mbps,cp,rss.map(|n|n.to_string()).unwrap_or_else(||"null".into()))
 }
}
#[cfg(test)] mod tests{use super::*;#[test]fn bounds(){let mut b=[0u8;256];let o=48;b[o+12..o+16].copy_from_slice(&60u32.to_ne_bytes());b[o+16..o+20].copy_from_slice(&60u32.to_ne_bytes());b[o+24..o+26].copy_from_slice(&80u16.to_ne_bytes());assert_eq!(packet(&b,o,1),Some((128,188,0,false)));assert!(packet(&b[..187],o,1).is_none());assert!(packet(&b,o,2).is_none());b[o+16..o+20].copy_from_slice(&61u32.to_ne_bytes());assert!(packet(&b,o,1).unwrap().3);}}
