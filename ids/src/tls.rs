//! Passive, bounded ClientHello metadata. No TLS decryption.
use std::{collections::{HashMap,BTreeMap},net::IpAddr};
const LIMIT:usize=65536;
#[derive(Hash,Eq,PartialEq,Clone,Copy)]
struct Key(IpAddr,IpAddr,u16,u16,[u8;6]);
struct Stream{base:u32,next:u32,queue:BTreeMap<u32,u8>,records:Vec<u8>,hello:Vec<u8>,last:u64,done:bool}
#[derive(Debug)]
struct Hello{version:u16,sni:Option<String>,alpn:Vec<String>,ciphers:Vec<u16>,extensions:Vec<u16>,versions:Vec<u16>,ech:bool}
fn take<'a>(b:&mut &'a [u8],n:usize)->Option<&'a [u8]>{let v=b.get(..n)?;*b=&b[n..];Some(v)}
fn u16v(b:&mut &[u8])->Option<u16>{Some(u16::from_be_bytes(take(b,2)?.try_into().ok()?))}
fn vec8<'a>(b:&mut &'a [u8])->Option<&'a [u8]>{let n=take(b,1)?[0] as usize;take(b,n)}
fn vec16<'a>(b:&mut &'a [u8])->Option<&'a [u8]>{let n=u16v(b)? as usize;take(b,n)}
fn words(b:&[u8])->Option<Vec<u16>>{if b.len()%2!=0{return None}Some(b.chunks_exact(2).map(|x|u16::from_be_bytes([x[0],x[1]])).collect())}
fn parse(mut b:&[u8])->Option<Hello>{
 let version=u16v(&mut b)?;take(&mut b,32)?;vec8(&mut b)?;let ciphers=words(vec16(&mut b)?)?;if ciphers.is_empty(){return None}vec8(&mut b)?;
 let mut h=Hello{version,sni:None,alpn:vec![],ciphers,extensions:vec![],versions:vec![],ech:false};if b.is_empty(){return Some(h)}let mut e=vec16(&mut b)?;if !b.is_empty(){return None}
 while !e.is_empty(){let t=u16v(&mut e)?;let mut v=vec16(&mut e)?;if h.extensions.contains(&t)||h.extensions.len()>=256{return None}h.extensions.push(t);match t{
 0=>{let mut names=vec16(&mut v)?;if !v.is_empty(){return None}while !names.is_empty(){let kind=take(&mut names,1)?[0];let name=vec16(&mut names)?;if kind==0{if h.sni.is_some()||name.is_empty()||name.len()>253||!name.iter().all(|c|c.is_ascii_alphanumeric()||*c==b'.'||*c==b'-'){return None}h.sni=Some(std::str::from_utf8(name).ok()?.to_ascii_lowercase());}}},
 16=>{let mut a=vec16(&mut v)?;if !v.is_empty(){return None}while !a.is_empty(){let p=vec8(&mut a)?;if p.is_empty()||h.alpn.len()>=64{return None}h.alpn.push(p.iter().map(|x|format!("{:02x}",x)).collect::<Vec<_>>().join(""));}},
 43=>{h.versions=words(vec8(&mut v)?)?;if !v.is_empty(){return None}},0xfe0d=>h.ech=true,_=>{}
 }}Some(h)
}
fn resolver(ip:IpAddr,sni:Option<&str>)->bool{matches!(ip.to_string().as_str(),"1.1.1.1"|"1.0.0.1"|"8.8.8.8"|"8.8.4.4"|"9.9.9.9"|"149.112.112.112"|"2606:4700:4700::1111"|"2001:4860:4860::8888")||matches!(sni,Some("dns.google"|"cloudflare-dns.com"|"dns.quad9.net"|"mozilla.cloudflare-dns.com"))}
impl Stream{
 fn feed(&mut self,seq:u32,data:&[u8],records:&mut u64)->Option<Hello>{if self.done||data.is_empty(){return None}let d=seq.wrapping_sub(self.base).wrapping_sub(self.next) as i32 as i64;if d+data.len() as i64>LIMIT as i64{self.done=true;return None}for(i,&b)in data.iter().enumerate(){let off=d+i as i64;if off<0{continue}let pos=self.next.wrapping_add(off as u32);if let Some(old)=self.queue.insert(pos,b){if old!=b{self.done=true;return None}}}while let Some(b)=self.queue.remove(&self.next){self.records.push(b);self.next=self.next.wrapping_add(1);if self.records.len()+self.hello.len()>LIMIT{self.done=true;return None}}
 while self.records.len()>=5{let n=u16::from_be_bytes([self.records[3],self.records[4]])as usize;if self.records[0]!=22||self.records[1]!=3||n==0||n>16384{self.done=true;return None}if self.records.len()<5+n{break}*records+=1;self.hello.extend_from_slice(&self.records[5..5+n]);self.records.drain(..5+n);if self.hello.len()>=4{let n=((self.hello[1]as usize)<<16)|((self.hello[2]as usize)<<8)|self.hello[3]as usize;if self.hello[0]!=1||n>LIMIT-4{self.done=true;return None}if self.hello.len()>=4+n{self.done=true;return parse(&self.hello[4..4+n])}}}None
 }
}
#[derive(Default)]
struct Stats{segments:u64,syn:u64,created:u64,missing:u64,capacity:u64,bytes:u64,records:u64,hello:u64,errors:u64,written:u64}
pub struct Engine{stats:Stats,streams:HashMap<Key,Stream>,udp:HashMap<Key,u64>}
impl Engine{
 pub fn new()->Self{Self{stats:Stats::default(),streams:HashMap::new(),udp:HashMap::new()}}
 pub fn written(&mut self){self.stats.written+=1;}
 pub fn snapshot(&self,wall:u64)->String{let s=&self.stats;format!("{{\"type\":\"TLS_STATS\",\"timestamp\":{},\"tcp_segments_received\":{},\"syn_received\":{},\"tls_streams_created\":{},\"missing_stream\":{},\"capacity_rejected\":{},\"tls_payload_bytes\":{},\"tls_records_parsed\":{},\"client_hello_parsed\":{},\"tls_parse_errors\":{},\"tls_events_written\":{},\"tracked_streams\":{}}}",wall,s.segments,s.syn,s.created,s.missing,s.capacity,s.bytes,s.records,s.hello,s.errors,s.written,self.streams.len())}
 pub fn expire(&mut self,now:u64){self.streams.retain(|_,s|now.saturating_sub(s.last)<60000);self.udp.retain(|_,t|now.saturating_sub(*t)<60000);}
 pub fn observe(&mut self,f:&[u8],gateway:[u8;6],ip:u32,mask:u32,now:u64,wall:u64)->Option<String>{let p=crate::parser::parse(f)?;let mac:[u8;6]=f.get(6..12)?.try_into().ok()?;if mac==gateway||mac==[0;6]||mac[0]&1!=0||!crate::scope::local_ip(p.src,ip,mask)||!matches!(p.dst_port,443|853){return None}let k=Key(p.src,p.dst,p.src_port,p.dst_port,mac);let t=crate::parser::payload(f)?;let m=mac.iter().map(|b|format!("{:02x}",b)).collect::<Vec<_>>().join(":");let prefix=format!("\"mac\":\"{}\",\"client_ip\":\"{}\",\"destination_ip\":\"{}\",\"source_port\":{},\"destination_port\":{},\"timestamp\":{}",m,p.src,p.dst,p.src_port,p.dst_port,wall);
 if p.protocol==17{let n=u16::from_be_bytes([t[4],t[5]])as usize;let q=t.get(8..n)?;let version=quic(q)?;if self.udp.contains_key(&k)||self.udp.len()>=2048{return None}self.udp.insert(k,now);let kind=if p.dst_port==853{"POSSIBLE_DOQ"}else if resolver(p.dst,None){"POSSIBLE_DOH3"}else{"QUIC_LONG_HEADER"};return Some(format!("{{{},\"type\":\"{}\",\"quic_version\":{},\"confidence\":\"heuristic\"}}",prefix,kind,version))}
 if p.protocol!=6{return None}self.stats.segments+=1;if p.flags&4!=0{self.streams.remove(&k);return None}let seq=u32::from_be_bytes(t[4..8].try_into().ok()?);let syn=p.flags&2!=0;if syn&&p.flags&16==0{self.stats.syn+=1;let base=seq.wrapping_add(1);if self.streams.get(&k).map(|s|s.base!=base).unwrap_or(true){if self.streams.len()>=64&&!self.streams.contains_key(&k){self.stats.capacity+=1;return None}self.stats.created+=1;self.streams.insert(k,Stream{base,next:0,queue:BTreeMap::new(),records:vec![],hello:vec![],last:now,done:false});}}
 let Some(s)=self.streams.get_mut(&k) else {self.stats.missing+=1;return None};s.last=now;let data=&t[(t[12]>>4)as usize*4..];let was_done=s.done;if !was_done{self.stats.bytes+=data.len() as u64;}let h=s.feed(seq.wrapping_add(syn as u32),data,&mut self.stats.records);if !was_done&&s.done&&h.is_none(){self.stats.errors+=1;}if s.done{s.queue.clear();s.records=vec![];s.hello=vec![]}if p.flags&1!=0{self.streams.remove(&k);}let h=h?;self.stats.hello+=1;let kind=if p.dst_port==853{"POSSIBLE_DOT"}else if resolver(p.dst,h.sni.as_deref()){"POSSIBLE_DOH"}else{"TLS_CLIENT_HELLO"};let sni=h.sni.map(|s|format!("\"{}\"",s)).unwrap_or("null".into());Some(format!("{{{},\"type\":\"{}\",\"sni\":{},\"legacy_version\":{},\"offered_versions\":{:?},\"cipher_suites\":{:?},\"extensions\":{:?},\"alpn_hex\":{:?},\"ech_extension\":{},\"confidence\":\"heuristic\"}}",prefix,kind,sni,h.version,h.versions,h.ciphers,h.extensions,h.alpn,h.ech))
 }
}
fn quic(q:&[u8])->Option<u32>{if q.len()<7||q[0]&0xc0!=0xc0{return None}let v=u32::from_be_bytes(q[1..5].try_into().ok()?);if v==0{return None}let d=q[5]as usize;if d>20{return None}let s=*q.get(6+d)? as usize;if s>20||q.len()<7+d+s{return None}Some(v)}
#[cfg(test)]mod tests{use super::*;#[test]fn truncated(){for n in 0..34{assert!(parse(&vec![0;n]).is_none());}}#[test]fn minimal(){let mut b=vec![3,3];b.extend([0;32]);b.extend([0,0,2,0x13,1,1,0]);assert_eq!(parse(&b).unwrap().ciphers,vec![0x1301]);}#[test]fn quic_header(){assert_eq!(quic(&[0xc0,0,0,0,1,0,0]),Some(1));assert!(quic(&[0xc0,0,0,0,1,21,0]).is_none());}}
