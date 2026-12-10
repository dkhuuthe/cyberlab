use std::{io::{Read,BufReader},fs::File,net::{IpAddr,Ipv4Addr,Ipv6Addr},collections::BTreeMap};
use serde_json::{json,Value};
fn be(b:&[u8])->u16{u16::from_be_bytes([b[0],b[1]])}
fn le(b:&[u8])->u32{u32::from_le_bytes(b[..4].try_into().unwrap())}
fn decode(b:&[u8])->Option<(IpAddr,IpAddr,u8,u16,u16,usize,usize)> {
 if b.len()<14{return None} let mut i=14;let mut et=be(&b[12..]);for _ in 0..2{if et!=0x8100&&et!=0x88a8{break}if b.len()<i+4{return None}et=be(&b[i+2..]);i+=4;}
 let (a,z,p,end,declared)=match et{0x800=>{if b.len()<i+20||b[i]>>4!=4{return None}let h=(b[i]&15)as usize*4;let n=be(&b[i+2..])as usize;if h<20||n<h||b.len()<i+h||be(&b[i+6..])&0x3fff!=0{return None}let a=Ipv4Addr::new(b[i+12],b[i+13],b[i+14],b[i+15]);let z=Ipv4Addr::new(b[i+16],b[i+17],b[i+18],b[i+19]);let p=b[i+9];let end=i+n;i+=h;(IpAddr::V4(a),IpAddr::V4(z),p,end.min(b.len()),end)},0x86dd=>{if b.len()<i+40||b[i]>>4!=6{return None}let a=Ipv6Addr::from(<[u8;16]>::try_from(&b[i+8..i+24]).ok()?);let z=Ipv6Addr::from(<[u8;16]>::try_from(&b[i+24..i+40]).ok()?);let p=b[i+6];let end=i+40+be(&b[i+4..])as usize;i+=40;if ![6,17,58].contains(&p){return None}(IpAddr::V6(a),IpAddr::V6(z),p,end.min(b.len()),end)},_=>return None};
 let (s,d,o,e)=match p{6=>{if end<i+20{return None}let h=(b[i+12]>>4)as usize*4;if h<20||end<i+h{return None}(be(&b[i..]),be(&b[i+2..]),i+h,end)},17=>{if end<i+8{return None}let n=be(&b[i+4..])as usize;if n<8||i+n>declared{return None}(be(&b[i..]),be(&b[i+2..]),i+8,end.min(i+n))},1|58=>{if end<i+8{return None}(0,0,i+8,end)},_ =>return None};Some((a,z,p,s,d,o,e))
}
const LIMIT:usize=65536;
#[derive(Default)]struct Direction{base:Option<u32>,syn:bool,data:Vec<u8>,seen:Vec<bool>,conflicts:u64,duplicates:u64,limited:bool,cut:bool}
impl Direction{
 fn add(&mut self,seq:u32,syn:bool,payload:&[u8],cut:bool){
  self.cut|=cut;let seq=seq.wrapping_add(syn as u32);
  if self.base.is_none(){self.base=Some(seq);self.syn=syn;}
  let off=seq.wrapping_sub(self.base.unwrap()) as i32 as i64;
  if off<0{self.limited=true;} if off+payload.len() as i64>LIMIT as i64{self.limited=true;}
  for (i,&v) in payload.iter().enumerate(){let pos=off+i as i64;if pos<0||pos>=LIMIT as i64{continue}let j=pos as usize;if self.data.len()<=j{self.data.resize(j+1,0);self.seen.resize(j+1,false);}if self.seen[j]{if self.data[j]!=v{self.conflicts+=1}else{self.duplicates+=1}}else{self.data[j]=v;self.seen[j]=true;}}
 }
 fn summary(&self,detail:bool)->Value{let n=self.seen.iter().take_while(|&&v|v).count();let b=&self.data[..n];let missing=self.seen.iter().filter(|&&v|!v).count();let mut v=json!({"syn_anchored":self.syn,"contiguous_bytes":n,"observed_bytes":self.seen.len()-missing,"missing_bytes":missing,"duplicate_bytes":self.duplicates,"conflicting_bytes":self.conflicts,"limited":self.limited,"capture_truncated":self.cut,"protocol_candidate":protocol(b)});if detail{v["ascii"]=json!(b.iter().map(|&x|if x==10||x==13||(32..127).contains(&x){x as char}else{'.'}).collect::<String>());v["hex"]=json!(b.iter().map(|x|format!("{x:02x}")).collect::<Vec<_>>().join(" "));}v}
}
fn protocol(b:&[u8])->&'static str{if [b"GET ".as_slice(),b"POST ",b"PUT ",b"HEAD ",b"DELETE ",b"OPTIONS ",b"PATCH ",b"HTTP/1."].iter().any(|p|b.starts_with(p)){"HTTP candidate"}else if b.starts_with(b"SSH-"){"SSH banner"}else if b.len()>=5&&[20,21,22,23].contains(&b[0])&&b[1]==3&&b[2]<=4{"TLS record candidate"}else{"unknown"}}
#[derive(Default)]struct Stream{dirs:[Direction;2],packets:u64,closed:bool,initial_syn:Option<(usize,u32)>,first:u32,last:u32}
type Endpoint=(IpAddr,u16);type Key=(Endpoint,Endpoint);
fn analyze(path:&str,detail:Option<usize>)->Result<Value,Box<dyn std::error::Error>>{
 let f=File::open(path)?;if f.metadata()?.len()>32*1024*1024{return Err("file limit".into())}let mut f=BufReader::new(f);let mut h=[0;24];f.read_exact(&mut h)?;if le(&h)!=0xa1b2c3d4||le(&h[4..])!=0x00040002||le(&h[20..])!=1||!(1..=4096).contains(&le(&h[16..])){return Err("unsupported PCAP".into())}
 let mut keys:BTreeMap<Key,usize>=BTreeMap::new();let mut streams:Vec<(Key,Stream)>=Vec::new();let mut skipped=0u64;let mut records=0u64;
 loop{let mut r=[0;16];if f.read(&mut r[..1])?==0{break}f.read_exact(&mut r[1..])?;let n=le(&r[8..]) as usize;let wire=le(&r[12..]) as usize;if n>le(&h[16..]) as usize||n>wire||le(&r[4..])>=1000000{return Err("invalid record".into())}let mut b=vec![0;n];f.read_exact(&mut b)?;records+=1;
 let Some((a,z,6,s,d,o,e))=decode(&b) else{continue};let mut ip=14;let mut et=be(&b[12..]);while et==0x8100||et==0x88a8{et=be(&b[ip+2..]);ip+=4;}let tcp=if et==0x800{ip+(b[ip]&15)as usize*4}else{ip+40};let seq=u32::from_be_bytes(b[tcp+4..tcp+8].try_into()?);let flags=b[tcp+13];let syn=flags&2!=0;let initial=syn&&flags&16==0;let x=(a,s);let y=(z,d);let (key,dir)=if x<=y{((x,y),0)}else{((y,x),1)};let ts=le(&r);
 let old=keys.get(&key).copied();let fresh=old.map(|i|{let st=&streams[i].1;initial&&(st.initial_syn!=Some((dir,seq))||st.closed)||ts.saturating_sub(st.last)>60}).unwrap_or(true);
 let idx=if fresh{if streams.len()>=256{skipped+=1;continue}let mut st=Stream::default();st.first=ts;if initial{st.initial_syn=Some((dir,seq));}let i=streams.len();streams.push((key,st));keys.insert(key,i);i}else{old.unwrap()};let st=&mut streams[idx].1;st.last=ts;st.packets+=1;st.closed|=flags&4!=0; if syn||e>o{st.dirs[dir].add(seq,syn,&b[o..e],n<wire)}else if n<wire{st.dirs[dir].cut=true;}
 }
 let mut rows=Vec::new();for (i,(key,s)) in streams.iter().enumerate(){if detail.is_some()&&detail!=Some(i+1){continue}rows.push(json!({"id":i+1,"a":format!("{}:{}",key.0.0,key.0.1),"b":format!("{}:{}",key.1.0,key.1.1),"packets":s.packets,"first":s.first,"last":s.last,"a_to_b":s.dirs[0].summary(detail.is_some()),"b_to_a":s.dirs[1].summary(detail.is_some())}));}Ok(json!({"records":records,"stream_count":streams.len(),"skipped_segments":skipped,"rows":rows,"note":"Observed contiguous prefix only; not proof of complete TCP session. Midstream, truncation and conflicting overlap reduce confidence."}))
}
fn main()->Result<(),Box<dyn std::error::Error>>{let a:Vec<_>=std::env::args().skip(1).collect();if a.len()!=2{return Err("rust-stream FILE STREAM_ID (0=list)".into())}let id:usize=a[1].parse()?;if id>256{return Err("invalid id".into())}println!("{}",analyze(&a[0],if id==0{None}else{Some(id)})?);Ok(())}
#[cfg(test)]mod tests{use super::*;#[test]fn reorder(){let mut d=Direction::default();d.add(99,true,b"",false);d.add(104,false,b"ef",false);assert_eq!(d.summary(false)["missing_bytes"],4);d.add(100,false,b"abcd",false);assert_eq!(d.summary(true)["ascii"],"abcdef");d.add(100,false,b"ax",false);assert_eq!(d.conflicts,1);assert_eq!(d.duplicates,1);}#[test]fn wrap(){let mut d=Direction::default();d.add(u32::MAX,true,b"",false);d.add(0,false,b"GET /",false);assert_eq!(d.summary(false)["protocol_candidate"],"HTTP candidate");}#[test]fn cap(){let mut d=Direction::default();d.add(1,true,b"",false);d.add(100000,false,b"x",false);assert!(d.limited);assert!(d.data.is_empty());}}
