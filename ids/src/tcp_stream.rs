//! Bounded, SYN-anchored, directional TCP reassembly for passive DNS.
use std::collections::{HashMap,BTreeMap};
use std::net::IpAddr;
const LIMIT:usize=131072;
const STREAMS:usize=128;
#[derive(Clone,Copy,Hash,Eq,PartialEq)]
pub struct Key {pub src:IpAddr,pub dst:IpAddr,pub sport:u16,pub dport:u16,pub mac:[u8;6]}
struct Stream {base:u32,next:u32,queued:BTreeMap<u32,u8>,buf:Vec<u8>,last:u64,dead:bool,generation:u64}
impl Stream {
 fn new(seq:u32,now:u64,generation:u64)->Self{Self{base:seq,next:0,queued:BTreeMap::new(),buf:Vec::new(),last:now,dead:false,generation}}
 fn feed(&mut self,seq:u32,data:&[u8])->Vec<Vec<u8>>{
  if self.dead{return vec![];}
  let offset=seq.wrapping_sub(self.base); let delta=offset.wrapping_sub(self.next) as i32;
  if delta as i64 + data.len() as i64 > LIMIT as i64 {self.dead=true;self.queued.clear();self.buf.clear();return vec![];}
  for (i,&b) in data.iter().enumerate(){let d=delta as i64+i as i64;if d<0{continue;}let pos=self.next.wrapping_add(d as u32);if let Some(old)=self.queued.insert(pos,b){if old!=b{self.dead=true;break;}}}
  if self.dead||self.queued.len()>LIMIT {self.dead=true;self.queued.clear();self.buf.clear();return vec![];}
  while let Some(b)=self.queued.remove(&self.next){self.buf.push(b);self.next=self.next.wrapping_add(1);}
  let mut out=Vec::new();let mut pos=0;
  while self.buf.len()-pos>=2 {let n=u16::from_be_bytes([self.buf[pos],self.buf[pos+1]]) as usize;if n<12{self.dead=true;self.buf.clear();self.queued.clear();return vec![];}if self.buf.len()-pos<2+n{break;}out.push(self.buf[pos+2..pos+2+n].to_vec());pos+=2+n;}
  self.buf.drain(..pos);out
 }
}
pub struct Engine{streams:HashMap<Key,Stream>,serial:u64}
impl Engine{
 pub fn new()->Self{Self{streams:HashMap::new(),serial:0}}
 pub fn expire(&mut self,now:u64){self.streams.retain(|_,s|now.saturating_sub(s.last)<=60000);}
 pub fn observe(&mut self,f:&[u8],now:u64)->Vec<(Key,u64,Vec<u8>)>{
  let p=match crate::parser::parse(f){Some(p) if p.protocol==6&&(p.src_port==53||p.dst_port==53)=>p,_=>return vec![]};
  let t=crate::parser::payload(f).unwrap();let seq=u32::from_be_bytes(t[4..8].try_into().unwrap());let syn=p.flags&2!=0;let ack=p.flags&16!=0;
  let mac=if p.dst_port==53{f[6..12].try_into().unwrap()}else{f[..6].try_into().unwrap()};
  let k=Key{src:p.src,dst:p.dst,sport:p.src_port,dport:p.dst_port,mac};let reverse=Key{src:k.dst,dst:k.src,sport:k.dport,dport:k.sport,mac};
  if p.flags&4!=0{self.streams.remove(&k);self.streams.remove(&reverse);return vec![];}
  if syn {let base=seq.wrapping_add(1);let same=self.streams.get(&k).map(|s|s.base==base).unwrap_or(false);if !same{if !ack{self.streams.remove(&reverse);}let generation=if ack{match self.streams.get(&reverse){Some(s)=>s.generation,None=>return vec![]}}else{self.serial=self.serial.wrapping_add(1);self.serial};if !self.streams.contains_key(&k)&&self.streams.len()>=STREAMS{return vec![];}self.streams.insert(k,Stream::new(base,now,generation));}}
  let s=match self.streams.get_mut(&k){Some(s)=>s,None=>return vec![]};s.last=now;let generation=s.generation;let data=&t[(t[12]>>4)as usize*4..];let out=s.feed(seq.wrapping_add(syn as u32),data).into_iter().map(|b|(k,generation,b)).collect();if p.flags&1!=0{self.streams.remove(&k);}out
 }
}
#[cfg(test)]mod tests{use super::*;
 fn frame()->Vec<u8>{let mut b=vec![0,12];b.extend([7;12]);b}
 #[test]fn split_reorder(){let b=frame();let mut s=Stream::new(100,0,1);assert!(s.feed(105,&b[5..]).is_empty());assert_eq!(s.feed(100,&b[..5]),vec![vec![7;12]]);assert!(s.feed(100,&b).is_empty());}
 #[test]fn multiple_wrap(){let mut s=Stream::new(u32::MAX,0,1);let b=frame();assert!(s.feed(u32::MAX,&b[..2]).is_empty());let mut rest=b[2..].to_vec();rest.extend(b);assert_eq!(s.feed(1,&rest).len(),2);}
 #[test]fn conflict(){let mut s=Stream::new(0,0,1);s.feed(3,&[1]);s.feed(3,&[2]);assert!(s.dead);}
 #[test]fn limit(){let mut s=Stream::new(0,0,1);s.feed(200000,&[1]);assert!(s.dead);}
}
