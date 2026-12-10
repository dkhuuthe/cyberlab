use crate::parser::Packet;
use std::{collections::HashMap, net::IpAddr};
type Endpoint = (IpAddr,u16);
#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
struct Key { a:Endpoint,b:Endpoint,protocol:u8 }
#[derive(Default)]
struct Direction { packets:u64, bytes:u64, syn:bool, syn_ack:bool, ack:bool, fin:bool, rst:bool }
struct Flow { key:Key, first:u64,last:u64,forward:Direction,reverse:Direction,initiator:Endpoint }
impl Flow {
 fn state(&self)->&'static str {
  let (a,b)=(&self.forward,&self.reverse);
  if self.key.protocol==17 {"UDP"} else if a.rst||b.rst {"RESET"} else if a.fin&&b.fin {"FIN_BOTH"} else if a.fin||b.fin {"FIN_SEEN"} else if (a.syn&&b.syn_ack&&a.ack)||(b.syn&&a.syn_ack&&b.ack) {"HANDSHAKE_OBSERVED"} else if a.syn_ack||b.syn_ack {"SYN_ACK_SEEN"} else if a.syn||b.syn {"SYN_SEEN"} else {"MIDSTREAM"}
 }
 fn json(&self,reason:&str)->String {
  format!("{{\"protocol\":{},\"a_ip\":\"{}\",\"a_port\":{},\"b_ip\":\"{}\",\"b_port\":{},\"first_source_ip\":\"{}\",\"first_source_port\":{},\"start_ms\":{},\"end_ms\":{},\"duration_ms\":{},\"a_to_b_packets\":{},\"b_to_a_packets\":{},\"a_to_b_ip_bytes\":{},\"b_to_a_ip_bytes\":{},\"tcp_state\":\"{}\",\"reason\":\"{}\"}}",self.key.protocol,self.key.a.0,self.key.a.1,self.key.b.0,self.key.b.1,self.initiator.0,self.initiator.1,self.first,self.last,self.last-self.first,self.forward.packets,self.reverse.packets,self.forward.bytes,self.reverse.bytes,self.state(),reason)
 }
 fn timeout(&self)->u64 {if self.key.protocol==17 {30000} else if matches!(self.state(),"RESET"|"FIN_BOTH") {5000} else {120000}}
}
pub struct Tracker { flows:HashMap<Key,Flow>, capacity:usize }
impl Tracker {
 pub fn new(capacity:usize)->Self {assert!(capacity>0);Self{flows:HashMap::new(),capacity}}
 pub fn expire(&mut self,now:u64)->Vec<String>{
  let mut out=Vec::new(); self.flows.retain(|_,f| {let reason=if now.saturating_sub(f.last)>=f.timeout(){"idle"}else if now.saturating_sub(f.first)>=300000{"active_timeout"}else{return true};out.push(f.json(reason));false});out
 }
 pub fn observe(&mut self,p:&Packet,now:u64)->Vec<String>{
  let src=(p.src,p.src_port);let dst=(p.dst,p.dst_port);let (a,b)=if src<=dst {(src,dst)}else{(dst,src)};let key=Key{a,b,protocol:p.protocol};let mut out=Vec::new();
  if let Some(f)=self.flows.get(&key){if now.saturating_sub(f.last)>=f.timeout()||now.saturating_sub(f.first)>=300000 {let f=self.flows.remove(&key).unwrap();out.push(f.json("timeout"));}}
  if !self.flows.contains_key(&key)&&self.flows.len()>=self.capacity {if let Some(k)=self.flows.iter().min_by_key(|(_,f)|f.last).map(|(k,_)|*k){out.push(self.flows.remove(&k).unwrap().json("capacity"));}}
  let f=self.flows.entry(key).or_insert_with(||Flow{key,first:now,last:now,forward:Direction::default(),reverse:Direction::default(),initiator:src});f.last=now;
  let d=if src==a {&mut f.forward}else{&mut f.reverse};d.packets=d.packets.saturating_add(1);d.bytes=d.bytes.saturating_add(p.ip_bytes as u64);
  if p.protocol==6 {d.syn|=p.flags&0x12==2;d.syn_ack|=p.flags&0x12==0x12;d.ack|=p.flags&0x12==0x10;d.fin|=p.flags&1!=0;d.rst|=p.flags&4!=0;}out
 }
}
#[cfg(test)] mod tests {use super::*;
 fn packet()->Packet{Packet{src:std::net::Ipv4Addr::new(192,168,1,1).into(),dst:std::net::Ipv4Addr::new(192,168,1,2).into(),src_port:50000,dst_port:443,protocol:6,flags:2,ip_bytes:40}}
 #[test] fn bidirectional(){let mut t=Tracker::new(10);let mut p=packet();t.observe(&p,0);std::mem::swap(&mut p.src,&mut p.dst);std::mem::swap(&mut p.src_port,&mut p.dst_port);p.flags=18;t.observe(&p,1);std::mem::swap(&mut p.src,&mut p.dst);std::mem::swap(&mut p.src_port,&mut p.dst_port);p.flags=16;t.observe(&p,2);let f=t.flows.values().next().unwrap();assert_eq!(t.flows.len(),1);assert_eq!(f.forward.bytes,80);assert_eq!(f.reverse.bytes,40);assert_eq!(f.state(),"HANDSHAKE_OBSERVED");}
 #[test] fn idle(){let mut t=Tracker::new(10);let mut p=packet();p.protocol=17;t.observe(&p,0);assert!(t.expire(29999).is_empty());assert_eq!(t.expire(30000).len(),1);assert!(t.flows.is_empty());}
 #[test] fn capacity(){let mut t=Tracker::new(1);let mut p=packet();t.observe(&p,0);p.dst_port=80;assert!(t.observe(&p,1)[0].contains("capacity"));assert_eq!(t.flows.len(),1);}
 #[test] fn active_timeout(){let mut t=Tracker::new(2);let p=packet();for n in 0..5 {t.observe(&p,n*60000);}assert_eq!(t.expire(300000).len(),1);}
 #[test] fn reset(){let mut t=Tracker::new(2);let mut p=packet();p.flags=4;t.observe(&p,0);assert!(t.expire(5000)[0].contains("RESET"));}
}
