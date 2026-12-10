use std::{collections::HashMap,net::IpAddr};
use crate::dns_records::Record;
type Mac=[u8;6];
#[derive(Hash,Eq,PartialEq)]struct Key(Mac,IpAddr,IpAddr,String);
pub struct Cache{entries:HashMap<Key,u64>,seen:HashMap<(Mac,IpAddr,IpAddr,u16,u16,u8,String),u64>}
impl Cache{
 pub fn new()->Self{Self{entries:HashMap::new(),seen:HashMap::new()}}
 pub fn expire(&mut self,now:u64){self.entries.retain(|_,e|*e>now);self.seen.retain(|_,e|*e>now);}
 pub fn learn(&mut self,mac:Mac,client:IpAddr,q:&str,records:&[Record],now:u64){
 let mut chain=HashMap::new();chain.insert(q.to_string(),u32::MAX);for _ in 0..16{let mut changed=false;for r in records.iter().filter(|r|r.kind==5&&r.class==1){if let Some(&ttl)=chain.get(&r.owner){let ttl=ttl.min(r.ttl);if chain.get(&r.data).map_or(true,|&v|ttl<v){chain.insert(r.data.clone(),ttl);changed=true;}}}if !changed{break}}
 for r in records.iter().filter(|r|r.class==1){if let (Some(ip),Some(&ttl))=(r.ip,chain.get(&r.owner)){let ttl=ttl.min(r.ttl).min(86400);let k=Key(mac,client,ip,q.to_string());if ttl==0{self.entries.remove(&k);}else if self.entries.len()<8192||self.entries.contains_key(&k){self.entries.insert(k,now.saturating_add(ttl as u64*1000));}}}
 }
 pub fn observe(&mut self,mac:Mac,p:&crate::parser::Packet,now:u64,wall:u64)->Vec<String>{
 let mut out=Vec::new();for (k,&expiry) in &self.entries{if k.0!=mac||k.1!=p.src||k.2!=p.dst||expiry<=now{continue}let key=(mac,p.src,p.dst,p.src_port,p.dst_port,p.protocol,k.3.clone());if self.seen.get(&key).map_or(false,|&e|e>now)||self.seen.len()>=8192{continue}self.seen.insert(key,expiry.min(now+60000));out.push(format!(r#"{{"type":"DNS_FLOW_CORRELATION","mac":"{}","client_ip":"{}","destination_ip":"{}","source_port":{},"destination_port":{},"protocol":{},"domain":"{}","confidence":"candidate","ttl_remaining_seconds":{},"timestamp":{}}}"#,crate::dns::mac(mac),p.src,p.dst,p.src_port,p.dst_port,p.protocol,k.3,(expiry-now)/1000,wall));}out
 }
}
