//! Passive UDP DNS telemetry. No packet transmission.
use std::{collections::{HashMap,HashSet},net::IpAddr};
type Mac=[u8;6];
pub(crate) fn be(b:&[u8])->u16{u16::from_be_bytes([b[0],b[1]])}
pub(crate) fn mac(m:Mac)->String{m.iter().map(|b|format!("{:02x}",b)).collect::<Vec<_>>().join(":")}
// Encode arbitrary label bytes safely and unambiguously for JSON and matching.
pub(crate) fn label(b:&[u8])->String{b.iter().map(|&x|if x.is_ascii_alphanumeric()||x==b'-'||x==b'_'{(x.to_ascii_lowercase() as char).to_string()}else{format!("%{:02x}",x)}).collect::<Vec<_>>().join("")}
pub(crate) fn name(b:&[u8],start:usize)->Option<(Vec<Vec<u8>>,usize)>{
 let mut pos=start;let mut end=None;let mut labels=Vec::new();let mut visited=HashSet::new();let mut size=1;
 loop{if !visited.insert(pos)||visited.len()>128{return None;}let n=*b.get(pos)?;
 if n&0xc0==0xc0{let target=(((n&63)as usize)<<8)|*b.get(pos+1)? as usize;if target>=pos||target<12{return None;}if end.is_none(){end=Some(pos+2);}pos=target;continue;}
 if n&0xc0!=0{return None;}pos+=1;if n==0{return Some((labels,end.unwrap_or(pos)));}size+=n as usize+1;if size>255{return None;}labels.push(b.get(pos..pos+n as usize)?.to_vec());pos+=n as usize;
 }
}
#[derive(Debug)]struct Message{id:u16,response:bool,rcode:u8,tc:bool,qtype:u16,qclass:u16,domain:String,longest:usize,entropy:f64}
fn entropy(b:&[u8])->f64{if b.is_empty(){return 0.0;}let mut counts=[0u32;256];for &x in b{counts[x.to_ascii_lowercase() as usize]+=1;}counts.iter().filter(|&&n|n>0).map(|&n|{let p=n as f64/b.len() as f64;-p*p.log2()}).sum()}
fn parse(b:&[u8])->Option<Message>{if b.len()<12||be(&b[4..6])!=1{return None;}let flags=be(&b[2..4]);if flags&0x7800!=0{return None;}let (labels,end)=name(b,12)?;let q=b.get(end..end+4)?;let domain=labels.iter().map(|v|label(v)).collect::<Vec<_>>().join(".");let longest=labels.iter().map(Vec::len).max().unwrap_or(0);let entropy=labels.iter().filter(|v|v.len()>=20).map(|v|entropy(v)).fold(0.0,f64::max);Some(Message{id:be(b),response:flags&0x8000!=0,rcode:(flags&15)as u8,tc:flags&0x200!=0,qtype:be(q),qclass:be(&q[2..]),domain,longest,entropy})}
#[derive(Hash,Eq,PartialEq)]struct Key{transport:u8,generation:u64,mac:Mac,client:IpAddr,server:IpAddr,port:u16,id:u16,domain:String,qtype:u16,qclass:u16}
#[derive(Default)]struct Stats{queries:u64,responses:u64,nxdomain:u64,unmatched:u64,high_entropy:u64,long_labels:u64,txt:u64,window:u64,wq:u64,wr:u64,wn:u64,wh:u64,wl:u64,wt:u64,domains:HashSet<String>,alerted:u8}
pub struct Engine{gateway:Mac,net:u32,mask:u32,pending:HashMap<Key,u64>,stats:HashMap<Mac,Stats>,last_sweep:u64,pub cache:crate::correlation::Cache,pub answers:Vec<String>}
impl Engine{
 pub fn new(gateway:Mac,net:u32,mask:u32)->Self{Self{gateway,net,mask,pending:HashMap::new(),stats:HashMap::new(),last_sweep:0,cache:crate::correlation::Cache::new(),answers:Vec::new()}}
 pub fn observe(&mut self,f:&[u8],now:u64,wall:u64)->(Option<String>,Vec<String>){
 let empty=||(None,Vec::new());let p=match crate::parser::parse(f){Some(p) if p.protocol==17=>p,_=>return empty()};
 if p.src_port!=53&&p.dst_port!=53{return empty();}let u=crate::parser::payload(f).unwrap();let len=be(&u[4..6])as usize;let m=match parse(&u[8..len]){Some(m)=>m,None=>return empty()};
 let (client,server,port,addr):(IpAddr,IpAddr,u16,Mac)=if !m.response&&p.dst_port==53{(p.src,p.dst,p.src_port,f[6..12].try_into().unwrap())}else if m.response&&p.src_port==53{(p.dst,p.src,p.dst_port,f[..6].try_into().unwrap())}else{return empty()};
 self.message(m,client,server,port,addr,17,0,now,wall,&u[8..len])
 }
 pub fn tcp(&mut self,k:crate::tcp_stream::Key,generation:u64,b:&[u8],now:u64,wall:u64)->(Option<String>,Vec<String>){
 let m=match parse(b){Some(m)=>m,None=>return (None,vec![])};
 let (client,server,port)=if !m.response&&k.dport==53{(k.src,k.dst,k.sport)}else if m.response&&k.sport==53{(k.dst,k.src,k.dport)}else{return (None,vec![])};
 self.message(m,client,server,port,k.mac,6,generation,now,wall,b)
 }
 fn message(&mut self,m:Message,client:IpAddr,server:IpAddr,port:u16,addr:Mac,transport:u8,generation:u64,now:u64,wall:u64,raw:&[u8])->(Option<String>,Vec<String>){
 let empty=||(None,Vec::new());
 if !crate::scope::local_ip(client,self.net,self.mask)||client.is_unspecified()||addr==self.gateway||addr==[0;6]||addr[0]&1!=0{return empty();}
 if now.saturating_sub(self.last_sweep)>=1000{self.pending.retain(|_,t|now.saturating_sub(*t)<=15000);self.last_sweep=now;}
 if !self.stats.contains_key(&addr)&&self.stats.len()>=1024{return empty();}
 let key=Key{transport,generation,mac:addr,client,server,port,id:m.id,domain:m.domain.clone(),qtype:m.qtype,qclass:m.qclass};
 let matched=if m.response{self.pending.remove(&key).map(|t|now.saturating_sub(t)<=15000).unwrap_or(false)}else{if self.pending.len()<4096{self.pending.entry(key).or_insert(now);}false};
 if m.response && matched && !m.tc && m.rcode==0 && m.qclass==1 {if let Some(records)=crate::dns_records::decode(raw){self.cache.learn(addr,client,&m.domain,&records,now);for r in records{self.answers.push(format!(r#"{{"type":"DNS_ANSWER","mac":"{}","client_ip":"{}","domain":"{}","owner":"{}","rrtype":{},"class":{},"ttl":{},"data":"{}","timestamp":{}}}"#,mac(addr),client,m.domain,r.owner,r.kind,r.class,r.ttl,r.data,wall));}}}
 let s=self.stats.entry(addr).or_default();let window=now/60000;if s.window!=window{s.window=window;s.wq=0;s.wr=0;s.wn=0;s.wh=0;s.wl=0;s.wt=0;s.domains.clear();s.alerted=0;}
 if m.response{if matched{s.responses+=1;s.wr+=1;if m.rcode==3&&!m.tc{s.nxdomain+=1;s.wn+=1;}}else{s.unmatched+=1;}}else{s.queries+=1;s.wq+=1;if s.domains.len()<256{s.domains.insert(m.domain.clone());}if m.entropy>=3.5{s.high_entropy+=1;s.wh+=1;}if m.longest>=45{s.long_labels+=1;s.wl+=1;}if m.qtype==16{s.txt+=1;s.wt+=1;}}
 let mut alerts=Vec::new();for (bit,kind,trigger) in [(1,"DNS_NXDOMAIN_BURST",s.wr>=20&&s.wn>=15&&s.wn*2>=s.wr),(2,"DNS_DGA_HEURISTIC",s.wh>=15&&s.domains.len()>=20),(4,"DNS_TUNNEL_HEURISTIC",s.wl>=15&&s.wh>=10&&s.domains.len()>=20),(8,"DNS_QUERY_BURST",s.wq>=300)]{if trigger&&s.alerted&bit==0{s.alerted|=bit;alerts.push(format!(r#"{{"type":"{}","mac":"{}","client_ip":"{}","window_seconds":60,"queries":{},"matched_responses":{},"nxdomain":{},"high_entropy":{},"long_labels":{},"unique_domains_capped":{},"timestamp":{}}}"#,kind,mac(addr),client,s.wq,s.wr,s.wn,s.wh,s.wl,s.domains.len(),wall));}}
 let event=format!(r#"{{"type":"DNS","transport":"{}","mac":"{}","client_ip":"{}","server_ip":"{}","id":{},"response":{},"matched":{},"domain":"{}","qtype":{},"qclass":{},"rcode":{},"truncated":{},"longest_label":{},"entropy":{:.3},"timestamp":{}}}"#,if transport==6{"TCP"}else{"UDP"},mac(addr),client,server,m.id,m.response,matched,m.domain,m.qtype,m.qclass,if m.response{m.rcode.to_string()}else{"null".into()},m.tc,m.longest,m.entropy,wall);(Some(event),alerts)
 }
 pub fn snapshots(&self,wall:u64)->Vec<String>{self.stats.iter().map(|(&m,s)|format!(r#"{{"mac":"{}","queries":{},"matched_responses":{},"nxdomain":{},"unmatched_responses":{},"high_entropy_queries":{},"long_label_queries":{},"txt_queries":{},"snapshot_timestamp":{}}}"#,mac(m),s.queries,s.responses,s.nxdomain,s.unmatched,s.high_entropy,s.long_labels,s.txt,wall)).collect()}
}
#[cfg(test)]mod tests{use super::*;
 fn query()->Vec<u8>{vec![0,1,1,0,0,1,0,0,0,0,0,0,7,b'e',b'x',b'a',b'm',b'p',b'l',b'e',3,b'c',b'o',b'm',0,0,1,0,1]}
 #[test]fn basic(){let m=parse(&query()).unwrap();assert_eq!(m.domain,"example.com");assert!(!m.response);}
 #[test]fn truncated(){let b=query();for n in 0..b.len(){assert!(parse(&b[..n]).is_none());}}
 #[test]fn pointer_loop(){let mut b=query();b[12]=0xc0;b[13]=12;assert!(parse(&b).is_none());}
 #[test]fn compression(){let mut b=query();let pos=b.len();b.extend([0xc0,12]);assert_eq!(name(&b,pos).unwrap().0.len(),2);}
 #[test]fn entropy_bounds(){assert_eq!(entropy(b"aaaa"),0.0);assert_eq!(entropy(b"abcd"),2.0);}
 #[test]fn nxdomain(){let mut b=query();b[2]=0x81;b[3]=0x83;let m=parse(&b).unwrap();assert!(m.response);assert_eq!(m.rcode,3);}
}
