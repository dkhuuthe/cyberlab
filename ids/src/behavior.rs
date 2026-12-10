//! Bounded, outbound TCP/UDP behavioral windows, keyed by client MAC.
use std::{collections::{HashMap,HashSet},net::IpAddr};
use serde::{Serialize,Deserialize};
use std::{io::{self,Read,Write},fs::{self,OpenOptions},path::Path};
use serde_json::{json,Value};
use crate::parser::Packet;
const WINDOW:u64=60_000;
const WARMUP:u32=10;
const DEFAULT_FLOORS:[f64;5]=[300.,1_000_000.,30.,20.,100.];
const NAMES:[&str;5]=["packets","ip_bytes","destinations","ports","dns_packets"];
#[derive(Default)] struct Device { n:u32, mean:[f64;5], var:[f64;5], packets:u64, bytes:u64, dns:u64, hosts:HashSet<IpAddr>, ports:HashSet<(u8,u16)>, last:u64, inbound_packets:u64, inbound_bytes:u64 }
#[derive(Serialize,Deserialize)]
struct Saved { version:u32, timestamp:u64, profiles:Vec<([u8;6],u32,[f64;5],[f64;5])> }
pub struct Engine { devices:HashMap<[u8;6],Device>, start:u64, floors:[f64;5] }
impl Default for Engine {fn default()->Self{Self{devices:HashMap::new(),start:0,floors:DEFAULT_FLOORS}}}

impl Engine {
 pub fn configure(&mut self)->Result<(),Box<dyn std::error::Error>> {
  if let Ok(v)=std::env::var("IDS_BEHAVIOR_FLOORS") {let f:[f64;5]=serde_json::from_str(&v)?;if f.iter().any(|x|!x.is_finite()||*x<=0.){return Err("Invalid behavior floors".into());}self.floors=f;} Ok(())
 }
 pub fn restore(&mut self,path:&Path,wall:u64)->Result<usize,Box<dyn std::error::Error>> {
  let f=match fs::File::open(path){Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(0),Err(e)=>return Err(e.into())};
  let mut raw=Vec::new();f.take(262145).read_to_end(&mut raw)?;if raw.len()>262144{return Err("Baseline too large".into());}
  let saved:Saved=serde_json::from_slice(&raw)?;if saved.version!=1||saved.profiles.len()>256||saved.timestamp>wall.saturating_add(300){return Err("Invalid baseline header".into());}
  if wall.saturating_sub(saved.timestamp)>86400{return Ok(0);}
  let mut restored=HashMap::new();for (mac,n,mean,var) in saved.profiles {if n==0||mac==[0;6]||mac[0]&1!=0||mean.iter().chain(var.iter()).any(|x|!x.is_finite()||*x<0.)||restored.contains_key(&mac){return Err("Invalid baseline profile".into());}restored.insert(mac,Device{n,mean,var,..Device::default()});}
  self.devices=restored;Ok(self.devices.len())
 }
 pub fn save(&self,path:&Path,wall:u64)->Result<(),Box<dyn std::error::Error>> {
  let saved=Saved{version:1,timestamp:wall,profiles:self.devices.iter().filter(|(_,d)|d.n>0).map(|(m,d)|(*m,d.n,d.mean,d.var)).collect()};
  let tmp=path.with_extension(format!("{}.tmp",std::process::id()));let mut f=OpenOptions::new().write(true).create_new(true).open(&tmp)?;
  let result=(||->Result<(),Box<dyn std::error::Error>>{serde_json::to_writer(&mut f,&saved)?;f.flush()?;f.sync_all()?;fs::rename(&tmp,path)?;fs::File::open(path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new(".")))?.sync_all()?;Ok(())})();if result.is_err(){let _=fs::remove_file(tmp);}result
 }
 pub fn inbound(&mut self,mac:[u8;6],p:&Packet,now:u64){if !self.devices.contains_key(&mac)&&self.devices.len()>=256{return;}let d=self.devices.entry(mac).or_default();d.last=now;d.inbound_packets=d.inbound_packets.saturating_add(1);d.inbound_bytes=d.inbound_bytes.saturating_add(p.ip_bytes as u64);}

 pub fn observe(&mut self,mac:[u8;6],p:&Packet,now:u64){
  if !self.devices.contains_key(&mac)&&self.devices.len()>=256{return;}
  let d=self.devices.entry(mac).or_default();d.last=now;d.packets=d.packets.saturating_add(1);d.bytes=d.bytes.saturating_add(p.ip_bytes as u64);
  if d.hosts.len()<256 {d.hosts.insert(p.dst);} if d.ports.len()<256 {d.ports.insert((p.protocol,p.dst_port));} if p.dst_port==53 {d.dns=d.dns.saturating_add(1);}
 }
 pub fn tick(&mut self,now:u64,wall:u64)->Vec<(Value,Option<Value>)>{
  if now.saturating_sub(self.start)<WINDOW{return vec![];} let elapsed=now-self.start;self.start=now;
  self.devices.retain(|_,d|now.saturating_sub(d.last)<=3_600_000);
  let mut out=Vec::new();
  for (mac,d) in &mut self.devices {
   if d.packets==0 && d.inbound_packets==0{continue;} let x=[d.packets as f64,d.bytes as f64,d.hosts.len() as f64,d.ports.len() as f64,d.dns as f64];
   let mut hits=Vec::new();let ready=d.n>=WARMUP;
   if d.packets>0 && ready && elapsed<=65_000 {for i in 0..5 {let limit=(d.mean[i]+4.*d.var[i].sqrt()).max(d.mean[i]*2.).max(self.floors[i]);if x[i]>limit{hits.push(json!({"metric":NAMES[i],"observed":x[i],"limit":limit}));}}}
   let risk=(hits.len()*20).min(100);let id=mac.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(":");
   let alert=if hits.is_empty(){None}else{Some(json!({"type":"BEHAVIOR_ANOMALY","timestamp":wall,"source_mac":id,"severity":if risk>=60{"HIGH"}else{"MEDIUM"},"risk_score":risk,"metrics":hits}))};
   if d.packets>0 && hits.is_empty() && elapsed<=65_000 {let a=if d.n==0{1.}else{0.2};for i in 0..5 {let delta=x[i]-d.mean[i];d.mean[i]+=a*delta;d.var[i]=(1.-a)*(d.var[i]+a*delta*delta);}d.n=d.n.saturating_add(1);}
   out.push((json!({"timestamp":wall,"mac":id,"window_seconds":elapsed as f64/1000.,"samples":d.n,"state":if elapsed>65_000{"invalid_window"}else if d.packets==0{"inbound_only"}else if ready{"monitoring"}else{"learning"},"metrics":x,"metric_names":NAMES,"baseline":d.mean,"risk_score":risk,"inbound_packets":d.inbound_packets,"inbound_bytes":d.inbound_bytes,"anomalies":hits}),alert));
   d.inbound_packets=0;d.inbound_bytes=0;d.packets=0;d.bytes=0;d.dns=0;d.hosts.clear();d.ports.clear();
  } out
 }
}
#[cfg(test)] mod tests {use super::*;
 #[test] fn warmup_and_spike(){let mut e=Engine::default();let p=Packet{src:"192.168.50.10".parse().unwrap(),dst:"192.0.2.1".parse().unwrap(),protocol:6,src_port:12345,dst_port:443,flags:2,ip_bytes:60};let m=[2,0,0,0,0,1];for i in 0..10 {e.observe(m,&p,i*WINDOW+1);assert!(e.tick((i+1)*WINDOW,0)[0].1.is_none());}for _ in 0..400{e.observe(m,&p,10*WINDOW+1);}assert!(e.tick(11*WINDOW,0)[0].1.is_some());}
 #[test] fn bounded_devices(){let mut e=Engine::default();let p=Packet{src:"192.168.50.10".parse().unwrap(),dst:"192.0.2.1".parse().unwrap(),protocol:17,src_port:12345,dst_port:53,flags:0,ip_bytes:60};for i in 0u16..300{let b=i.to_be_bytes();e.observe([2,0,0,0,b[0],b[1]],&p,1);}assert_eq!(e.devices.len(),256);}
}

#[cfg(test)] mod persistence_tests {use super::*;
 #[test] fn roundtrip(){let dir=std::env::temp_dir().join(format!("cyberlab-baseline-test-{}",std::process::id()));std::fs::create_dir(&dir).unwrap();let path=dir.join("baseline.json");let mut e=Engine::default();let mac=[2,0,0,0,0,1];e.devices.insert(mac,Device{n:10,mean:[42.;5],var:[2.;5],..Device::default()});e.save(&path,100).unwrap();let mut r=Engine::default();assert_eq!(r.restore(&path,101).unwrap(),1);assert_eq!(r.devices[&mac].n,10);assert_eq!(r.devices[&mac].mean,[42.;5]);assert_eq!(Engine::default().restore(&path,90000).unwrap(),0);std::fs::remove_dir_all(dir).unwrap();}
}
