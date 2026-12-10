use std::{collections::HashMap, net::Ipv4Addr};
type Mac = [u8;6];
fn mac_text(m:Mac)->String {m.iter().map(|b|format!("{:02x}",b)).collect::<Vec<_>>().join(":")}
fn valid_mac(m:Mac)->bool {m[0]&1==0 && m!=[0;6]}
fn addr(b:&[u8])->Ipv4Addr {Ipv4Addr::new(b[0],b[1],b[2],b[3])}
fn eligible(a:Ipv4Addr,net:u32,mask:u32)->bool {let x=u32::from(a); let host=x & !mask; x&mask==net&mask && host!=0 && host!=!mask}
#[derive(Default)] struct Device {first:u64,last:u64,tx:u64,rx:u64,tx_packets:u64,rx_packets:u64,ip:Option<Ipv4Addr>}
pub struct Inventory {devices:HashMap<Mac,Device>, gateway:Mac, net:u32,mask:u32,cap:usize}
impl Inventory {
 pub fn new(gateway:Mac,net:u32,mask:u32,cap:usize)->Self {Self{devices:HashMap::new(),gateway,net,mask,cap}}
 fn observe_endpoint(&mut self,m:Mac,a:Ipv4Addr,tx:bool,bytes:u64,now:u64,events:&mut Vec<String>){
  if !valid_mac(m)||m==self.gateway||!eligible(a,self.net,self.mask){return;}
  if !self.devices.contains_key(&m){
   if self.devices.len()>=self.cap {return;}
   self.devices.insert(m,Device{first:now,last:now,..Device::default()});
   events.push(format!(r#"{{"type":"NEW_DEVICE","mac":"{}","timestamp":{}}}"#,mac_text(m),now));
  }
  // Only source observations assert an IP claim. Destination is not proof of ownership.
  if tx && self.devices.get(&m).and_then(|d|d.ip)!=Some(a){
   for (&other,d) in &self.devices {if other!=m && d.ip==Some(a) && now.saturating_sub(d.last)<=300 {
    events.push(format!(r#"{{"type":"IP_MAC_CONFLICT","ip":"{}","mac":"{}","other_mac":"{}","timestamp":{}}}"#,a,mac_text(m),mac_text(other),now));break;
   }}
  }
  let d=self.devices.get_mut(&m).unwrap(); d.last=now;
  if tx {d.ip=Some(a);d.tx=d.tx.saturating_add(bytes);d.tx_packets=d.tx_packets.saturating_add(1);}else{d.rx=d.rx.saturating_add(bytes);d.rx_packets=d.rx_packets.saturating_add(1);}
 }
 pub fn observe(&mut self,f:&[u8],now:u64)->Vec<String>{
  let mut events=Vec::new(); if f.len()<14{return events;}
  let dst:Mac=f[..6].try_into().unwrap();let src:Mac=f[6..12].try_into().unwrap();
  match u16::from_be_bytes([f[12],f[13]]) {
   0x0800 if f.len()>=34=>{let p=&f[14..];let h=(p[0]&15) as usize*4;let n=u16::from_be_bytes([p[2],p[3]]) as usize;if p[0]>>4!=4||h<20||n<h||n>p.len(){return events;}
    self.observe_endpoint(src,addr(&p[12..16]),true,n as u64,now,&mut events);
    self.observe_endpoint(dst,addr(&p[16..20]),false,n as u64,now,&mut events);
   },
   0x0806 if f.len()>=42=>{let p=&f[14..42];if p[..6]!=[0,1,8,0,6,4]|| !matches!(u16::from_be_bytes([p[6],p[7]]),1|2)||p[8..14]!=src{return events;}
    // ARP establishes a claim but does not increment IPv4 traffic counters.
    let a=addr(&p[14..18]); if valid_mac(src)&&src!=self.gateway&&eligible(a,self.net,self.mask){
     let before=self.devices.get(&src).map(|d|d.tx_packets).unwrap_or(0);
     self.observe_endpoint(src,a,true,0,now,&mut events);
     if let Some(d)=self.devices.get_mut(&src){d.tx_packets=before;}
    }
   },_=>{}
  } events
 }
 pub fn snapshots(&self,now:u64)->Vec<String>{self.devices.iter().map(|(&m,d)|format!(r#"{{"mac":"{}","ip":{},"first_seen":{},"last_seen":{},"tx_ip_bytes":{},"rx_ip_bytes":{},"tx_packets":{},"rx_packets":{},"snapshot_timestamp":{}}}"#,mac_text(m),d.ip.map(|a|format!("\"{}\"",a)).unwrap_or("null".into()),d.first,d.last,d.tx,d.rx,d.tx_packets,d.rx_packets,now)).collect()}
}
#[cfg(test)] mod tests {use super::*;
 fn frame(src:Mac,dst:Mac,a:[u8;4],b:[u8;4])->Vec<u8>{let mut f=vec![0;34];f[..6].copy_from_slice(&dst);f[6..12].copy_from_slice(&src);f[12]=8;f[14]=0x45;f[17]=20;f[26..30].copy_from_slice(&a);f[30..34].copy_from_slice(&b);f}
 #[test] fn directions(){let g=[2,0,0,0,0,1];let m=[2,0,0,0,0,2];let mut i=Inventory::new(g,0xc0a83200,0xffffff00,10);assert_eq!(i.observe(&frame(m,g,[192,168,50,2],[8,8,8,8]),1).len(),1);i.observe(&frame(g,m,[8,8,8,8],[192,168,50,2]),2);assert_eq!(i.devices.len(),1);assert_eq!(i.devices[&m].tx,20);assert_eq!(i.devices[&m].rx,20);}
 #[test] fn conflict(){let g=[2,0,0,0,0,1];let mut i=Inventory::new(g,0xc0a83200,0xffffff00,10);for m in [[2,0,0,0,0,2],[2,0,0,0,0,3]] {let e=i.observe(&frame(m,g,[192,168,50,2],[8,8,8,8]),1);if m[5]==3{assert!(e.iter().any(|s|s.contains("IP_MAC_CONFLICT")));}}}
 #[test] fn truncated(){let mut i=Inventory::new([2;6],0xc0a83200,0xffffff00,1);for n in 0..42 {assert!(i.observe(&vec![0;n],0).is_empty());}}
 #[test] fn arp(){let m=[2,0,0,0,0,2];let mut f=vec![0;42];f[..6].fill(255);f[6..12].copy_from_slice(&m);f[12..14].copy_from_slice(&[8,6]);f[14..22].copy_from_slice(&[0,1,8,0,6,4,0,1]);f[22..28].copy_from_slice(&m);f[28..32].copy_from_slice(&[192,168,50,2]);let mut i=Inventory::new([2;6],0xc0a83200,0xffffff00,10);assert_eq!(i.observe(&f,1).len(),1);assert_eq!(i.devices[&m].tx_packets,0);}
}
