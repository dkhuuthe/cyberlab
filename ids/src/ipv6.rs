//! Passive IPv6 decoder; no forwarding or packet transmission.
use std::net::Ipv6Addr;
pub struct Header<'a>{pub src:Ipv6Addr,pub dst:Ipv6Addr,pub protocol:u8,pub hop:u8,pub data:&'a [u8],pub bytes:u32}
pub fn parse(f:&[u8])->Option<Header<'_>>{
 if f.len()<54||f[12..14]!=[0x86,0xdd]||f[14]>>4!=6{return None}
 let n=u16::from_be_bytes([f[18],f[19]]) as usize;if n==0{return None}let end=54+n;let mut data=f.get(54..end)?;let mut next=f[20];
 for _ in 0..8{let len=match next{0|43|60=>{(usize::from(*data.get(1)?)+1)*8},51=>(usize::from(*data.get(1)?)+2)*4,44|50=>return None,_=>return Some(Header{src:Ipv6Addr::from(<[u8;16]>::try_from(&f[22..38]).ok()?),dst:Ipv6Addr::from(<[u8;16]>::try_from(&f[38..54]).ok()?),protocol:next,hop:f[21],data,bytes:(40+n) as u32})};next=*data.first()?;data=data.get(len..)?;}
 None
}
use std::collections::HashMap;
#[derive(Default)]pub struct Inventory{items:HashMap<([u8;6],Ipv6Addr),(u64,u64,u64)>}
impl Inventory{
 pub fn observe(&mut self,f:&[u8],gateway:[u8;6],wall:u64)->Vec<String>{let Some(h)=parse(f) else{return vec![]};let mut out=vec![];let m:[u8;6]=f[6..12].try_into().unwrap();if m!=gateway&&m!=[0;6]&&m[0]&1==0&&!h.src.is_unspecified()&&!h.src.is_multicast(){let k=(m,h.src);if self.items.len()<4096||self.items.contains_key(&k){let v=self.items.entry(k).or_insert((wall,wall,0));v.1=wall;v.2=v.2.saturating_add(h.bytes as u64);}}
 if h.protocol==58&&h.data.len()>=4{let t=h.data[0];let min=match t{133=>8,134=>16,135|136=>24,137=>40,_=>4};if h.data.len()>=min{let target=if matches!(t,135|136|137){format!("\"{}\"",Ipv6Addr::from(<[u8;16]>::try_from(&h.data[8..24]).unwrap()))}else{"null".into()};out.push(format!(r#"{{"type":"ICMPV6","icmp_type":{},"code":{},"source":"{}","destination":"{}","mac":"{}","target":{},"ndp_header_valid":{},"timestamp":{}}}"#,t,h.data[1],h.src,h.dst,crate::dns::mac(m),target,matches!(t,133..=137)&&h.hop==255&&h.data[1]==0,wall));}}
 out}
 pub fn snapshots(&self,wall:u64)->Vec<String>{self.items.iter().map(|((m,a),(first,last,bytes))|format!(r#"{{"mac":"{}","ipv6":"{}","first_seen":{},"last_seen":{},"tx_ip_bytes":{},"snapshot_timestamp":{}}}"#,crate::dns::mac(*m),a,first,last,bytes,wall)).collect()}
}
#[cfg(test)]mod tests{use super::*;#[test]fn extension(){let mut f=vec![0;70];f[12..14].copy_from_slice(&[0x86,0xdd]);f[14]=0x60;f[19]=16;f[20]=60;f[54]=17;assert_eq!(parse(&f).unwrap().data.len(),8);f[20]=44;assert!(parse(&f).is_none());}#[test]fn truncated(){assert!(parse(&[0;53]).is_none());}}
