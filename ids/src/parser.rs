use std::net::{IpAddr,Ipv4Addr};
#[derive(Debug)]
pub struct Packet {pub src:IpAddr,pub dst:IpAddr,pub protocol:u8,pub src_port:u16,pub ip_bytes:u32,pub dst_port:u16,pub flags:u8}
fn be(b:&[u8])->u16 {u16::from_be_bytes([b[0],b[1]])}
pub fn parse(frame:&[u8])->Option<Packet>{
 if frame.get(12..14)==Some(&[0x86,0xdd][..]) {let h=crate::ipv6::parse(frame)?;return transport(h.src.into(),h.dst.into(),h.protocol,h.bytes,h.data);}
 if frame.len()<34 || be(&frame[12..14])!=0x0800 {return None;}
 let ip=&frame[14..]; let ihl=(ip[0]&15) as usize*4; let total=be(&ip[2..4]) as usize;
 if ip[0]>>4!=4 || ihl<20 || total<ihl || total>ip.len() || be(&ip[6..8])&0x3fff!=0 {return None;}
 let data=&ip[ihl..total]; let protocol=ip[9];
 transport(Ipv4Addr::new(ip[12],ip[13],ip[14],ip[15]).into(),Ipv4Addr::new(ip[16],ip[17],ip[18],ip[19]).into(),protocol,total as u32,data)
}
pub fn payload(frame:&[u8])->Option<&[u8]>{let p=parse(frame)?;if p.src.is_ipv6(){return Some(crate::ipv6::parse(frame)?.data)}let h=(frame[14]&15)as usize*4;Some(&frame[14+h..14+p.ip_bytes as usize])}
fn transport(src:IpAddr,dst:IpAddr,protocol:u8,ip_bytes:u32,data:&[u8])->Option<Packet>{
 let flags=match protocol {6 if data.len()>=20 && (data[12]>>4)>=5 && (data[12]>>4) as usize*4<=data.len()=>data[13],17 if data.len()>=8 && be(&data[4..6])>=8 && be(&data[4..6]) as usize<=data.len()=>0,_=>return None};
 Some(Packet{src,dst,protocol,src_port:be(data),dst_port:be(&data[2..]),flags,ip_bytes})
}

#[cfg(test)] mod tests {use super::*;
#[test] fn truncated(){for n in 0..34 {assert!(parse(&vec![0;n]).is_none());}}
#[test] fn tcp(){let mut b=[0u8;54]; b[12]=8;b[14]=0x45;b[17]=40;b[23]=6;b[36]=0;b[37]=80;b[46]=0x50;b[47]=2;assert_eq!(parse(&b).unwrap().dst_port,80);b[20]=0x20;assert!(parse(&b).is_none());}}
