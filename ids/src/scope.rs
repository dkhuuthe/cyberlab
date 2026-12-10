use std::net::IpAddr;
pub fn local_ip(a:IpAddr,ip:u32,mask:u32)->bool{match a{IpAddr::V4(a)=>local(a,ip,mask),IpAddr::V6(a)=>!a.is_unspecified()&&!a.is_multicast()&&!a.is_loopback()}}
use std::net::Ipv4Addr;
pub fn local(addr:Ipv4Addr,ip:u32,mask:u32)->bool {u32::from(addr)&mask == ip&mask}
// Flow JSON is generated internally by flow.rs, not supplied by the network.
pub fn annotate(line:&str,ip:u32,mask:u32)->String {
 fn field(line:&str,key:&str)->Option<Ipv4Addr>{let marker=format!("\"{}\":\"",key);line.split_once(&marker)?.1.split_once('"')?.0.parse().ok()}
 let (a,b,first)=match (field(line,"a_ip"),field(line,"b_ip"),field(line,"first_source_ip")){(Some(a),Some(b),Some(f))=>(a,b,f),_=>return line.to_owned()};
 let (al,bl)=(local(a,ip,mask),local(b,ip,mask));
 let direction=if al&&bl {"INTERNAL"}else if !al&&!bl {"EXTERNAL"}else if local(first,ip,mask){"OUTBOUND"}else{"INBOUND"};
 format!("{},\"a_local\":{},\"b_local\":{},\"first_observed_direction\":\"{}\"}}",line.trim_end_matches('}'),al,bl,direction)
}
#[cfg(test)] mod tests {use super::*;
#[test] fn membership(){let ip=u32::from(Ipv4Addr::new(192,168,50,1));assert!(local(Ipv4Addr::new(192,168,50,20),ip,0xffffff00));assert!(!local(Ipv4Addr::new(192,168,51,20),ip,0xffffff00));}
#[test] fn outbound(){let line=r#"{"a_ip":"8.8.8.8","b_ip":"192.168.50.20","first_source_ip":"192.168.50.20"}"#;assert!(annotate(line,0xc0a83201,0xffffff00).contains("\"first_observed_direction\":\"OUTBOUND\""));}
}
