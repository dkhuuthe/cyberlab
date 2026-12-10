use std::net::{Ipv4Addr,Ipv6Addr,IpAddr};
use crate::dns::{name,label,be};
#[derive(Debug)] pub struct Record {pub owner:String,pub kind:u16,pub class:u16,pub ttl:u32,pub data:String,pub ip:Option<IpAddr>}
fn domain(b:&[u8],p:usize)->Option<(String,usize)>{let (v,e)=name(b,p)?;Some((v.iter().map(|x|label(x)).collect::<Vec<_>>().join("."),e))}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{:02x}",x)).collect()}
pub fn decode(b:&[u8])->Option<Vec<Record>>{
 if b.len()<12||be(&b[4..6])!=1{return None} let (_,e)=name(b,12)?;let mut p=e+4;b.get(..p)?;
 let counts=[be(&b[6..8]),be(&b[8..10]),be(&b[10..12])];if counts.iter().map(|&x|x as usize).sum::<usize>()>256{return None}
 let mut out=Vec::new();for (section,count) in counts.into_iter().enumerate(){for _ in 0..count{
 let (owner,e)=domain(b,p)?;let h=b.get(e..e+10)?;let kind=be(h);let class=be(&h[2..]);let ttl=u32::from_be_bytes(h[4..8].try_into().ok()?);let start=e+10;let end=start+be(&h[8..]) as usize;let r=b.get(start..end)?;p=end;
 let mut ip=None;let data=match kind{
 1=>{let a=Ipv4Addr::from(<[u8;4]>::try_from(r).ok()?);ip=Some(a.into());a.to_string()},
 28=>{let a=Ipv6Addr::from(<[u8;16]>::try_from(r).ok()?);ip=Some(a.into());a.to_string()},
 2|5|12=>{let (s,n)=domain(b,start)?;if n!=end{return None}s},
 15|33=>{let off=if kind==15{2}else{6};if r.len()<off{return None}let (s,n)=domain(b,start+off)?;if n!=end{return None}format!("{} {}",hex(&r[..off]),s)},
 6=>{let (a,n)=domain(b,start)?;let (z,n)=domain(b,n)?;if n+20!=end{return None}format!("{} {} {}",a,z,hex(&b[n..end]))},
 16=>{let mut i=0;let mut parts=Vec::new();while i<r.len(){let n=r[i] as usize;i+=1;parts.push(hex(r.get(i..i+n)?));i+=n;}parts.join(" ")},
 _=>hex(r.get(..r.len().min(256))?),
 };if section==0{out.push(Record{owner,kind,class,ttl,data,ip});}
 }}if p!=b.len(){return None}Some(out)
}
#[cfg(test)]mod tests{use super::*;#[test]fn a_record(){let b=[0,1,129,128,0,1,0,1,0,0,0,0,1,97,0,0,1,0,1,192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,1];let r=decode(&b).unwrap();assert_eq!(r[0].data,"192.0.2.1");for n in 0..b.len(){assert!(decode(&b[..n]).is_none());}}}
