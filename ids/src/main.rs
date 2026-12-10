mod behavior;
mod signature;
mod tls;
mod parser;
mod ipv6;
mod detector;
mod capture;
mod legacy_capture;
mod flow;
mod scope;
mod device;
mod dhcp;
mod dns;
mod dns_records;
mod correlation;
mod tcp_stream;
use std::{io::{self, Write}, net::Ipv4Addr, time::{Instant,SystemTime,UNIX_EPOCH}, fs::OpenOptions};
fn main() -> Result<(), Box<dyn std::error::Error>> {
 let args: Vec<String> = std::env::args().collect();
 if args.len()==3 && args[1]=="--validate-rules" { signature::validate_file(&args[2])?; println!("valid rules"); return Ok(()); }
 if args.len()!=3 { eprintln!("Usage: rust-ids INTERFACE LAB_CIDR"); std::process::exit(2); }
 let (ip,prefix)=args[2].split_once('/').ok_or("Expected CIDR")?;
 let ip:u32=u32::from(ip.parse::<Ipv4Addr>()?); let prefix:u32=prefix.parse()?;
 if prefix>32 || prefix==0 {return Err("Invalid prefix".into());}
 let mask=u32::MAX << (32-prefix);
 if !args[1].bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'||b==b'.') || args[1]=="." || args[1]==".." {return Err("Invalid interface".into());}
 let mac=std::fs::read_to_string(format!("/sys/class/net/{}/address",args[1]))?;
 let mac:Vec<u8>=mac.trim().split(':').map(|s|u8::from_str_radix(s,16)).collect::<Result<_,_>>()?;
 let gateway:[u8;6]=mac.try_into().map_err(|_|"Invalid MAC")?;
 let mut inventory=device::Inventory::new(gateway,ip,mask,1024);
 let mut devices=OpenOptions::new().create(true).append(true).open("devices.jsonl")?;
 let mut dhcp=dhcp::Engine::new(gateway,ip,mask);
 let mut profiles=OpenOptions::new().create(true).append(true).open("profiles.jsonl")?;
 let mut dhcp_log=OpenOptions::new().create(true).append(true).open("dhcp.jsonl")?;
 let mut tcp=tcp_stream::Engine::new();
 let mut tls=tls::Engine::new();
 let mut tlslog=OpenOptions::new().create(true).append(true).open("tls.jsonl")?;
 let mut tlsstats=OpenOptions::new().create(true).append(true).open("tls_stats.jsonl")?;
 let mut last_tls_stats=0;
 let mut dns=dns::Engine::new(gateway,ip,mask);
 let mut dns_log=OpenOptions::new().create(true).append(true).open("dns.jsonl")?;
 let mut dns_stats=OpenOptions::new().create(true).append(true).open("dns_stats.jsonl")?;
 let mut answers=OpenOptions::new().create(true).append(true).open("dns_answers.jsonl")?;
 let mut correlations=OpenOptions::new().create(true).append(true).open("domain_connections.jsonl")?;
 let mut v6=ipv6::Inventory::default();
 let mut v6log=OpenOptions::new().create(true).append(true).open("icmpv6.jsonl")?;
 let mut v6devices=OpenOptions::new().create(true).append(true).open("ipv6_devices.jsonl")?;
 let mut last_snapshot=0;
 let mut behaviorlog=OpenOptions::new().create(true).append(true).open("behavior.jsonl")?;
 eprintln!("Behavior telemetry initialized: behavior.jsonl");
 let mut socket=capture::Capture::open(&args[1])?;
 let mut capturelog=OpenOptions::new().create(true).append(true).open("capture_stats.jsonl")?;
 let mut last_capture_stats=0;
 let mut log=OpenOptions::new().create(true).append(true).open("alerts.jsonl")?;
 let mut signatures=signature::Engine::load()?;
 let mut rulelog=OpenOptions::new().create(true).append(true).open("rule_stats.jsonl")?;let mut last_rules=0;
 let mut behavior=behavior::Engine::default();
 behavior.configure()?;
 let baseline=std::path::Path::new("behavior-baseline.json");
 let wall=SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
 let mut persistence_ok=true;
 match behavior.restore(baseline,wall){Ok(n)=>eprintln!("Behavior profiles restored: {n}"),Err(e)=>{eprintln!("Baseline restore rejected; persistence disabled: {e}");persistence_ok=false;}}
 let mut last_save=0;
 let mut detector=detector::Detector::new(); let start=Instant::now();
 let mut flows=flow::Tracker::new(8192);
 let mut flowlog=OpenOptions::new().create(true).append(true).open("flows.jsonl")?;
 let mut last_sweep=0;
 let mut buf=[0u8;131072];
 eprintln!("Listening on {} (scope {})",args[1],args[2]);
 loop {
  let received=socket.recv(&mut buf);
  let now=start.elapsed().as_millis() as u64;
  if now.saturating_sub(last_sweep)>=1000 {tls.expire(now);tcp.expire(now);dns.cache.expire(now);for line in flows.expire(now){writeln!(flowlog,"{}",scope::annotate(&line,ip,mask))?;}last_sweep=now;}
  let wall=SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
  for (profile,alert) in behavior.tick(now,wall){writeln!(behaviorlog,"{}",profile)?;if let Some(a)=alert{writeln!(log,"{}",a)?;}}
  if persistence_ok && now.saturating_sub(last_save)>=60_000 {if let Err(e)=behavior.save(baseline,wall){eprintln!("Baseline save failed: {e}");}last_save=now;}
  if now.saturating_sub(last_rules)>=5000 {if let Err(e)=signatures.reload(){eprintln!("Rule reload rejected: {e}");}writeln!(rulelog,"{}",signatures.snapshot(wall))?;last_rules=now;}
  if now.saturating_sub(last_capture_stats)>=10000 {writeln!(capturelog,"{}",socket.snapshot(wall))?;last_capture_stats=now;}
  if now.saturating_sub(last_snapshot)>=30000 {for line in inventory.snapshots(wall){writeln!(devices,"{}",line)?;}for line in dhcp.snapshots(wall){writeln!(profiles,"{}",line)?;}for line in dns.snapshots(wall){writeln!(dns_stats,"{}",line)?;}for line in v6.snapshots(wall){writeln!(v6devices,"{}",line)?;}last_snapshot=now;}
  if now.saturating_sub(last_tls_stats)>=10000 {writeln!(tlsstats,"{}",tls.snapshot(wall))?;last_tls_stats=now;}
  let n=match received {Ok(n)=>n,Err(e) if matches!(e.kind(),io::ErrorKind::Interrupted|io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>continue,Err(e)=>return Err(e.into())};
  if let Some(line)=tls.observe(&buf[..n],gateway,ip,mask,now,wall){writeln!(tlslog,"{}",line)?;signatures.event("tls",&line,now,wall,&mut log)?;tls.written();}
  for line in v6.observe(&buf[..n],gateway,wall){writeln!(v6log,"{}",line)?;}
  let (dns_event,dns_alerts)=dns.observe(&buf[..n],now,wall);
  if let Some(line)=dns_event {writeln!(dns_log,"{}",line)?;signatures.event("dns",&line,now,wall,&mut log)?;}
  for line in dns_alerts {writeln!(log,"{}",line)?;println!("{}",line);}
  for (key,generation,message) in tcp.observe(&buf[..n],now){
   let (event,alerts)=dns.tcp(key,generation,&message,now,wall);
   if let Some(line)=event {writeln!(dns_log,"{}",line)?;signatures.event("dns",&line,now,wall,&mut log)?;}
   for line in alerts {writeln!(log,"{}",line)?;println!("{}",line);}
  }
  for line in dns.answers.drain(..){writeln!(answers,"{}",line)?;}
  let (event,alert)=dhcp.observe(&buf[..n],wall);
  if let Some(line)=event {writeln!(dhcp_log,"{}",line)?;}
  if let Some(line)=alert {writeln!(log,"{}",line)?;println!("{}",line);}
  for event in inventory.observe(&buf[..n],wall){writeln!(log,"{}",event)?;println!("{}",event);}
  if let Some(p)=parser::parse(&buf[..n]) {
   let src_local=scope::local_ip(p.src,ip,mask) && (!p.src.is_ipv6() || (buf[6..12]!=gateway && buf[6]&1==0 && buf[6..12]!=[0;6]));
   let dst_local=scope::local_ip(p.dst,ip,mask) && (!p.dst.is_ipv6() || (buf[..6]!=gateway && buf[0]&1==0));
   if !src_local && !dst_local {continue;}
   for line in flows.observe(&p,now){writeln!(flowlog,"{}",scope::annotate(&line,ip,mask))?;}
   if dst_local {let m:[u8;6]=buf[..6].try_into().unwrap();if m!=gateway && m[0]&1==0 && m!=[0;6]{behavior.inbound(m,&p,now);}}
   if !src_local {continue;}
   if buf[6..12]!=gateway {signatures.packet(&p,now,wall,&mut log)?;}
   let mac:[u8;6]=buf[6..12].try_into().unwrap();
   if mac!=gateway && mac[0]&1==0 && mac!=[0;6] {behavior.observe(mac,&p,now);}
   if mac!=gateway {for line in dns.cache.observe(mac,&p,now,wall){writeln!(correlations,"{}",line)?;}}
   for (kind,count) in detector.observe(&p,now) {
    let ts=SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let dst=if kind=="PORT_SCAN" {format!("\"{}\"",p.dst)} else {"null".to_string()};
    let line=format!("{{\"type\":\"{}\",\"source\":\"{}\",\"destination\":{},\"count\":{},\"window_seconds\":10,\"severity\":\"MEDIUM\",\"timestamp\":{}}}",kind,p.src,dst,count,ts);
    writeln!(log,"{}",line)?; println!("{}",line);
   }
  }
 }
}
