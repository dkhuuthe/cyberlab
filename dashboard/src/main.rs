mod history;
use axum::{extract::{State,Query}, response::{Html, IntoResponse, sse::{Sse, Event, KeepAlive}}, routing::get, Router, Json, http::{HeaderMap, StatusCode}};
use std::{path::{Path, PathBuf}, io::{Read, Seek, SeekFrom}, fs::File, sync::Arc, time::Duration, convert::Infallible};
use serde_json::{Value,json};
const FILES: &[&str] = &["capture_stats","tls_stats","devices","ipv6_devices","profiles","dhcp","flows","dns","dns_stats","dns_answers","domain_connections","tls","icmpv6","alerts","rule_stats","behavior"];
const LIMIT: u64 = 256 * 1024;
fn tail(path: &Path) -> std::io::Result<Vec<Value>> {
    let mut f=File::open(path)?; let end=f.metadata()?.len(); let start=end.saturating_sub(LIMIT);
    f.seek(SeekFrom::Start(start))?; let mut b=Vec::new(); f.take(end-start).read_to_end(&mut b)?;
    let mut lines=b.split(|x| *x==b'\n').collect::<Vec<_>>();
    if start>0 && !lines.is_empty(){lines.remove(0);}
    lines.pop(); // only complete newline-terminated records
    Ok(lines.into_iter().rev().filter_map(|l|serde_json::from_slice::<Value>(l).ok()).filter(Value::is_object).take(120).collect())
}
#[derive(Clone)] struct App { data: tokio::sync::watch::Receiver<Arc<Value>>, db:PathBuf }
fn snapshot(dir:&Path)->Value {
    let mut data=serde_json::Map::new(); let mut status=serde_json::Map::new();
    for name in FILES { match tail(&dir.join(format!("{name}.jsonl"))) { Ok(rows)=>{data.insert(name.to_string(),json!(rows));status.insert(name.to_string(),json!("ok"));}, Err(e)=>{status.insert(name.to_string(),json!(e.kind().to_string()));} } }
    json!({"data":data,"status":status,"timestamp":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()})
}
// Reject cross-origin browser requests and DNS rebinding; SSH is the authentication boundary.
fn port()->u16 {std::env::var("DASHBOARD_PORT").ok().and_then(|v|v.parse().ok()).filter(|p|*p>=1024).unwrap_or(18080)}
fn allowed(h:&HeaderMap)->bool { let host=h.get("host").and_then(|v|v.to_str().ok()).unwrap_or(""); if host!=format!("127.0.0.1:{}",port()) && host!=format!("localhost:{}",port()) {return false;} if let Some(o)=h.get("origin"){if o.to_str().ok()!=Some(format!("http://{host}").as_str()){return false;}} true }
async fn index(h:HeaderMap)->impl IntoResponse { if !allowed(&h){return StatusCode::FORBIDDEN.into_response();} Html(include_str!("../web/index.html")).into_response() }
async fn api(State(s):State<App>,h:HeaderMap)->impl IntoResponse {if !allowed(&h){return StatusCode::FORBIDDEN.into_response();} let v=s.data.borrow().clone(); Json((*v).clone()).into_response()}
async fn events(State(s):State<App>,h:HeaderMap)->impl IntoResponse {if !allowed(&h){return StatusCode::FORBIDDEN.into_response();} let mut rx=s.data; let stream=async_stream::stream! { loop { let v=rx.borrow_and_update().clone(); yield Ok::<_,Infallible>(Event::default().data(v.to_string())); if rx.changed().await.is_err(){break;} } }; Sse::new(stream).keep_alive(KeepAlive::default()).into_response() }
async fn historical(State(s):State<App>,h:HeaderMap,Query(q):Query<std::collections::HashMap<String,String>>)->impl IntoResponse {if !allowed(&h){return StatusCode::FORBIDDEN.into_response()}let source=q.get("source").cloned().unwrap_or_else(||"capture_stats".into());let hours=q.get("hours").and_then(|v|v.parse::<i64>().ok()).unwrap_or(24);if !FILES.contains(&source.as_str())||!(1..=168).contains(&hours){return StatusCode::BAD_REQUEST.into_response()}let db=s.db;let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;match tokio::task::spawn_blocking(move||history::open(&db).and_then(|c|history::query(&c,&source,hours,now))).await{Ok(Ok(v))=>Json(v).into_response(),_=>StatusCode::SERVICE_UNAVAILABLE.into_response()}}
#[tokio::main(flavor="multi_thread",worker_threads=2)] async fn main()->Result<(),Box<dyn std::error::Error>> {
 let dir=PathBuf::from(std::env::args().nth(1).unwrap_or_else(||"/var/log/rust-ids".into())); if !dir.is_dir(){return Err("log directory missing".into());}
 let db=PathBuf::from(std::env::args().nth(2).unwrap_or_else(||"history.sqlite".into())); history::open(&db)?; let writer=db.clone();
 let (tx,rx)=tokio::sync::watch::channel(Arc::new(snapshot(&dir))); tokio::spawn(async move {loop {tokio::time::sleep(Duration::from_secs(2)).await; let d=dir.clone();let db=writer.clone(); if let Ok(v)=tokio::task::spawn_blocking(move||{let mut v=snapshot(&d);let result=history::open(&db).and_then(|mut c|{let result=history::incremental(&mut c,&d,FILES,v["timestamp"].as_i64().unwrap_or(0)); if let Ok(metrics)=history::storage(&c,&db){v["history_storage"]=metrics;} result});match result { Ok(details)=>{let failed=details.as_object().map_or(true,|m|m.values().any(|x|x=="error"));v["history_status"]=json!(if failed{"degraded"}else{"ok"});v["history_sources"]=details;}, Err(e)=>{eprintln!("history database: {e}");v["history_status"]=json!("error");} }v}).await {tx.send_replace(Arc::new(v));}}});
 let app=Router::new().route("/",get(index)).route("/api/snapshot",get(api)).route("/api/events",get(events)).route("/api/history",get(historical)).with_state(App{data:rx,db});
 let listener=tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,port())).await?; eprintln!("Dashboard: http://127.0.0.1:{}",port()); axum::serve(listener,app).await?; Ok(())
}
#[cfg(test)] mod tests {use super::*; #[test] fn tail_complete(){let p=std::env::temp_dir().join(format!("cyberlab-test-{}",std::process::id()));std::fs::write(&p,b"{\"x\":1}\ninvalid\n{\"x\":2}\n{\"x\":").unwrap();let v=tail(&p).unwrap();std::fs::remove_file(p).unwrap();assert_eq!(v,vec![json!({"x":2}),json!({"x":1})]);} }
