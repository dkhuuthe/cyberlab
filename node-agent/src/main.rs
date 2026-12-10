mod gpu;
use axum::{extract::State,http::{HeaderMap,StatusCode},routing::get,Json,Router};
use serde_json::{json,Value};
use std::{fs, sync::{Arc,RwLock},time::{Duration,SystemTime,UNIX_EPOCH},net::SocketAddr};
use subtle::ConstantTimeEq;
#[derive(Clone)]
struct App { token: Arc<String>, snapshot: Arc<RwLock<Value>> }
fn read(p:&str)->String { fs::read_to_string(p).unwrap_or_default() }
fn cpu()->Option<(u64,u64)> {
 let s=read("/proc/stat"); let mut it=s.lines().next()?.split_whitespace(); if it.next()? != "cpu" {return None;}
 let v:Vec<u64>=it.take(8).map(str::parse).collect::<Result<_,_>>().ok()?;
 if v.len()<4{return None;} Some((v.iter().sum(),v[3]+v.get(4).copied().unwrap_or(0)))
}
fn mem(key:&str)->Option<u64>{read("/proc/meminfo").lines().find_map(|l|{let (k,v)=l.split_once(':')?; if k==key {v.split_whitespace().next()?.parse().ok()}else{None}})}
fn temperatures()->Vec<Value>{let mut out=Vec::new(); if let Ok(entries)=fs::read_dir("/sys/class/thermal"){for e in entries.flatten().take(64){let p=e.path(); if !e.file_name().to_string_lossy().starts_with("thermal_zone"){continue;} if let Ok(t)=fs::read_to_string(p.join("temp")).unwrap_or_default().trim().parse::<f64>(){if t.is_finite() && (-100000.0..=200000.0).contains(&t){out.push(json!({"sensor":fs::read_to_string(p.join("type")).unwrap_or_default().trim(),"celsius":t/1000.0}));}}}}out}
fn snapshot(previous:Option<(u64,u64)>,current:Option<(u64,u64)>)->Value{
 let usage=previous.zip(current).and_then(|((a,b),(c,d))|{let total=c.checked_sub(a)?;let idle=d.checked_sub(b)?;if total==0||idle>total{None}else{Some(100.0*(total-idle) as f64/total as f64)}});
 let load:Vec<f64>=read("/proc/loadavg").split_whitespace().take(3).filter_map(|s|s.parse().ok()).collect();
 json!({"schema":"cyberlab.node.v1","timestamp":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),"cpu_percent":usage,"logical_cpus":std::thread::available_parallelism().ok().map(|n|n.get()),"load":load,"ram_total_kib":mem("MemTotal"),"ram_available_kib":mem("MemAvailable"),"swap_total_kib":mem("SwapTotal"),"swap_free_kib":mem("SwapFree"),"uptime_seconds":read("/proc/uptime").split_whitespace().next().and_then(|s|s.parse::<f64>().ok()),"temperatures":temperatures(),"gpu":gpu::collect()})
}
async fn metrics(State(app):State<App>,headers:HeaderMap)->Result<Json<Value>,StatusCode>{let expected=format!("Bearer {}",app.token);let actual=headers.get("authorization").and_then(|v|v.to_str().ok()).unwrap_or("");if !bool::from(actual.as_bytes().ct_eq(expected.as_bytes())){return Err(StatusCode::UNAUTHORIZED);} Ok(Json(app.snapshot.read().map_err(|_|StatusCode::INTERNAL_SERVER_ERROR)?.clone()))}
#[tokio::main]
async fn main()->Result<(),Box<dyn std::error::Error>>{let token=fs::read_to_string(std::env::var("NODE_TOKEN_FILE")?)?.trim().to_owned();if token.len()<32||token.len()>256||!token.bytes().all(|b|b.is_ascii_alphanumeric()){return Err("invalid token".into());}let port:u16=std::env::var("NODE_PORT").unwrap_or("18190".into()).parse()?;let app=App{token:Arc::new(token),snapshot:Arc::new(RwLock::new(snapshot(None,cpu())))};let state=app.snapshot.clone();tokio::spawn(async move{let mut prev=cpu();loop{tokio::time::sleep(Duration::from_secs(5)).await;let now=cpu();let next=snapshot(prev,now);if let Ok(mut v)=state.write(){*v=next;}prev=now;}});let listener=tokio::net::TcpListener::bind(SocketAddr::from(([127,0,0,1],port))).await?;axum::serve(listener,Router::new().route("/v1/metrics",get(metrics)).with_state(app)).await?;Ok(())}
