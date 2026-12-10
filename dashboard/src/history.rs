use rusqlite::{Connection,params};
use serde_json::{Value,json};
use std::path::Path;
pub fn open(path:&Path)->rusqlite::Result<Connection>{let c=Connection::open(path)?;c.busy_timeout(std::time::Duration::from_secs(3))?;c.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS events(source TEXT NOT NULL, ts INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY(source,ts,body)); CREATE INDEX IF NOT EXISTS events_ts ON events(ts);")?;let page:i64=c.query_row("PRAGMA page_size",[],|r|r.get(0))?; c.pragma_update(None,"max_page_count",config("HISTORY_MAX_MIB",512,128,2048)*1048576/page)?; Ok(c)}
#[cfg(test)]
pub fn ingest(c:&mut Connection,v:&Value)->rusqlite::Result<()> {let tx=c.transaction()?;let now=v["timestamp"].as_i64().unwrap_or(0);let cutoff=now-7*86400;tx.execute("DELETE FROM events WHERE ts < ?1",[cutoff])?;if let Some(data)=v["data"].as_object(){let mut st=tx.prepare("INSERT OR IGNORE INTO events VALUES (?1,?2,?3)")?;for (source,rows) in data{if let Some(rows)=rows.as_array(){for r in rows{if let Some(ts)=r["timestamp"].as_i64().or_else(||r["snapshot_timestamp"].as_i64()){if ts>=cutoff&&ts<=now+300{st.execute(params![source,ts,r.to_string()])?;}}}}}}tx.commit()}
pub fn query(c:&Connection,source:&str,hours:i64,now:i64)->rusqlite::Result<Value>{let mut st=c.prepare("SELECT body FROM events WHERE source=?1 AND ts>=?2 ORDER BY ts DESC LIMIT 1000")?;let rows=st.query_map(params![source,now-hours*3600],|r|r.get::<_,String>(0))?;let mut data=Vec::new();for row in rows{if let Ok(v)=serde_json::from_str::<Value>(&row?){data.push(v)}}Ok(json!({"source":source,"hours":hours,"data":data,"limit":1000}))}
#[cfg(test)]mod tests{use super::*;#[test]fn dedup(){let mut c=open(Path::new(":memory:")).unwrap();let v=json!({"timestamp":100,"data":{"alerts":[{"timestamp":99,"type":"TEST"}]}});ingest(&mut c,&v).unwrap();ingest(&mut c,&v).unwrap();assert_eq!(query(&c,"alerts",1,100).unwrap()["data"].as_array().unwrap().len(),1);}}
// Bounded reads; checkpoint and event inserts share one transaction.
pub fn incremental(c:&mut Connection,dir:&Path,sources:&[&str],now:i64)->rusqlite::Result<Value> {
 use std::io::{Read,Seek,SeekFrom}; use std::os::unix::fs::MetadataExt;
 c.execute_batch("CREATE TABLE IF NOT EXISTS cursors(source TEXT PRIMARY KEY, dev INTEGER, ino INTEGER, pos INTEGER);")?;
 let cutoff=now-7*86400;
 let mut removed=0usize;
 // Commit retention independently of ingestion. Never evict alerts under pressure.
 for _ in 0..8 { let n=c.execute("DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE ts < ?1 ORDER BY ts LIMIT 1000)",[cutoff])?; removed+=n; if n<1000 {break;} }
 removed+=cleanup(c,false)?;
 let mut status=serde_json::Map::new();
 for &source in sources {
 let mut attempt=|| -> rusqlite::Result<&str> {
 let tx=c.transaction()?;
  let mut f=match std::fs::File::open(dir.join(format!("{source}.jsonl"))){Ok(f)=>f,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok("missing"),Err(e)=>return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))};
  let ioerr=|e:std::io::Error|rusqlite::Error::ToSqlConversionFailure(Box::new(e));
  let m=f.metadata().map_err(ioerr)?;let dev=m.dev() as i64;let ino=m.ino() as i64;
  use rusqlite::OptionalExtension;
  let old:Option<(i64,i64,i64)>=tx.query_row("SELECT dev,ino,pos FROM cursors WHERE source=?1",[source],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
  let pos=old.filter(|&(d,i,p)|d==dev&&i==ino&&p>=0&&p as u64<=m.len()).map_or(0,|x|x.2 as u64);
  f.seek(SeekFrom::Start(pos)).map_err(ioerr)?;let mut b=Vec::new();f.take(1024*1024).read_to_end(&mut b).map_err(ioerr)?;
  let consumed=b.iter().rposition(|&x|x==b'\n').map_or(0,|i|i+1);
  if consumed==0&&b.len()==1024*1024{return Err(rusqlite::Error::InvalidQuery)}
  for line in b[..consumed].split(|&x|x==b'\n'){if let Ok(v)=serde_json::from_slice::<Value>(line){if let Some(ts)=v["timestamp"].as_i64().or_else(||v["snapshot_timestamp"].as_i64()){if ts>=cutoff&&ts<=now+300{tx.execute("INSERT OR IGNORE INTO events VALUES (?1,?2,?3)",params![source,ts,v.to_string()])?;}}}}
  tx.execute("INSERT INTO cursors VALUES (?1,?2,?3,?4) ON CONFLICT(source) DO UPDATE SET dev=excluded.dev,ino=excluded.ino,pos=excluded.pos",params![source,dev,ino,(pos+consumed as u64) as i64])?;
 tx.commit()?; Ok("ok")
 };
 let result=attempt();
 drop(attempt);
 // Retry on next collector cycle; failed transaction leaves cursor unchanged.
 if matches!(&result,Err(rusqlite::Error::SqliteFailure(e,_)) if e.code==rusqlite::ErrorCode::DiskFull) {
   match cleanup(c,true) {Ok(n)=>removed+=n,Err(e)=>eprintln!("history recovery: {e}")}
 }
 match result { Ok(v)=>{status.insert(source.into(),json!(v));}, Err(e)=>{eprintln!("history source={source}: {e}");status.insert(source.into(),json!("error"));} }
 } if removed>0 {eprintln!("history cleanup removed={removed}");} Ok(Value::Object(status))
}
#[cfg(test)]
#[test]
fn isolated_source_failure() {
 let dir=std::env::temp_dir().join(format!("cyberlab-history-{}",std::process::id()));
 std::fs::create_dir(&dir).unwrap();
 std::fs::write(dir.join("bad.jsonl"),vec![b'x';1024*1024]).unwrap();
 std::fs::write(dir.join("capture_stats.jsonl"),b"{\"timestamp\":99}\n").unwrap();
 let mut c=open(Path::new(":memory:")).unwrap();
 let result=incremental(&mut c,&dir,&["bad","capture_stats","absent"],100).unwrap();
 assert_eq!(result["bad"],"error"); assert_eq!(result["capture_stats"],"ok"); assert_eq!(result["absent"],"missing");
 assert_eq!(query(&c,"capture_stats",1,100).unwrap()["data"].as_array().unwrap().len(),1);
 std::fs::remove_dir_all(dir).unwrap();
}

fn config(key:&str,default:i64,min:i64,max:i64)->i64 {std::env::var(key).ok().and_then(|v|v.parse::<i64>().ok()).filter(|v|(*v>=min)&&(*v<=max)).unwrap_or(default)}
fn pages(c:&Connection)->rusqlite::Result<(i64,i64,i64,i64)> {
 let get=|q:&str|c.query_row(q,[],|r|r.get::<_,i64>(0));
 Ok((get("PRAGMA page_count")?,get("PRAGMA freelist_count")?,get("PRAGMA max_page_count")?,get("PRAGMA page_size")?))
}
fn cleanup(c:&Connection,force:bool)->rusqlite::Result<usize>{
 let (p,f,m,_)=pages(c)?;
 if !force && (p-f)*100<m*90 {return Ok(0)}
 let mut total=0;
 for _ in 0..16 {
  let (p,f,m,_)=pages(c)?; if (p-f)*100<=m*75 {break;}
  let n=c.execute("DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE source NOT IN ('alerts','rule_stats') ORDER BY ts LIMIT 1000)",[])?;
  total+=n; if n==0 {break;}
 }
 Ok(total)
}
pub fn storage(c:&Connection,path:&Path)->rusqlite::Result<Value>{
 let (p,f,m,s)=pages(c)?; let used=(p-f)*100/m.max(1);
 let wal=std::fs::metadata(format!("{}-wal",path.display())).ok().map(|x|x.len());
 Ok(json!({"page_count":p,"freelist_count":f,"max_page_count":m,"page_size":s,"allocated_bytes":p*s,"used_page_bytes":(p-f)*s,"capacity_bytes":m*s,"wal_bytes":wal,"used_percent":used,"status":if used>=90{"critical"}else if used>=80{"warning"}else{"ok"}}))
}
#[cfg(test)]
#[test]
fn pressure_preserves_alerts(){
 let c=open(Path::new(":memory:")).unwrap();
 c.execute("INSERT INTO events VALUES ('alerts',1,'protected')",[]).unwrap();
 for i in 0..200 {c.execute("INSERT INTO events VALUES ('dns',?1,?2)",params![i,"x".repeat(4096)]).unwrap();}
 let (p,_,_,_)=pages(&c).unwrap(); c.pragma_update(None,"max_page_count",p).unwrap();
 assert!(cleanup(&c,false).unwrap()>0);
 assert_eq!(c.query_row("SELECT count(*) FROM events WHERE source='alerts'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
 assert!(pages(&c).unwrap().1>0);
}
