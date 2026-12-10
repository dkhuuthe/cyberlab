use serde_json::{json,Value};
use std::{fs,path::Path,process::Command};
fn number(s:&str)->Option<f64>{s.trim().parse::<f64>().ok().filter(|v|v.is_finite() && *v>=0.0)}
fn read(p:&Path)->Option<f64>{number(&fs::read_to_string(p).ok()?)}
fn nvidia()->Vec<Value>{
 let Ok(o)=Command::new("/usr/bin/timeout").args(["-k","1s","3s","/usr/bin/nvidia-smi","--query-gpu=index,utilization.gpu,memory.total,memory.used,temperature.gpu,power.draw","--format=csv,noheader,nounits"]).output() else{return vec![]};
 if !o.status.success()||o.stdout.len()>65536{return vec![]}
 String::from_utf8_lossy(&o.stdout).lines().take(16).filter_map(|l|{let v:Vec<_>=l.split(',').collect();if v.len()!=6{return None} Some(json!({"vendor":"nvidia","id":v[0].trim(),"utilization_percent":number(v[1]),"vram_total_mib":number(v[2]),"vram_used_mib":number(v[3]),"temperature_c":number(v[4]),"power_w":number(v[5])}))}).collect()
}
pub fn collect()->Vec<Value>{let mut out=nvidia();if let Ok(entries)=fs::read_dir("/sys/class/drm"){for e in entries.flatten().take(128){let name=e.file_name().to_string_lossy().into_owned();if !name.strip_prefix("card").map(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_digit())).unwrap_or(false){continue}let p=e.path().join("device");if fs::read_to_string(p.join("vendor")).unwrap_or_default().trim()!="0x1002"{continue}let hw=fs::read_dir(p.join("hwmon")).ok().and_then(|mut x|x.find_map(Result::ok)).map(|x|x.path());out.push(json!({"vendor":"amd","id":name,"utilization_percent":read(&p.join("gpu_busy_percent")),"vram_total_mib":read(&p.join("mem_info_vram_total")).map(|x|x/1048576.0),"vram_used_mib":read(&p.join("mem_info_vram_used")).map(|x|x/1048576.0),"temperature_c":hw.as_ref().and_then(|h|read(&h.join("temp1_input"))).map(|x|x/1000.0),"power_w":hw.as_ref().and_then(|h|read(&h.join("power1_average")).or_else(||read(&h.join("power1_input")))).map(|x|x/1000000.0)}));if out.len()>=16{break}}}out.truncate(16);out}
