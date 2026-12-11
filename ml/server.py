import graph_analyst
import evidence_graph
import investigation_lifecycle
import investigation_storage
import unified_investigations
import wifi_reports
import wifi_baseline
import wifi_analysis
import wifi_risk
import wifi_soc
import task_center
import investigation_history
import file_investigation
import file_threat
import payload_intel
import packet_api
import soc
import network
import access
import net_history
import learning
import advanced
import os,json,secrets,hmac,subprocess,threading,sys,time,re,csv,math,shutil,zipfile,tempfile,signal
from pathlib import Path
from http.server import HTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlsplit,parse_qs
from collections import Counter
import sqlite3
from contextlib import closing
from train import load,split
from diagnostics import History, failure
import analyst
import adaptive
import incident
import attack_chain
import identity
import cases
import workflow
import hunting
import manager
import distributed
import nodes
import runtime
import resources
analysis_state={"state":"idle"}
analysis_lock=threading.Lock()
payload_state={"state":"idle"}
file_ai_state={"state":"idle"}
response_ai_state={"state":"idle"}
graph_state={"state":"idle"}
def llm_busy():return graph_state["state"]=="running" or analysis_state["state"]=="running" or payload_state["state"]=="running" or file_ai_state["state"]=="running" or response_ai_state["state"]=="running"
def graph_worker(b,backend,model,config,server,ident):
    try:
        with distributed.use(server):result=graph_analyst.narrative(b,backend,model,config)
    except Exception:result={'state':'failed','error':'Graph inference failed; check model/backend'}
    with analysis_lock:
        try:investigation_lifecycle.finish(ROOT,ident,result)
        except Exception:result.update(state='failed',history_error='Report persistence failed')
        graph_state.update(result)

def response_ai_worker(b,backend,model,config,server,ident,revision):
    import response_ai
    try:
        with distributed.use(server): plan=response_ai.generate(b,backend,model,config)
        try:current,_=response_ai.evidence(ROOT,ident)
        except Exception:raise response_ai.Diagnostic('CASE_UNAVAILABLE','case_revision') from None
        if current!=revision:raise response_ai.Diagnostic('CASE_CHANGED','case_revision')
        result=dict(state='done',plan=plan,stage='complete')
    except response_ai.Diagnostic as e:
        result=dict(state='failed',error=e.code,stage=e.stage)
        print('AI Response:',e.stage,e.code,flush=True)
    except Exception as e:
        result=dict(state='failed',error='INTERNAL_ERROR',stage='internal',error_type=type(e).__name__)
        print('AI Response internal:',type(e).__name__,flush=True)
    with analysis_lock:
        result={**response_ai_state,**result,"finished":int(time.time())}
        try:
            import response_control
            response_control.Store(ROOT).save(result)
        except Exception as e:
            result.update(state='failed',error='HISTORY_WRITE_FAILED',stage='history');result.pop('plan',None)
            print('Response history:',type(e).__name__,flush=True)
        response_ai_state.update(result)
def file_ai_worker(b,backend,model,config,server):
    try:
        metrics={}
        with distributed.use(server):text=file_investigation.narrative(b,backend,model,config,metrics)
        result=dict(state="done",text=text,metrics=metrics)
    except Exception:result=dict(state="failed",error="File AI inference failed; check backend")
    with analysis_lock:
        file_ai_state.update(result,finished=int(time.time()))
        try:investigation_history.save(ROOT,dict(file_ai_state))
        except Exception:file_ai_state['history_error']='Report persistence failed' 
def analyze_worker(snapshot,backend,model,config=None,server="local"):
    with distributed.use(server):
        return analyze_on_server(snapshot,backend,model,config,server)
def analyze_on_server(snapshot,backend,model,config,server):
    try:
        metrics={}
        # Fail over only on discovery failure, before sending evidence.
        try: available=analyst.models(backend)
        except (OSError,ValueError,KeyError): available=[]
        if model not in available and server!='local':
            fallback=distributed.profiles()[server].get('fallback')
            if fallback and distributed.profiles()[fallback]['backend']==backend:
                distributed.selected.set(fallback);server=fallback
        result={"state":"done","text":analyst.narrative(snapshot,backend,model,config,metrics),"timestamp":snapshot["timestamp"],"metrics":metrics}
    except Exception as e:
        result={"state":"failed","error":runtime.describe_error(e)}
    with analysis_lock:
        analysis_state.pop("started",None)
        if result.get("state")=="done" and (metrics.get("output_truncated") or metrics.get("output_limit_reached")):result["state"]="partial"
        analysis_state.update(result,backend=backend,model=model,server=server)
        try:investigation_lifecycle.finish(ROOT,analysis_state['report_id'],dict(analysis_state))
        except Exception:analysis_state['history_error']='Report persistence failed' 

def wifi_worker(b,backend,model,config,server,report_id):
    try:
        metrics={}
        with distributed.use(server):text=wifi_analysis.narrative(b,backend,model,config,metrics)
        result=dict(state='done' if metrics['report_complete'] else 'partial',text=wifi_analysis.verified_summary(b)+'\n\nAI (tham khảo): '+text,metrics=metrics)
    except Exception as e:result=dict(state='failed',error=runtime.describe_error(e),text=wifi_analysis.verified_summary(b)+'\nAI failed: '+runtime.describe_error(e))
    try:
        wifi_reports.Store(ROOT).finish(report_id,result)
        result['persisted']=True
    except (OSError,sqlite3.Error,ValueError):
        result.update(persisted=False,storage_error='Report not saved; copy current output')
    with analysis_lock:
        analysis_state.pop('started',None);analysis_state.update(result)

def payload_worker(b,backend,model,config,server):
    try:
        metrics={}
        with distributed.use(server):text=payload_intel.narrative(b,backend,model,config,metrics)
        result={'state':'partial' if metrics.get('output_truncated') or metrics.get('output_limit_reached') else 'done','text':text,'metrics':metrics}
    except Exception as e:result={'state':'failed','error':runtime.describe_error(e)}
    with analysis_lock:
        payload_state.pop('started',None);payload_state.update(result,finished=int(time.time()))
        try:investigation_lifecycle.finish(ROOT,payload_state['investigation_id'],{k:v for k,v in payload_state.items() if k!='evidence'})
        except Exception:payload_state['history_error']='Report persistence failed'


def lifecycle_worker(backend,model,action,server="local"):
    with distributed.use(server):
        return lifecycle_on_server(backend,model,action)
def lifecycle_on_server(backend,model,action):
    try:
        manager.lifecycle(backend,model,action); result={'state':'done','text':action+' request accepted; refresh registry to verify status'}
    except Exception as e:result={'state':'failed','error':runtime.describe_error(e)}
    with analysis_lock:analysis_state.update(result)

ROOT=Path(os.environ.get('ML_STATE','/var/lib/cyberlab-ml')); BASE=Path(__file__).resolve().parent
DB=str(ROOT/'telemetry.sqlite')
netstore=net_history.History(ROOT/'network-history.sqlite')
os.umask(0o077); ROOT.mkdir(exist_ok=True)
KEY=ROOT/'device.key'
if not KEY.exists():
    with KEY.open('xb') as f:f.write(secrets.token_bytes(32))
TOKENS=json.loads(Path(os.environ.get('ML_TOKENS','/etc/cyberlab/ml-tokens.json')).read_text())
if any(not isinstance(TOKENS.get(k),str) or len(TOKENS[k])<32 for k in ('admin','viewer')) or TOKENS['admin']==TOKENS['viewer']:raise ValueError('invalid tokens')
DAYS={k:int(os.environ.get('ML_'+k.upper()+'_DAYS',v)) for k,v in [('dataset',30),('model',90)]}
if any(not 0<=v<=3650 for v in DAYS.values()):raise ValueError('invalid retention')
lock=threading.RLock(); job={'state':'idle'}; process=None; cancelled=False
from bridge import Bridge
bridge=Bridge(DB,os.environ.get("ML_LOGS","/var/log/rust-ids"),KEY)
from live import Live
live=Live(ROOT,DB,KEY)
from risk import Risk
risk=Risk(ROOT,DB,KEY)
live.sink=risk.save
from diagnostics import readiness
history=History(ROOT/'jobs.sqlite')
META={'dataset':'manifest.json','model':'model.json'}
def artifact(ident,kind=None):
    if not isinstance(ident,str) or not re.fullmatch(r'(dataset|model)-[0-9]+',ident):raise ValueError('invalid artifact ID')
    k=ident.split('-')[0]; p=ROOT/ident
    if kind and k!=kind:raise ValueError('wrong artifact type')
    if p.is_symlink() or not p.is_dir():raise ValueError('artifact missing')
    return p

def entries(kind):
    out=[]
    for p in ROOT.glob(kind+'-*'):
        try:
            p=artifact(p.name,kind)
            if busy() and p.name==job.get('output'):continue
            m=json.loads((p/META[kind]).read_text()); out.append({'id':p.name,'metadata':m,'created':p.stat().st_mtime})
        except (OSError,ValueError):pass
    return sorted(out,key=lambda x:x['created'],reverse=True)

def busy():return job['state'] in ('running','cancelling')
def cleanup():
    with lock:
        if busy():return []
        removed=[]
        for k,days in DAYS.items():
            if not days:continue
            # Always retain newest complete artifact of each type.
            keep={x['id'] for x in entries(k)[:1]}
            for p in ROOT.glob(k+'-*'):
                try:
                    p=artifact(p.name,k)
                    if p.name != live.active and p.name not in keep and time.time()-p.stat().st_mtime>days*86400:
                       shutil.rmtree(p);removed.append(p.name)
                except (OSError,ValueError):continue
        return removed

def run(args,output):
    global job,process
    result={**job,'state':'failed','output':output}
    result.setdefault('started',time.time())
    err=tempfile.TemporaryFile()
    try:
        with lock:
            if cancelled:raise InterruptedError()
            process=subprocess.Popen([sys.executable,*args],stdout=subprocess.DEVNULL,stderr=err,start_new_session=True,env={**os.environ,'OMP_NUM_THREADS':'1','OPENBLAS_NUM_THREADS':'1','MKL_NUM_THREADS':'1'})
        try:rc=process.wait(timeout=600)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid,signal.SIGKILL);process.wait();raise
        result.update(state='done' if rc==0 else 'failed',exit=rc)
        if rc:
            err.seek(0);result['error']=failure(err.read(65536).decode(errors='replace'),rc)
            print('Job failed:',output,result['error'],file=sys.stderr,flush=True)
    except Exception as e:result['error']='Job timed out (600 seconds)' if isinstance(e,subprocess.TimeoutExpired) else type(e).__name__
    finally:
        with lock:
            if cancelled:result['state']='cancelled'
            if result['state']!='done':
                try:shutil.rmtree(artifact(output))
                except (OSError,ValueError):pass
            err.close();result['finished']=time.time();result['duration']=round(result['finished']-result['started'],2)
            process=None;job=result
            history.save(result)

def cancel():
    global cancelled
    with lock:
        if not busy():raise ValueError('no active job')
        cancelled=True;job['state']='cancelling'
        if process and process.poll() is None:
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass

def page(p,offset,limit,search):
    rows=[];total=0
    with p.open(newline='') as f:
        r=csv.DictReader(f)
        for row in r:
            if search and not any(search.lower() in str(v).lower() for v in row.values()):continue
            if offset<=total<offset+limit:rows.append(row)
            total+=1
        return {'columns':r.fieldnames,'rows':rows,'total':total}

def scores(p):
    vals=[]; top=[]
    with p.open(newline='') as f:
        for r in csv.DictReader(f):
            v=float(r['score'])
            if math.isfinite(v):vals.append(v);top.append(r)
    if not vals:return {'bins':[],'top':[],'count':0}
    lo=min(vals);hi=max(vals);width=(hi-lo)/20 or 1
    bins=[0]*20
    for v in vals:bins[min(19,int((v-lo)/width))]+=1
    return {'bins':[{'start':lo+i*width,'end':lo+(i+1)*width,'count':n} for i,n in enumerate(bins)],'top':sorted(top,key=lambda r:float(r['score']),reverse=True)[:30],'count':len(vals)}

class Handler(BaseHTTPRequestHandler):
    def headers_out(self,status,typ,n,filename=None):
        self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(n));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        if filename:self.send_header('Content-Disposition',f'attachment; filename="{filename}"')
        self.end_headers()
    def reply(self,status,data,html=False):
        b=data if html else json.dumps(data,allow_nan=False).encode();self.headers_out(status,'text/html; charset=utf-8' if html else 'application/json',len(b));self.wfile.write(b)
    def guard(self):
        host=self.headers.get('Host');return host in ('127.0.0.1:18082','localhost:18082') and self.headers.get('Origin') in (None,'http://'+host)
    def role(self):
        t=self.headers.get('Authorization','');return next((k for k in ('admin','viewer') if hmac.compare_digest(t.encode(),('Bearer '+TOKENS[k]).encode())),None)
    def download(self,p,fmt):
        names={'csv':'features.csv','jsonl':'features.jsonl','manifest':'manifest.json'}
        if fmt in names:
            f=p/names[fmt]
            with f.open('rb') as src:
                self.headers_out(200,'application/octet-stream',f.stat().st_size,p.name+'-'+names[fmt]);shutil.copyfileobj(src,self.wfile)
        elif fmt=='zip':
            with tempfile.TemporaryFile() as tmp:
                with zipfile.ZipFile(tmp,'w',zipfile.ZIP_DEFLATED) as z:
                    for n in names.values():z.write(p/n,n)
                size=tmp.tell();tmp.seek(0);self.headers_out(200,'application/zip',size,p.name+'.zip');shutil.copyfileobj(tmp,self.wfile)
        else:raise ValueError('invalid format')
    def labels(self,inventory=None):
        try:
            if inventory is None:
                code,inventory=soc.fetch('ids')
                if code!=200:return {}
            return identity.resolve(inventory,KEY.read_bytes())
        except Exception:return {}
    def investigation(self,device):
        return identity.enrich(incident.investigate(risk.snapshot(),device),self.labels())
    def do_GET(self):
        import incident_response
        if not self.guard():return self.reply(403,{'error':'host/origin'})
        u=urlsplit(self.path);q=parse_qs(u.query);get=lambda k,d='':q.get(k,[d])[0]
        if u.path=='/':return self.reply(200,(BASE/'index.html').read_bytes(),True)
        role=self.role()
        if not role:return self.reply(401,{'error':'token required'})
        if u.path=='/api/cases/workflow':
            try:return self.reply(200,workflow.Store(ROOT).get(get('case_id')))
            except (ValueError,TypeError):return self.reply(400,{'error':'invalid case'})
            except sqlite3.Error:return self.reply(503,{'error':'workflow storage unavailable'})
        if u.path in ('/api/investigations/storage','/api/cases/export'):
            try:return self.reply(200,investigation_storage.status(ROOT) if u.path.endswith('/storage') else investigation_storage.export(ROOT,get('case_id')))
            except ValueError:return self.reply(400,{'error':'invalid case or export limit'})
            except (sqlite3.Error,OSError):return self.reply(503,{'error':'storage unavailable'})
        if u.path=='/api/cases/graph/analysis':
            try:
                ident=get('id')
                if ident:
                    r=unified_investigations.query(ROOT,'graph',ident)
                    return self.reply(200 if r else 404,r or {'error':'not found'})
                return self.reply(200,dict(graph_state))
            except ValueError:return self.reply(400,{'error':'invalid report'})
        if u.path=='/api/cases/graph':
            try:return self.reply(200,evidence_graph.build(ROOT,get('case_id')))
            except ValueError:return self.reply(400,{'error':'invalid case'})
            except sqlite3.Error:return self.reply(503,{'error':'storage unavailable'})
        if u.path=='/api/investigations/timeline':
            try:return self.reply(200,investigation_lifecycle.timeline(ROOT,get('case_id')))
            except ValueError:return self.reply(400,{'error':'invalid case'})
            except sqlite3.Error:return self.reply(503,{'error':'storage unavailable'})
        if u.path=='/api/investigations':
            try:
                data=unified_investigations.query(ROOT,get('kind','all'),get('id'),get('state'),get('q'))
                return self.reply(200 if data is not None else 404,data if data is not None else {'error':'not found'})
            except ValueError:return self.reply(400,{'error':'invalid query'})
        if u.path=='/api/wifi/reports':
            try:
                store=wifi_reports.Store(ROOT); ident=get('id')
                data=store.get(ident) if ident else store.list()
                return self.reply(200 if data is not None else 404,data if data is not None else {'error':'not found'})
            except ValueError:return self.reply(400,{'error':'invalid id'})
            except (OSError,sqlite3.Error):return self.reply(503,{'error':'report storage unavailable'})
        if u.path=='/api/wifi/baseline':
            try:return self.reply(200,wifi_baseline.Store(ROOT).get())
            except (OSError,sqlite3.Error):return self.reply(503,{'error':'Baseline unavailable'})
        if u.path in ('/api/wifi/heatmap','/api/wifi/risk-history','/api/wifi/analysis'):
            try:
                if u.path.endswith('heatmap'):return self.reply(200,wifi_analysis.heatmap(ROOT,int(get('hours','24'))))
                if u.path.endswith('risk-history'):return self.reply(200,wifi_analysis.History(ROOT).get(int(get('hours','24')),get('device')))
                b=wifi_analysis.briefing(wifi_risk.snapshot(risk.snapshot(),ROOT,KEY.read_bytes()),root=ROOT)
                return self.reply(200,{'evidence':b,'findings':wifi_analysis.findings(b)})
            except ValueError:return self.reply(400,{'error':'invalid query'})
            except (OSError,sqlite3.Error):return self.reply(503,{'error':'history unavailable'})
        if u.path in ('/api/wifi','/api/wifi/history'):
            try:
                if u.path=='/api/wifi':return self.reply(200,wifi_soc.enrich(wifi_soc.read(),self.labels(),KEY.read_bytes()))
                return self.reply(200,wifi_soc.Store(ROOT).history(int(get('hours','24')),get('mac').lower()))
            except ValueError:return self.reply(400,{'error':'invalid WiFi query'})
            except (OSError,sqlite3.Error):return self.reply(503,{'error':'WiFi history unavailable'})
        if u.path=='/api/response/control':
            import response_control
            try:return self.reply(200,response_control.Store(ROOT).get())
            except sqlite3.Error:return self.reply(503,{'error':'response history unavailable'})
        if u.path=='/api/response/ai':
            with analysis_lock:return self.reply(200,dict(response_ai_state))
        if u.path=='/api/response':
            try:return self.reply(200,incident_response.Store(ROOT).get())
            except sqlite3.Error:return self.reply(503,{'error':'response database unavailable'})
        if u.path=='/api/tasks':
            with lock: ml=dict(job)
            with analysis_lock: a,p,f=map(dict,(analysis_state,payload_state,file_ai_state))
            capture=None
            if role=='admin':
                try:capture=packet_api.control({'action':'status'})
                except Exception:pass
            return self.reply(200,task_center.snapshot(role,ml,a,p,f,capture))
        if u.path.startswith('/api/packet/'):
            if role!='admin':return self.reply(403,{'error':'admin required'})
            try:
                if u.path=='/api/packet/status':return self.reply(200,packet_api.control({'action':'status'}))
                if u.path=='/api/packet/files':return self.reply(200,packet_api.files(get('id')))
                if u.path=='/api/packet/file-threat/history':return self.reply(200,file_threat.history(ROOT/'file-threat.sqlite'))
                if u.path=='/api/packet/file-threat/ai/status':
                    with analysis_lock:return self.reply(200,dict(file_ai_state))
                if u.path=='/api/packet/file-threat/ai/history':return self.reply(200,investigation_history.history(ROOT,int(get('page','0'))))
                if u.path=='/api/packet/streams':return self.reply(200,packet_api.streams(get('id'),int(get('stream','0'))))
                if u.path=='/api/packet/dpi/ai/status':
                    with analysis_lock:
                        status=dict(payload_state)
                        if 'started' in status:status['elapsed_seconds']=round(time.monotonic()-status.pop('started'),1)
                    return self.reply(200,status)
                if u.path=='/api/packet/dpi/history':return self.reply(200,{'reports':payload_intel.history(ROOT)})
                if u.path=='/api/packet/dpi':return self.reply(200,packet_api.dpi(get('id')))
                if u.path=='/api/packet/inspect':return self.reply(200,packet_api.inspect(get('id'),int(get('offset','0')),get('detail')=='1'))
                if u.path=='/api/packet/download':
                    if packet_api.control({'action':'status'})['active']==get('id'):raise ValueError('stop capture first')
                    with packet_api.path(get('id')).open('rb') as f:
                        self.headers_out(200,'application/octet-stream',os.fstat(f.fileno()).st_size,'capture-'+get('id')+'.pcap');shutil.copyfileobj(f,self.wfile);return
                return self.reply(404,{'error':'not found'})
            except (ValueError,OSError,subprocess.SubprocessError):return self.reply(400,{'error':'packet request unavailable or invalid'})
        if u.path in ('/api/soc/ids','/api/soc/rules','/api/soc/audit'):
            source=u.path.rsplit('/',1)[1]
            status,data=soc.fetch(source,self.headers.get('X-Rule-Token'))
            if source=='ids' and status==200: data=identity.monitor(data,self.labels(data),KEY.read_bytes())
            return self.reply(status,data)
        if u.path=='/api/gateway':
            if role!='admin':return self.reply(403,{'error':'admin required'})
            try:return self.reply(200,access.request({'action':'gateway_status'}))
            except Exception:return self.reply(503,{'error':'gateway unavailable'})
        if u.path in ('/api/access','/api/access/overview'):
            try:return self.reply(200,access.request({'action':'overview' if u.path.endswith('/overview') else 'status'}))
            except Exception:return self.reply(503,{'error':'Access broker not enabled'})
        if u.path=='/api/network/history':
            try:
                hours=int(get('hours','24'))
                if not 1<=hours<=168:raise ValueError()
            except ValueError:return self.reply(400,{'error':'Invalid hours'})
            try:return self.reply(200,netstore.query(hours,int(time.time())))
            except Exception:return self.reply(503,{'error':'Network history unavailable'})
        if u.path=='/api/network':
            code,snapshot=soc.fetch('ids')
            if code!=200:return self.reply(code,snapshot)
            try:
                try: risks=risk.snapshot()
                except Exception: risks={}
                result=network.build(snapshot,risks,KEY.read_bytes())
                access.names(snapshot,result['nodes'],KEY.read_bytes())
                return self.reply(200,result)
            except Exception:return self.reply(503,{'error':'Network snapshot unavailable'})
        if u.path=='/api/nodes':
            snap=nodes.monitor.snapshot();return self.reply(200,{**snap,'recommendations':resources.recommend(snap['nodes']),'runtime':runtime.monitor.snapshot()})
        if u.path=='/api/nodes/history':
            ident=parse_qs(u.query).get('node',[''])[0]
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}',ident):return self.reply(400,{'error':'Invalid node'})
            try:return self.reply(200,resources.history.query(ident))
            except Exception:return self.reply(503,{'error':'History unavailable'})
        if u.path=='/api/llm/servers':
            try:return self.reply(200,{'servers':distributed.public()})
            except Exception:return self.reply(503,{'error':'Invalid server registry'})
        distributed.selected.set(get('server','local'))
        if u.path in ('/api/llm/settings','/api/llm/registry','/api/llm/resources'):
            try:return self.reply(200,manager.settings(ROOT) if u.path.endswith('settings') else manager.registry(get('backend')) if u.path.endswith('registry') else manager.host_stats())
            except Exception:return self.reply(503,{'error':'LLM manager unavailable'})
        if u.path=='/api/analyst/models':
            try:return self.reply(200,{'models':analyst.models(get('backend'))})
            except Exception:return self.reply(503,{'error':'Local backend unavailable or invalid response'})
        try:
            with lock:
                if u.path=='/api/analyst':return self.reply(200,analyst.report(risk.snapshot()))
                if u.path=='/api/analyst/status':
                    with analysis_lock:
                        status=dict(analysis_state)
                        if status.get("kind")=="dpi" and role!="admin":return self.reply(403,{"error":"admin required"})
                        if status.get("state")=="running" and "started" in status:status["elapsed_seconds"]=round(time.monotonic()-status.pop("started"),1)
                        return self.reply(200,status)
                if u.path=='/api/learning':return self.reply(200,learning.read(ROOT))
                if u.path=='/api/jobs':return self.reply(200,{'jobs':history.list()})
                if u.path=='/api/readiness':return self.reply(200,readiness(artifact(get('id'),'dataset'),DB))
                if u.path=='/api/health':return self.reply(200,bridge.status())
                if u.path in ('/api/incidents','/api/risk','/api/chains'):
                    report=attack_chain.analyze(risk.snapshot(),get('device')) if u.path=='/api/chains' else incident.investigate(risk.snapshot(),get('device')) if u.path=='/api/incidents' else risk.snapshot()
                    try:
                        code,inventory=soc.fetch('ids')
                        labels=identity.resolve(inventory,KEY.read_bytes()) if code==200 else {}
                    except Exception: labels={}
                    if u.path=='/api/risk':
                        report=wifi_risk.snapshot(report,ROOT,KEY.read_bytes())
                        for station in report['wifi_stations']:
                            label=labels.get(station['device_id'],{})
                            station.update(hostname=label.get('hostname'),ip=label.get('ip'),identity_as_of=label.get('identity_as_of'))
                    return self.reply(200,identity.enrich(report,labels))
                if u.path=='/api/ml-history':return self.reply(200,{'rows':risk.history(int(time.time()))})
                if u.path=='/api/live':return self.reply(200,identity.enrich(live.status(),self.labels()))
                if u.path=='/api/hunt':return self.reply(200,hunting.search(ROOT,DB,KEY.read_bytes(),self.labels(),get('field','any'),get('query'),int(get('hours','24')),get('source','all')))
                if u.path=='/api/cases':return self.reply(200,cases.Store(ROOT).get(get('id')))
                if u.path=='/api/status':
                    ds=entries('dataset');ms=entries('model');size=sum(f.stat().st_size for p in ROOT.iterdir() if p.is_dir() and not p.is_symlink() for f in p.iterdir() if f.is_file() and not f.is_symlink());return self.reply(200,{'role':role,'job':job,'datasets':ds,'models':ms,'retention':DAYS,'storage_bytes':size,'free_bytes':shutil.disk_usage(ROOT).free})
                if u.path in ('/api/preview','/api/download'):
                    p=artifact(get('id'),'dataset')
                    if not (p/'manifest.json').is_file():raise ValueError('incomplete dataset')
                    if u.path.endswith('download'):return self.download(p,get('format'))
                    offset=int(get('offset','0'));limit=int(get('limit','50'));search=get('search')
                    if not 0<=offset<=100000 or not 1<=limit<=100 or len(search)>128:raise ValueError('invalid pagination')
                    return self.reply(200,page(p/'features.csv',offset,limit,search))
                if u.path=='/api/scores':return self.reply(200,scores(artifact(get('id'),'model')/'scores.csv'))
        except __import__('sqlite3').Error as e:
            print('SQLite request failure:',type(e).__name__,file=sys.stderr,flush=True);return self.reply(503,{'error':'local telemetry database unavailable'})
        except (ValueError,OSError,KeyError) as e:return self.reply(400,{'error':'invalid or unavailable artifact/request'})
        self.reply(404,{'error':'not found'})
    def do_POST(self):
        global job,cancelled
        if not self.guard() or self.role()!='admin':return self.reply(403,{'error':'admin required'})
        if self.path.startswith('/api/soc/') or self.path.split('?')[0] in ('/api/network','/api/network/history','/api/incidents','/api/hunt','/api/chains'):return self.reply(405,{'error':'read only'})
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=4096:raise ValueError()
            v=json.loads(self.rfile.read(n))
            if not isinstance(v,dict):raise ValueError()
            if self.path=='/api/cases/workflow':
                try:return self.reply(200,workflow.Store(ROOT).change(v))
                except workflow.Conflict:return self.reply(409,{'error':'workflow changed; reload'})
                except (ValueError,TypeError):return self.reply(400,{'error':'invalid workflow update'})
                except sqlite3.Error:return self.reply(503,{'error':'workflow storage unavailable'})
            if self.path=='/api/cases/graph/analysis':
                backend=v.get('backend');model=v.get('model');server=v.get('server','local')
                if backend not in ('ollama','llamacpp') or not isinstance(model,str) or not 0<len(model)<=256 or not isinstance(server,str):raise ValueError('Invalid AI request')
                with distributed.use(server):config=adaptive.options(v.get('mode','standard'),timeout=distributed.profile(backend).get('inference_timeout'))
                graph=evidence_graph.build(ROOT,v.get('case_id'));b=graph_analyst.briefing(graph,config['evidence_limit'])
                with analysis_lock:
                    if llm_busy():return self.reply(409,{'error':'LLM busy'})
                    ident=investigation_lifecycle.start(ROOT,'graph',dict(case_id=graph['case_id'],case_revision=graph['revision'],evidence=b,node_refs={n['ref']:graph['nodes'][i]['id'] for i,n in enumerate(b['nodes'])},guidance=graph_analyst.guidance(b),model=model,backend=backend,server=server))
                    graph_state.clear();graph_state.update(state='running',report_id=ident,case_id=graph['case_id'])
                    threading.Thread(target=graph_worker,args=(b,backend,model,config,server,ident),daemon=True).start()
                    return self.reply(202,dict(graph_state))
            if self.path=='/api/investigations/link':
                try:return self.reply(200,investigation_lifecycle.link(ROOT,v))
                except ValueError:return self.reply(400,{'error':'invalid association'})
                except sqlite3.Error:return self.reply(503,{'error':'storage unavailable'})
            if self.path=='/api/response/control':
                import response_control
                try:return self.reply(200,response_control.Store(ROOT).change(v))
                except response_control.Conflict as e:return self.reply(409,{'error':str(e)})
                except (ValueError,TypeError,KeyError) as e:return self.reply(400,{'error':str(e)[:200]})
                except sqlite3.Error:return self.reply(503,{'error':'response history unavailable'})
            if self.path=='/api/response/ai':
                import response_ai
                backend=v.get('backend');model=v.get('model');server=v.get('server','local');ident=v.get('case_id')
                if backend not in ('ollama','llamacpp') or not isinstance(model,str) or not 0<len(model)<=256 or not isinstance(ident,str) or not isinstance(server,str):raise ValueError('Invalid AI request')
                if server!='local' and server not in distributed.profiles():raise ValueError('Unknown server')
                with distributed.use(server):config=adaptive.options(v.get('mode','standard'),timeout=distributed.profile(backend).get('inference_timeout'))
                revision,b=response_ai.evidence(ROOT,ident)
                with analysis_lock:
                    if llm_busy():return self.reply(409,{'error':'LLM busy'})
                    response_ai_state.clear();response_ai_state.update(state='running',case_id=ident,case_revision=revision,started=int(time.time()),job_id=secrets.token_hex(16))
                    threading.Thread(target=response_ai_worker,args=(b,backend,model,config,server,ident,revision),daemon=True).start()
                    return self.reply(202,dict(response_ai_state))
            if self.path=='/api/response':
                import incident_response
                try:return self.reply(200,incident_response.Store(ROOT).change(v))
                except incident_response.Conflict:return self.reply(409,{'error':'stale proposal or case; refresh'})
                except ValueError as e:return self.reply(400,{'error':str(e)[:200]})
                except sqlite3.Error:return self.reply(503,{'error':'response database unavailable'})
            if self.path=='/api/packet/file-threat':
                try:return self.reply(200,file_threat.assess(v['id'],packet_api.files(v['id']),ROOT/'file-threat.sqlite','/etc/cyberlab/file-reputation.json'))
                except (ValueError,OSError,KeyError,TypeError,sqlite3.Error,subprocess.SubprocessError):return self.reply(400,{'error':'file threat analysis unavailable'})
            if self.path=='/api/packet/file-threat/ai/link':return self.reply(200,investigation_history.link(ROOT,v['id'],v['case_id']))
            if self.path=='/api/packet/dpi/report':
                try:return self.reply(200,payload_intel.collect(ROOT,v['id']))
                except (ValueError,OSError,KeyError,TypeError,sqlite3.Error,subprocess.SubprocessError):return self.reply(400,{'error':'DPI report unavailable'})
            if self.path=='/api/packet/control':
                try:return self.reply(200,packet_api.control(v))
                except (ValueError,OSError) as e:return self.reply(400,{'error':str(e)[:200]})
            if self.path=='/api/cases':
                try:
                    if v.get('action')=='create':
                        device=v.get('device','')
                        if not isinstance(device,str) or not re.fullmatch('[0-9a-f]{32}',device):raise ValueError()
                        return self.reply(201,cases.Store(ROOT).create(self.investigation(device),v.get('title')))
                    if v.get('action')=='update':return self.reply(200,cases.Store(ROOT).update(v))
                    raise ValueError()
                except cases.Conflict:return self.reply(409,{'error':'Case changed; reload'})
                except sqlite3.Error:return self.reply(503,{'error':'Case database unavailable'})
            if self.path=='/api/gateway':
                if v.get('action') not in ('gateway_enable','gateway_disable'):return self.reply(400,{'error':'invalid action'})
                try:
                    result=access.request(v);return self.reply(200 if result.get('ok') else 400,result)
                except Exception:return self.reply(503,{'error':'gateway unavailable'})
            if self.path=='/api/access':
                try:
                    result=access.request(v);return self.reply(200 if result.get('ok') else 400,result)
                except Exception:return self.reply(503,{'error':'Access broker not enabled'})
            with lock:
                if self.path=='/api/cancel' and job.get('kind')=='learning' and busy():return self.reply(409,{'error':'Learning cycle cannot be cancelled; wait for completion'})
                if self.path=='/api/cancel':cancel();return self.reply(202,job)
                if busy():return self.reply(409,{'error':'job running'})
                with analysis_lock:
                    if llm_busy():return self.reply(409,{'error':'LLM operation running'})
                server='local'
                distributed.selected.set(server)
                if self.path in ('/api/llm/settings','/api/llm/lifecycle','/api/analyst','/api/packet/dpi/ai','/api/wifi/analysis'):
                    server=v.pop('server','local')
                    if server!='local' and server not in distributed.profiles():raise ValueError('Unknown server')
                    distributed.selected.set(server)
                if self.path=='/api/llm/settings':return self.reply(200,manager.save(ROOT,v))
                if self.path=='/api/llm/lifecycle':
                    backend=v['backend'];model=v['model'];action=v['action']
                    if backend not in ('ollama','llamacpp') or action not in ('load','unload') or not isinstance(model,str) or not 0<len(model)<=256:raise ValueError()
                    with analysis_lock:
                        analysis_state.clear();analysis_state.update(state='running',backend=backend,model=model,server=server);threading.Thread(target=lifecycle_worker,args=(backend,model,action,server),daemon=True).start()
                    return self.reply(202,{'state':'running'})
                if self.path=='/api/packet/file-threat/ai':
                    backend=v['backend'];model=v['model'];server=v.get('server','local');ident=v['id']
                    if backend not in ('ollama','llamacpp') or not isinstance(model,str) or not 0<len(model)<=256 or not isinstance(ident,str) or not re.fullmatch('[0-9a-f]{32}',ident):raise ValueError('Invalid file AI request')
                    if server!='local' and server not in distributed.profiles():raise ValueError('Unknown server')
                    with distributed.use(server):config=adaptive.options(v.get('mode','standard'),timeout=distributed.profile(backend).get('inference_timeout'))
                    rows=[r for r in file_threat.history(ROOT/'file-threat.sqlite')['rows'] if r['session']==ident]
                    b=file_investigation.briefing(rows)
                    if not b['rows']:return self.reply(422,{'error':'Assess file reputation first'})
                    with analysis_lock:
                        if llm_busy():return self.reply(409,{'error':'LLM busy'})
                        file_ai_state.clear();file_ai_state.update(state='running',started=int(time.time()),job_id=secrets.token_hex(16),session=ident,backend=backend,model=model,server=server)
                        threading.Thread(target=file_ai_worker,args=(b,backend,model,config,server),daemon=True).start()
                        return self.reply(202,dict(file_ai_state))
                if self.path=='/api/packet/dpi/ai':
                    backend=v['backend'];model=v['model'];ident=v['report']
                    if backend not in ('ollama','llamacpp') or not isinstance(model,str) or not 0<len(model)<=256 or type(ident) is not int:raise ValueError()
                    record=next((r for r in payload_intel.history(ROOT) if r['id']==ident),None)
                    if record is None:raise ValueError('Report unavailable')
                    config=adaptive.options(v.get('mode','quick'),timeout=distributed.profile(backend).get('inference_timeout'))
                    with analysis_lock:
                        if llm_busy():return self.reply(409,{'error':'LLM busy'})
                        try: investigation_id=investigation_lifecycle.start(ROOT,'dpi',dict(evidence={**record['evidence'],'findings':record['evidence']['findings'][:config['evidence_limit']],'finding_count':len(record['evidence']['findings'])},backend=backend,model=model,server=server,mode=config['mode']))
                        except (sqlite3.Error,ValueError,OSError):return self.reply(503,{'error':'report storage unavailable'})
                        payload_state.clear();payload_state.update(investigation_id=investigation_id,state='running',kind='dpi',job_id=secrets.token_hex(16),report_id=ident,session=record['session'],backend=backend,model=model,server=server,mode=config['mode'],started=time.monotonic(),timeout=config['timeout'],evidence=record['evidence'])
                        threading.Thread(target=payload_worker,args=(record['evidence'],backend,model,config,server),daemon=True).start()
                        return self.reply(202,{'state':'running','job_id':payload_state['job_id'],'report_id':ident})
                if self.path=='/api/wifi/analysis':
                    backend=v.get('backend');model=v.get('model')
                    if backend not in ('ollama','llamacpp') or not isinstance(model,str) or not 0<len(model)<=256:raise ValueError('model')
                    config=adaptive.options(v.get('mode','standard'),timeout=distributed.profile(backend).get('inference_timeout'))
                    b=wifi_analysis.briefing(wifi_risk.snapshot(risk.snapshot(),ROOT,KEY.read_bytes()),config['device_limit'],root=ROOT)
                    with analysis_lock:
                        if llm_busy():return self.reply(409,{'error':'Analysis running'})
                        try:report_id=wifi_reports.Store(ROOT).start(b,backend,model,server,config['mode'])
                        except (OSError,sqlite3.Error,ValueError):return self.reply(503,{'error':'report storage unavailable'})
                        analysis_state.clear();analysis_state.update(report_id=report_id,state='running',kind='wifi',backend=backend,model=model,server=server,mode=config['mode'],started=time.monotonic(),evidence=b)
                        threading.Thread(target=wifi_worker,args=(b,backend,model,config,server,report_id),daemon=True).start()
                    return self.reply(202,{'state':'running','report_id':report_id})
                if self.path=='/api/analyst':
                    backend=v.get('backend','ollama');model=v.get('model',os.environ.get('ML_OLLAMA_MODEL',''))
                    if backend not in ('ollama','llamacpp') or not isinstance(model,str) or not 0<len(model)<=256:return self.reply(422,{'error':'Select a local backend and model'})
                    with analysis_lock:
                        if llm_busy():return self.reply(409,{'error':'Analysis running'})
                        config=manager.settings(ROOT);config=config if config["backend"]==backend and config["model"]==model else None
                        config=adaptive.options(v.get("mode","quick"),config,v.get("timeout",distributed.profile(backend).get("inference_timeout")))
                        chain=v.get('chain',False)
                        if type(chain) is not bool:raise ValueError('Invalid chain option')
                        config['chain']=chain
                        snapshot=risk.snapshot()
                        evidence=adaptive.compact(analyst.briefing(snapshot),config)
                        if chain:evidence['chain_candidates']=[{'device_id':d['device_id'],'candidates':analyst.mitre.candidates([e for e in evidence['evidence'] if e['device_id']==d['device_id']])} for d in evidence['devices']]
                        try: report_id=investigation_lifecycle.start(ROOT,'security',dict(evidence=evidence,backend=backend,model=model,server=server,mode=config['mode']))
                        except (sqlite3.Error,ValueError,OSError):return self.reply(503,{'error':'report storage unavailable'})
                        analysis_state.clear();analysis_state.update(report_id=report_id,state='running',backend=backend,model=model,server=server,mode=config["mode"],timeout=config["timeout"],started=time.monotonic());threading.Thread(target=analyze_worker,args=(snapshot,backend,model,config,server),daemon=True).start()
                    return self.reply(202,{'state':'running'})
                if self.path=='/api/learning/settings':return self.reply(200,learning.configure(ROOT,v))
                if self.path=='/api/learning/run':
                    start_learning();return self.reply(202,job)
                if self.path=='/api/labels':
                    return self.reply(200,advanced.label(artifact(v['dataset'],'dataset'),v['row']))
                if self.path=='/api/review':
                    return self.reply(200,advanced.review(artifact(v['id'],'model'),v['decision']))
                if self.path=='/api/activate':
                    p=artifact(v['id'],'model');advanced.require_approval(p);live.select(p);return self.reply(200,live.status())
                if self.path=='/api/deactivate':
                    live.stop();return self.reply(200,live.status())
                if self.path=='/api/delete':
                    p=artifact(v['id']);
                    if p.name==live.active:return self.reply(409,{'error':'active model protected'})
                    shutil.rmtree(p);return self.reply(200,{'deleted':p.name})
                if self.path=='/api/cleanup':return self.reply(200,{'removed':cleanup()})
                ident=str(time.time_ns())
                if self.path=='/api/export':
                    hours=v['hours']
                    if type(hours)!=int or not 1<=hours<=168:raise ValueError()
                    output='dataset-'+ident;args=[str(BASE/'export.py'),'--db',DB,'--key',str(KEY),'--hours',str(hours),'--out',str(ROOT/output)]
                elif self.path=='/api/train':
                    d=artifact(v['dataset'],'dataset');c=v['contamination']
                    if not (d/'manifest.json').is_file() or type(c) not in (float,int) or not .001<=c<=.2:raise ValueError()
                    check=readiness(d,DB)
                    if not check['ready']:return self.reply(422,{'error':check['error'],'readiness':check})
                    output='model-'+ident;args=[str(BASE/'train.py'),'--dataset',str(d),'--model','iforest','--contamination',str(c),'--out',str(ROOT/output)]
                    if (d/'labels.csv').is_file():args.extend(['--labels',str(d/'labels.csv')])
                else:return self.reply(404,{'error':'not found'})
                cancelled=False;job={'state':'running','output':output,'started':time.time(),'kind':'train' if output.startswith('model-') else 'export','dataset':v.get('dataset') if output.startswith('model-') else None};history.save(job);threading.Thread(target=run,args=(args,output),daemon=True).start();self.reply(202,job)
        except (ValueError,TypeError,KeyError,OSError):self.reply(400,{'error':'invalid request or unavailable artifact'})
    def setup(self):super().setup();self.connection.settimeout(10)
def start_learning():
    global job
    state=learning.read(ROOT);state={k:state[k] for k in ('enabled','interval_hours','hours')};state.update(last_attempt=time.time(),state='running');learning.save(ROOT,state)
    output='model-'+str(time.time_ns());job={'state':'running','kind':'learning','output':output,'started':time.time()};history.save(job)
    threading.Thread(target=learning_worker,args=(state,output,live.active),daemon=True).start()
def learning_worker(state,output,active):
    global job
    try:
        import joblib
        active_model=joblib.load(artifact(active,'model')/'model.joblib') if active else None
        result=learning.pipeline(ROOT,DB,KEY,BASE,state['hours'],active_model,output)
    except Exception as e:result={'state':'failed','error':type(e).__name__}
    with lock:
        state.update(result,finished=time.time());learning.save(ROOT,state)
        job.update(state='failed' if result['state']=='failed' else 'done',finished=time.time(),learning_result=result['state']);history.save(job)
def learning_loop():
    while True:
        try:
            with lock,analysis_lock:
                if not busy() and not llm_busy() and learning.due(learning.read(ROOT),time.time()):start_learning()
        except Exception as e:print('Learning scheduler:',type(e).__name__,file=sys.stderr,flush=True)
        time.sleep(60)
def housekeeping():
    while True:
        cleanup();time.sleep(3600)
def inference_loop():
    while True:
        with lock:
            try:bridge.tick();live.tick()
            except Exception as e:live.error=type(e).__name__
        time.sleep(10)
if __name__=='__main__':
    try:investigation_lifecycle.recover(ROOT)
    except (OSError,sqlite3.Error,ValueError):print('investigation recovery unavailable',flush=True)
    try:wifi_reports.Store(ROOT).recover()
    except (OSError,sqlite3.Error):print('wifi report recovery unavailable',flush=True)
    ls=learning.read(ROOT)
    if ls['state']=='running':
        ls.update(state='interrupted');learning.save(ROOT,ls)
    if live.path.exists():
        try:live.select(artifact(json.loads(live.path.read_text())['id'],'model'))
        except Exception as e:live.error='restore failed: '+type(e).__name__
    threading.Thread(target=nodes.monitor.run,daemon=True).start()
    threading.Thread(target=runtime.monitor.run,daemon=True).start()
    threading.Thread(target=netstore.run,daemon=True).start()
    threading.Thread(target=inference_loop,daemon=True).start()
    threading.Thread(target=learning_loop,daemon=True).start()
    threading.Thread(target=wifi_soc.Store(ROOT).run,daemon=True).start()
    threading.Thread(target=wifi_baseline.Store(ROOT).run,args=(KEY,),daemon=True).start()
    threading.Thread(target=wifi_analysis.History(ROOT).run,args=(risk,ROOT,KEY),daemon=True).start()
    threading.Thread(target=housekeeping,daemon=True).start();HTTPServer(('127.0.0.1',18082),Handler).serve_forever()
