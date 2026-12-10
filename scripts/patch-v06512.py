from pathlib import Path
import sys
root=Path(sys.argv[1]); f=root/'server.py';s=f.read_text()
def replace(a,b):
 global s
 if s.count(a)!=1:raise ValueError('Incompatible baseline: '+a[:80])
 s=s.replace(a,b)
replace('    with analysis_lock:response_ai_state.update(result,finished=int(time.time()))', """    with analysis_lock:
        result=dict(response_ai_state,**result,finished=int(time.time()))
        try:
            import response_control
            response_control.Store(ROOT).save(result)
        except Exception as e:
            result.update(state='failed',error='HISTORY_WRITE_FAILED',stage='history');result.pop('plan',None)
            print('Response history:',type(e).__name__,flush=True)
        response_ai_state.update(result)""")
replace("        if u.path=='/api/response/ai':", """        if u.path=='/api/response/control':
            import response_control
            try:return self.reply(200,response_control.Store(ROOT).get())
            except sqlite3.Error:return self.reply(503,{'error':'response history unavailable'})
        if u.path=='/api/response/ai':""")
replace("            if self.path=='/api/response/ai':", """            if self.path=='/api/response/control':
                import response_control
                try:return self.reply(200,response_control.Store(ROOT).change(v))
                except response_control.Conflict as e:return self.reply(409,{'error':str(e)})
                except (ValueError,TypeError,KeyError) as e:return self.reply(400,{'error':str(e)[:200]})
                except sqlite3.Error:return self.reply(503,{'error':'response history unavailable'})
            if self.path=='/api/response/ai':""")
# dict merge must allow repeated keys
s=s.replace('result=dict(response_ai_state,**result,finished=int(time.time()))','result={**response_ai_state,**result,"finished":int(time.time())}')
compile(s,str(f),'exec');f.write_text(s)
f=root/'index.html';h=f.read_text();a=(Path(__file__).parent/'response-ai-panel.html').read_text().strip();b=(Path(__file__).parent/'response-control-panel.html').read_text().strip()
if h.count(a)!=1:raise ValueError('Incompatible AI panel')
f.write_text(h.replace(a,a+b))
