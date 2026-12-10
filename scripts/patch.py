from pathlib import Path
import sys
root=Path(sys.argv[1]); p=root/'server.py';s=p.read_text()
def rep(a,b):
 global s
 if s.count(a)!=1:raise ValueError('anchor mismatch: '+a[:90])
 s=s.replace(a,b)
rep('import file_investigation','import investigation_history\nimport file_investigation')
rep('    with analysis_lock:file_ai_state.update(result)','''    with analysis_lock:
        file_ai_state.update(result,finished=int(time.time()))
        try:investigation_history.save(ROOT,dict(file_ai_state))
        except Exception:file_ai_state['history_error']='Report persistence failed' ''')
rep("if u.path=='/api/packet/file-threat/ai/status':\n                    with analysis_lock:return self.reply(200,dict(file_ai_state))", """if u.path=='/api/packet/file-threat/ai/status':
                    with analysis_lock:return self.reply(200,dict(file_ai_state))
                if u.path=='/api/packet/file-threat/ai/history':return self.reply(200,investigation_history.history(ROOT,int(get('page','0'))))""")
rep("            if self.path=='/api/packet/dpi/report':", """            if self.path=='/api/packet/file-threat/ai/link':return self.reply(200,investigation_history.link(ROOT,v['id'],v['case_id']))
            if self.path=='/api/packet/dpi/report':""")
rep("file_ai_state.update(state='running',job_id=", "file_ai_state.update(state='running',started=int(time.time()),job_id=")
compile(s,str(p),'exec');p.write_text(s)
p=root/'index.html';s=p.read_text();rep('<h1>CyberLab SOC v0.6.4.8.1</h1>','<h1>CyberLab SOC v0.6.4.8.2</h1>');nav=(Path(__file__).parent/'navigation.html').read_text();s=s.replace('</body>',nav+'</body>') if '</body>' in s else s+'\n'+nav;p.write_text(s)
