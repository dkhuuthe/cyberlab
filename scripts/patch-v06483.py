from pathlib import Path
import sys
root=Path(sys.argv[1]); here=Path(__file__).parent
p=root/'server.py'; s=p.read_text()
def replace(a,b):
 global s
 if s.count(a)!=1:raise ValueError('anchor mismatch: '+a[:100])
 s=s.replace(a,b)
replace('import investigation_history','import task_center\nimport investigation_history')
replace("        if u.path.startswith('/api/packet/'):",'''        if u.path=='/api/tasks':
            with lock: ml=dict(job)
            with analysis_lock: a,p,f=map(dict,(analysis_state,payload_state,file_ai_state))
            capture=None
            if role=='admin':
                try:capture=packet_api.control({'action':'status'})
                except Exception:pass
            return self.reply(200,task_center.snapshot(role,ml,a,p,f,capture))
        if u.path.startswith('/api/packet/'):''')
compile(s,str(p),'exec');p.write_text(s)
p=root/'index.html';s=p.read_text()
old=(here/'navigation.html').read_text().strip()
replace(old,(here/'navigation-v06483.html').read_text().strip())
replace('<h1>CyberLab SOC v0.6.4.8.2</h1>','<h1>CyberLab SOC v0.6.4.8.3</h1>')
p.write_text(s)
