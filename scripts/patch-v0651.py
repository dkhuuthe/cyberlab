from pathlib import Path
import sys
root=Path(sys.argv[1]); base=Path(__file__).parent
s=(root/'server.py').read_text();h=(root/'index.html').read_text()
def replace(s,a,b):
 if s.count(a)!=1:raise ValueError('Incompatible baseline: '+a[:100])
 return s.replace(a,b)
h=replace(h,(base/'response-panel.html').read_text(),(base/'response-panel-v0651.html').read_text())
h=replace(h,"/^Device risk/.test(s.querySelector('h2').textContent)","/^(Device risk|Incident Response)/.test(s.querySelector('h2').textContent)")
s=replace(s,"                except incident_response.Conflict:return self.reply(409,{'error':'stale proposal or case'})", "                except incident_response.Conflict:return self.reply(409,{'error':'stale proposal or case; refresh'})\n                except ValueError as e:return self.reply(400,{'error':str(e)[:200]})")
compile(s,'server.py','exec');(root/'server.py').write_text(s);(root/'index.html').write_text(h)
