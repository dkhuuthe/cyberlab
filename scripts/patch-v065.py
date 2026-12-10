from pathlib import Path
import sys
root=Path(sys.argv[1]); panel=Path(__file__).with_name('response-panel.html').read_text()
s=(root/'server.py').read_text(); h=(root/'index.html').read_text()
def replace(s,a,b):
 if s.count(a)!=1: raise ValueError('Incompatible baseline: '+a)
 return s.replace(a,b)
s=replace(s,'    def do_GET(self):','    def do_GET(self):\n        import incident_response')
s=replace(s,"        if u.path=='/api/tasks':", "        if u.path=='/api/response':\n            try:return self.reply(200,incident_response.Store(ROOT).get())\n            except sqlite3.Error:return self.reply(503,{'error':'response database unavailable'})\n        if u.path=='/api/tasks':")
s=replace(s,"            if self.path=='/api/packet/file-threat':", "            if self.path=='/api/response':\n                import incident_response\n                try:return self.reply(200,incident_response.Store(ROOT).change(v))\n                except incident_response.Conflict:return self.reply(409,{'error':'stale proposal or case'})\n                except sqlite3.Error:return self.reply(503,{'error':'response database unavailable'})\n            if self.path=='/api/packet/file-threat':")
h=replace(h,"<script>\n(()=>{const pages=",panel+"\n<script>\n(()=>{const pages=")
compile(s,'server.py','exec');(root/'server.py').write_text(s);(root/'index.html').write_text(h)
