import os,tempfile,json,time,unittest,threading,urllib.request,urllib.error,zipfile,io
from pathlib import Path
T=tempfile.TemporaryDirectory(); root=Path(T.name); tokens=root/'tokens';tokens.write_text(json.dumps({'admin':'a'*32,'viewer':'v'*32}));os.environ.update(ML_STATE=str(root),ML_TOKENS=str(tokens))
import server as s
class Test(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.http=s.HTTPServer(('127.0.0.1',0),s.Handler);threading.Thread(target=cls.http.serve_forever,daemon=True).start()
 @classmethod
 def tearDownClass(cls):cls.http.shutdown();cls.http.server_close()
 def req(self,path,role='a',data=None):
  h={'Host':'127.0.0.1:18082','Authorization':'Bearer '+role*32};r=urllib.request.Request('http://127.0.0.1:'+str(self.http.server_port)+'/api/'+path,headers=h,data=None if data is None else json.dumps(data).encode())
  try:
   with urllib.request.urlopen(r) as x:return x.status,x.read()
  except urllib.error.HTTPError as e:return e.code,e.read()
 def test_api(self):
  from unittest.mock import patch
  with patch("distributed.profiles",side_effect=PermissionError("registry")):
   self.check_api()
 def check_api(self):
  p=root/'dataset-1';p.mkdir();(p/'manifest.json').write_text('{}');(p/'features.csv').write_text('device_id,score\na,1\nb,2\n');(p/'features.jsonl').write_text('{}\n')
  self.assertEqual(self.req('status','x')[0],401);self.assertEqual(self.req('delete','v',{'id':p.name})[0],403)
  self.assertEqual(json.loads(self.req('preview?id=dataset-1&search=b','v')[1])['total'],1)
  self.assertEqual(self.req('download?id=dataset-1&format=csv','v')[1],(p/'features.csv').read_bytes())
  self.assertEqual(len(zipfile.ZipFile(io.BytesIO(self.req('download?id=dataset-1&format=zip')[1])).namelist()),3)
  self.assertEqual(self.req('readiness?id=dataset-1','v')[0],200);self.assertEqual(self.req('train',data={'dataset':'dataset-1','contamination':.02})[0],422);self.assertEqual(self.req('jobs','x')[0],401);self.assertEqual(self.req('delete',data={'id':'../tokens'})[0],400);self.assertEqual(self.req('delete',data={'id':p.name})[0],200)
 def test_payload_auth(self):
  self.assertEqual(self.req("packet/dpi/history","v")[0],403)
  self.assertEqual(self.req("packet/dpi/report","v",{"id":"x"})[0],403)
  self.assertEqual(self.req("packet/dpi/history","x")[0],401)
  self.assertEqual(self.req("packet/dpi/history","a")[0],200)
 def test_payload_isolation(self):
  from unittest.mock import patch
  self.assertEqual(self.req('packet/dpi/ai/status','v')[0],403)
  self.assertEqual(self.req('packet/dpi/ai/status','x')[0],401)
  old=dict(s.analysis_state); oldp=dict(s.payload_state)
  try:
   s.analysis_state.update(state='done',text='device result')
   record={'id':7,'session':'a'*32,'evidence':{'packets':10,'findings':[]}}
   with patch('payload_intel.history',return_value=[record]),patch('distributed.profile',return_value={}),patch('payload_intel.narrative',return_value='DPI result'):
    code,raw=self.req('packet/dpi/ai',data={'report':7,'backend':'llamacpp','model':'test','mode':'standard'})
    self.assertEqual(code,202,raw.decode(errors='replace'));job=json.loads(raw)['job_id']
    for _ in range(100):
     v=json.loads(self.req('packet/dpi/ai/status')[1])
     if v['state']=='done':break
     time.sleep(.01)
    self.assertEqual(v['job_id'],job);self.assertEqual(v['report_id'],7);self.assertEqual(v['text'],'DPI result');self.assertEqual(json.loads(self.req('analyst/status')[1])['text'],'device result')
   s.payload_state['state']='running'
   self.assertEqual(self.req('analyst',data={'backend':'llamacpp','model':'test'})[0],409)
  finally:
   s.analysis_state.clear();s.analysis_state.update(old);s.payload_state.clear();s.payload_state.update(oldp)
 def test_soc(self):
  from unittest.mock import patch
  with patch("soc.fetch",return_value=(200,{"data":{}})) as f:
   self.assertEqual(self.req("soc/ids","x")[0],401);f.assert_not_called()
   self.assertEqual(self.req("soc/ids","v")[0],200)
   self.assertEqual(self.req("soc/ids","a",{})[0],405)
 def test_network_api(self):
  from unittest.mock import patch
  with patch("soc.fetch",return_value=(200,{"data":{}})) as f:
   self.assertEqual(self.req("network","x")[0],401);f.assert_not_called()
   self.assertEqual(self.req("network","v")[0],200)
   self.assertEqual(self.req("network","a",{})[0],405)
 def test_network_history_api(self):
  self.assertEqual(self.req("network/history","x")[0],401)
  self.assertEqual(self.req("network/history?hours=0","v")[0],400)
  self.assertEqual(self.req("network/history?hours=24","v")[0],200)
  self.assertEqual(self.req("network/history","a",{})[0],405)
 def test_cases_api(self):
  from unittest.mock import patch
  self.assertEqual(self.req('cases','x')[0],401)
  self.assertEqual(self.req('cases','v',{'action':'create'})[0],403)
  with patch.object(s.Handler,'investigation',return_value={'cases':[{'device_id':'a'*32}]}):
   code,raw=self.req('cases',data={'action':'create','device':'a'*32,'title':'test'});self.assertEqual(code,201);v=json.loads(raw)
  self.assertEqual(self.req('cases?id='+v['id'],'v')[0],200)
  update={'action':'update','id':v['id'],'revision':1,'state':'CLOSED'}
  self.assertEqual(self.req('cases',data=update)[0],200);self.assertEqual(self.req('cases',data=update)[0],409)
 def test_cleanup(self):
  for n in ('model-1','model-2'):
   p=root/n;p.mkdir();(p/'model.json').write_text('{}');os.utime(p,(1,1) if n.endswith('1') else (2,2))
  self.assertIn('model-1',s.cleanup());self.assertTrue((root/'model-2').exists())
 def test_scores(self):
  p=root/'scores.csv';p.write_text('score\n-0.1\n0.2\n');v=s.scores(p);self.assertEqual(sum(b['count'] for b in v['bins']),2)
 def test_cancel(self):
  with s.lock:s.cancelled=False;s.job={'state':'running'}
  t=threading.Thread(target=s.run,args=(['-c','import time;time.sleep(30)'],'model-999'));t.start();s.cancel();t.join(3);self.assertEqual(s.job['state'],'cancelled')
if __name__=='__main__':unittest.main()
