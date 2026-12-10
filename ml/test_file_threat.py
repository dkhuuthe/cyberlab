import unittest,tempfile,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ml'))
import file_threat as f
class Tests(unittest.TestCase):
 def test_assess(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); h='a'*64; (p/'rules').write_text(json.dumps([dict(sha256=h,verdict='known_benign',label='test')]))
   r=dict(body_sha256=h,declared_bytes=3,body_observed_bytes=3,stream_partial=False,state='complete_declared_body_candidate',stream=1,direction=0)
   v=dict(engine_version='0.6.4.8',rows=[r,dict(r,stream_partial=True)])
   for _ in range(2): self.assertEqual(f.assess('b'*32,v,p/'db',p/'rules')['rows'][0]['verdict'],'known_benign')
   self.assertEqual(len(f.history(p/'db')['rows']),1)
 def test_unknown(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);(p/'rules').write_text('[]');self.assertEqual(f.reputation(p/'rules'),{})
 def test_invalid(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);(p/'rules').write_text('{}');self.assertRaises(ValueError,f.reputation,p/'rules')
if __name__=='__main__':unittest.main()
