import unittest,tempfile,sqlite3
from pathlib import Path
from storage import inventory,drained,level,db_metrics
class Tests(unittest.TestCase):
 def test_levels(self):
  self.assertEqual([level(x) for x in (79,80,90)],['ok','warning','critical'])
 def test_inventory(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); (p/'a.jsonl').write_bytes(b'abc'); (p/'link').symlink_to(p/'a.jsonl'); self.assertEqual(inventory(p)['bytes'],3)
 def test_cursor(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); f=p/'a'; f.write_bytes(b'abc'); s=f.stat(); db=p/'db.sqlite'
   with sqlite3.connect(db) as c:
    c.execute('create table cursors(source,dev,ino,pos)'); c.execute('insert into cursors values(?,?,?,?)',('a',s.st_dev,s.st_ino,2))
    c.commit(); self.assertFalse(drained(db,'a',s)); c.execute('update cursors set pos=3')
   self.assertTrue(drained(db,'a',s)); self.assertIn('used_bytes',db_metrics(db))
