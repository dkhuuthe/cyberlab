import unittest
import response_ai
class PolicyTest(unittest.TestCase):
 def test_allowed(self):
  self.assertFalse(response_ai.validate(dict(action='review_model',reason='review',impact='none'))['execution_allowed'])
 def test_denied(self):
  for action in ['block','shell','quarantine',None]:
   with self.assertRaises(ValueError):response_ai.validate(dict(action=action,reason='x',impact='x'))
 def test_extra(self):
  with self.assertRaises(ValueError):response_ai.validate(dict(action='review_model',reason='x',impact='x',command='anything'))
