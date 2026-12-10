import unittest
from response_ai import parse,validate,Diagnostic
class Reliability(unittest.TestCase):
 def test_fenced(self):
  self.assertFalse(validate(parse('```json\n{"action":"review_model","reason":"x","impact":"y"}\n```'))['execution_allowed'])
 def test_bad(self):
  for x in ['oops','{"a":1,"a":2}','{} {}','x'*12001]:
   with self.assertRaises(Diagnostic):parse(x)
 def test_policy(self):
  with self.assertRaises(ValueError):validate(parse('{"action":"block","reason":"x","impact":"y"}'))
