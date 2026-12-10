import unittest
from unittest.mock import patch
import packet_api as a
class StreamTests(unittest.TestCase):
 def test_limit(self):
  with self.assertRaises(ValueError):a.streams('x',257)
 @patch('packet_api.control',return_value={'sessions':[{'id':'x','state':'running'}]})
 def test_running(self,_):
  with self.assertRaises(ValueError):a.streams('x')
