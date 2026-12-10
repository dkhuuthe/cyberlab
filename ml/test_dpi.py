import unittest
from unittest.mock import patch
import packet_api
class DpiTests(unittest.TestCase):
 @patch('packet_api.control',return_value={'sessions':[]})
 def test_completed_required(self,_):
  with self.assertRaises(ValueError):packet_api.dpi('x')
