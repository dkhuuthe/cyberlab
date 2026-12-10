import unittest
from unittest.mock import patch, MagicMock
import soc

class TestSOC(unittest.TestCase):
    def test_fixed_target(self):
        with patch('soc.http.client.HTTPConnection') as factory:
            conn=factory.return_value; r=conn.getresponse.return_value;r.status=200;r.read.return_value=b'{"data":{}}'
            self.assertEqual(soc.fetch('ids','secret')[0],200)
            factory.assert_called_once_with('127.0.0.1',18080,timeout=3)
            conn.request.assert_called_once_with('GET','/api/snapshot',headers={'Accept':'application/json'})
    def test_rule_auth(self):
        self.assertEqual(soc.fetch('rules')[0],401)
        self.assertEqual(soc.fetch('rules','a\r\nb')[0],401)
        with patch('soc.http.client.HTTPConnection') as factory:
            conn=factory.return_value;r=conn.getresponse.return_value;r.status=200;r.read.return_value=b'{"rules":[]}'
            self.assertEqual(soc.fetch('rules','secret')[0],200)
            conn.request.assert_called_once_with('GET','/rules',headers={'Accept':'application/json','Authorization':'Bearer secret'})
    def test_failure(self):
        with patch('soc.http.client.HTTPConnection') as factory:
            conn=factory.return_value;r=conn.getresponse.return_value;r.status=302
            self.assertEqual(soc.fetch('ids')[0],503)
            r.status=200;r.read.return_value=b'not json';self.assertEqual(soc.fetch('ids')[0],503)
            r.read.return_value=b'{"x":NaN}';self.assertEqual(soc.fetch('ids')[0],503)
