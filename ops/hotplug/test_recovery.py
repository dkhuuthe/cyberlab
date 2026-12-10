import unittest
from unittest.mock import patch
import recovery as r
class Tests(unittest.TestCase):
    @patch.object(r,'run')
    @patch.object(r,'healthy',return_value=True)
    def test_healthy(self,h,run):
        r.recover(); run.assert_not_called()
    @patch.object(r,'run')
    @patch.object(r,'healthy',return_value=False)
    @patch.object(r,'hardware',return_value=False)
    def test_absent(self,hw,h,run):
        r.recover(); run.assert_not_called()
    @patch.object(r,'run')
    @patch.object(r,'healthy',return_value=False)
    @patch.object(r,'hardware',return_value=True)
    @patch.object(r,'firewall',return_value=False)
    def test_firewall(self,fw,hw,h,run):
        with self.assertRaises(RuntimeError): r.recover()
        run.assert_not_called()
    @patch.object(r,'run')
    @patch.object(r,'healthy',side_effect=[False,True])
    @patch.object(r,'hardware',return_value=True)
    @patch.object(r,'firewall',return_value=True)
    def test_recover(self,fw,hw,h,run):
        r.recover(); run.assert_any_call('systemctl','restart','cyberlab-radio-map'); run.assert_any_call('systemctl','start','rust-ids')
    @patch.object(r,'run')
    @patch.object(r,'healthy',side_effect=[False,False])
    @patch.object(r,'hardware',return_value=True)
    @patch.object(r,'firewall',return_value=True)
    def test_failed(self,fw,hw,h,run):
        with self.assertRaises(RuntimeError): r.recover()
        self.assertEqual(run.call_args.args,('systemctl','stop',*reversed(r.SERVICES)))
if __name__=='__main__': unittest.main()
