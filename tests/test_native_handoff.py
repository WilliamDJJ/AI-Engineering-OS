import json, os, time, unittest
from unittest.mock import patch
from bridge.mac_local import installation as I
from bridge.mac_local.health import budget, CURRENT
from bridge.mac_local.local import Rejected

class NativeHandoff(unittest.TestCase):
    def test_exact_diagnostic_grammar(self):
        marker=b'{"prestart":"EXEC_ATTEMPT","elapsed":1,"remaining":34}\n'
        self.assertIsNotNone(I.native_diagnostics(marker,success=True)['prestart'])
        failure=b'{"result":"REJECTED","classification":"DEPENDENCY","reason":"PRESTART_TIMEOUT","effects":"NONE"}\n'
        self.assertEqual(I.native_diagnostics(failure,success=False)['failure']['effects'],'NONE')
        for raw in (b'',marker+marker,marker+b'warning\n',marker.replace(b':1,',b':true,'),marker.replace(b':34}',b':40}')):
            with self.subTest(raw=raw),self.assertRaises(Rejected):I.native_diagnostics(raw,success=True)
        for raw in (failure.replace(b'NONE',b'STOP'),failure.replace(b'"effects"',b'"unknown"')):
            with self.assertRaises(Rejected):I.native_diagnostics(raw,success=False)
    def test_fresh_child_scope_and_consumed_descriptor(self):
        with budget(seconds=5,category='CHILD_SCOPE_TEST'):
            end=CURRENT.get().deadline
            with patch.dict(os.environ,{'AIEB_PARENT_DEADLINE':'1','AIEB_PRESTART_FD':'8','AIEB_PRESTART_DESCRIPTOR':'old','PYTHONPYCACHEPREFIX':'old'}):
                env=I.child_environment(end)
                self.assertEqual(float(env['AIEB_PARENT_DEADLINE']),end)
                self.assertEqual(env['PYTHONDONTWRITEBYTECODE'],'1')
                for key in ('AIEB_PRESTART_FD','AIEB_PRESTART_DESCRIPTOR','PYTHONPYCACHEPREFIX'):self.assertNotIn(key,env)
            for value in (end+1,float('nan'),time.monotonic()-1):
                with self.assertRaises(Rejected):I.child_environment(value)
    def test_missing_scope_and_legacy_execution_refused(self):
        token=CURRENT.set(None)
        try:
            with self.assertRaises(Rejected):I.child_environment(time.monotonic()+1)
        finally:CURRENT.reset(token)
        with self.assertRaises(Rejected):I.launch_argv({'schema':1},['version'])
