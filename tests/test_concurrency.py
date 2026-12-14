"""Independent OS processes contend for the real isolated domain lock."""
import hashlib,json,subprocess,sys,tempfile,unittest
from pathlib import Path
from bridge.mac_local.mock import MockWorkspace
from bridge.mac_local.installation import entry_path

@unittest.skipUnless(sys.prefix!=sys.base_prefix,'Actual copied installed entry required')
class ProcessLock(unittest.TestCase):
    def test_other_process_refuses_writer_then_acquires_after_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/'work';MockWorkspace.create(root);helper=Path(__file__).with_name('lock_probe.py')
            args=[sys.executable,'-I','-B','-S',str(entry_path()),'run-script','--path',str(helper),'--sha256',hashlib.sha256(helper.read_bytes()).hexdigest(),str(root)]
            w=MockWorkspace(root)
            try:
                before=w.domain.store.db.execute('select count(*) from events').fetchone()[0]
                r=subprocess.run(args,capture_output=True,text=True,timeout=15);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(json.loads(r.stdout),{'acquired':False,'provider_calls':0,'writes':0})
                self.assertEqual(w.domain.store.db.execute('select count(*) from events').fetchone()[0],before)
            finally:w.close()
            r=subprocess.run(args,capture_output=True,text=True,timeout=15);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(json.loads(r.stdout),{'acquired':True,'requests':0,'provider_calls':0})
