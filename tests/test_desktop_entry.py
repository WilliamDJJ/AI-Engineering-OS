"""Actual installed desktop-local source loader and native-authority separation."""
import json,subprocess,sys,unittest
from pathlib import Path
@unittest.skipUnless(sys.prefix!=sys.base_prefix,'Actual copied installation required')
class LocalEntry(unittest.TestCase):
    def call(self,*args):
        from bridge.mac_local.installation import entry_path
        return subprocess.run([sys.executable,'-I','-B','-S',str(entry_path()),'--desktop-local',*args],capture_output=True,text=True,timeout=20)
    def test_local_doctor_and_version(self):
        r=self.call('doctor');self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(json.loads(r.stdout)['version'],'1.1.3')
        self.assertEqual(self.call('version').returncode,0)
    def test_local_entry_cannot_claim_installation_or_native_runner(self):
        for verb in ['installation-record','native','desktop-native','runner','run-script','service']:
            r=self.call(verb);self.assertEqual(r.returncode,2);self.assertIn('no native admission authority',r.stderr)
    def test_matching_timestamp_application_cache_is_never_executed(self):
        import py_compile,tempfile,os,importlib.util
        from bridge.mac_local.installation import entry_path
        package=entry_path().parents[3];source=package/'mac_local/__init__.py';raw=source.read_bytes();st=source.stat()
        cache=Path(importlib.util.cache_from_source(str(source)));cache.parent.mkdir(exist_ok=True)
        if cache.exists():self.skipTest('Preexisting cache preserved')
        with tempfile.TemporaryDirectory() as d:
            altered=Path(d)/'__init__.py';payload=b"raise RuntimeError('UNAUDITED_DESKTOP_CACHE')\n"
            self.assertGreaterEqual(len(raw),len(payload));altered.write_bytes(payload+b' '*(len(raw)-len(payload)));os.utime(altered,ns=(st.st_atime_ns,st.st_mtime_ns));py_compile.compile(str(altered),cfile=str(cache),doraise=True)
            self.addCleanup(cache.unlink);r=self.call('doctor');self.assertEqual(r.returncode,0,r.stderr);self.assertNotIn('UNAUDITED',r.stderr);self.assertTrue(cache.exists())
