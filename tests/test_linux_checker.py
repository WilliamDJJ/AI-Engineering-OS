"""Actual Linux checker entry and child cleanup; no emulated Linux acceptance."""
import hashlib,json,os,runpy,signal,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import fs_identity,linux_platform
from bridge.mac_local.local import Rejected

@unittest.skipUnless(sys.platform=='linux','Requires actual Linux procfs/syscalls; Mac cannot establish this result')
@unittest.skipUnless(sys.prefix!=sys.base_prefix,'Requires the actual installed entry')
class LinuxChecker(unittest.TestCase):
    def setUp(self):
        self.python=Path(sys.executable).resolve()
        if any(c.isspace() for c in str(self.python)):
            self.skipTest('Native process contract requires a whitespace-free interpreter path')
        self.source=Path(__file__).resolve().parents[1]
        proof=getattr(sys,'_aieb_native_prestart',None)
        if not proof:self.skipTest('Requires the reviewed native Linux run-script entry')
        from bridge.mac_local.installation import require_entry
        require_entry()
        self.launcher=Path(proof['descriptor']).with_name('ai-engineering-os')
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-checker-test-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()

    def assert_reaped(self,child):
        self.assertIsNotNone(child.returncode)
        with self.assertRaises(ChildProcessError):os.waitpid(child.pid,os.WNOHANG)
        with self.assertRaises(Rejected):linux_platform.process_identity(child.pid)

    def test_documented_installed_command_reports_real_capabilities_and_cleanup(self):
        # Same scratch filesystem as the checker, independently observed through
        # the real installed identity consumer. Unsupported hosts must report it.
        probe=self.root/'identity-probe';probe.write_bytes(b'owned');probe.chmod(0o600)
        try:identity=fs_identity.persistent(probe)
        except Rejected:identity=None
        start=time.monotonic()
        script=self.source/'tools/check_linux.py'
        cp=subprocess.run([str(self.launcher),'run-script','--path',str(script),'--sha256',hashlib.sha256(script.read_bytes()).hexdigest()],
                          cwd='/',env={**os.environ,'TMPDIR':str(self.root)},capture_output=True,text=True,timeout=25)
        self.assertLess(time.monotonic()-start,25)
        self.assertEqual(cp.returncode,0,cp.stderr);self.assertNotIn('Traceback',cp.stderr)
        report=json.loads(cp.stdout)
        self.assertFalse(report['native_acceptance'])
        self.assertEqual((report['native_service_effects'],report['provider_effects']),(0,0))
        self.assertEqual(report['systemd_login_reboot'],'NOT_RUN');self.assertEqual(report['uid'],os.getuid())
        real=report['real_syscalls']
        for key in ['exclusive_publication','process_incarnation','exited_process','symlink_reject','hardlink_reject']:
            self.assertEqual(real[key],'PASS',key)
        if identity is None:
            self.assertEqual(real['persistent_identity']['result'],'UNAVAILABLE_FAIL_CLOSED')
            self.assertTrue(real['persistent_identity']['reason'])
        else:
            self.assertEqual(real['persistent_identity'],{'result':'PASS','filesystem':identity['filesystem']})
        try:
            manager=subprocess.run(['/usr/bin/systemctl','--user','is-system-running'],capture_output=True,timeout=5)
        except (OSError,subprocess.TimeoutExpired) as error:
            self.assertEqual(report['user_manager'],{'reachable':False,'reason':type(error).__name__})
        else:
            self.assertEqual(report['user_manager'],{'reachable':manager.returncode==0,'returncode':manager.returncode})
        child=report['probe_child'];self.assertIs(child['reaped'],True)
        self.assertIn(child['returncode'],(0,-signal.SIGTERM))
        with self.assertRaises(Rejected):linux_platform.process_identity(child['pid'])
        self.assertEqual(list(self.root.iterdir()),[probe])

    def test_original_whitespace_argv_still_rejects_and_owned_child_is_reaped(self):
        child=subprocess.Popen([str(self.python),'-I','-B','-c','import time;time.sleep(10)'])
        start=time.monotonic()
        try:
            with self.assertRaisesRegex(Rejected,'Ambiguous Linux process argv'):
                linux_platform.process_identity(child.pid)
        finally:child.terminate();child.wait(timeout=5)
        self.assertLess(time.monotonic()-start,6);self.assert_reaped(child)

    def test_checker_failure_after_spawn_terminates_and_reaps_real_child(self):
        check=runpy.run_path(str(self.source/'tools/check_linux.py'))['check'];children=[];spawn=subprocess.Popen
        def tracked(*args,**kwargs):
            child=spawn(*args,**kwargs);children.append(child);return child
        start=time.monotonic()
        # Only inject an observation failure, after a real owned process was
        # spawned; do not substitute the successful documented entry above.
        with patch.object(subprocess,'Popen',side_effect=tracked),patch.object(linux_platform,'process_identity',side_effect=Rejected('isolated observation interruption')):
            with self.assertRaisesRegex(Rejected,'isolated observation interruption'):check()
        self.assertLess(time.monotonic()-start,6);self.assertEqual(len(children),1)
        self.assert_reaped(children[0])
