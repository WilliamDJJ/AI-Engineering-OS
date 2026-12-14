"""Real bounded children/pipe/flock controls; only failure cuts are injected.

Portable mock-domain tests run on Mac/Linux; enrolled tests require real APFS.
No remote CLI, service, authentication, or production state is used.
"""
import errno
import fcntl
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from bridge.mac_local import provider as P, domain as D, fs_identity as I
from bridge.mac_local.mock import MockWorkspace
from bridge.mac_local.health import Session, budget, HealthFailure
from bridge.mac_local.local import Rejected
from bridge.mac_local.fixtures import discussion
from bridge.mac_local.workflow import UnknownOutcome


class ChildAcquisition(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-acquisition-')
        self.base=Path(self.tmp.name).resolve();self.root=self.base/'mock'
        MockWorkspace.create(self.root);self.w=MockWorkspace(self.root)
        self.children=[];self.selectors=[];self.pipes=[];self.stop=False
        self.session=Session(self.w.domain,lambda:self.stop,lambda:None)
        self.spawn=P.subprocess.Popen;self.selector=selectors.DefaultSelector
        self.spawn_patch=patch.object(P.subprocess,'Popen',side_effect=self.tracked_spawn)
        self.spawn_patch.start()

    def tearDown(self):
        self.spawn_patch.stop()
        # Old-code reproduction also uses bounded self-terminating children.
        # Manual fixture cleanup is not credited as product cleanup.
        for child in self.children:
            child.wait(timeout=5)
            
            if not child.stdout.closed:child.stdout.close()
            if not child.stderr.closed:child.stderr.close()
        for selector in self.selectors:selector.close()
        self.w.close();self.tmp.cleanup()

    def tracked_spawn(self,*args,**kw):
        child=self.spawn(*args,**kw);self.children.append(child)
        self.pipes.extend([child.stdout.fileno(),child.stderr.fileno()])
        return child

    def run_child(self,code='import time; time.sleep(2)',**kw):
        with budget(seconds=3,session=self.session):
            return P.OwnedChild(self.w.domain).run([sys.executable,'-I','-B','-c',code],self.base,**kw)

    def assert_clean(self,unresolved_groups=0):
        self.assertEqual(getattr(self.w.domain,'owned_children',0),unresolved_groups)
        if unresolved_groups:self.assertTrue(self.w.domain.stopping)
        for child in self.children:
            self.assertIsNotNone(child.returncode,'product must reap before returning')
            with self.assertRaises(ChildProcessError):os.waitpid(child.pid,os.WNOHANG)
            self.assertTrue(child.stdout.closed);self.assertTrue(child.stderr.closed)
        for fd in self.pipes:
            with self.assertRaises(OSError):os.fstat(fd)
        for selector in self.selectors:self.assertFalse(selector.get_map())
        # The exact inherited lock must not remain after the parent releases it.
        self.w.close()
        with MockWorkspace(self.root) as reopened:reopened.domain.check()

    def broken_selector(self,registration,*,close_error=False):
        real=self.selector();self.selectors.append(real)
        class Broken:
            n=0
            def register(inner,*a,**kw):
                inner.n+=1
                if inner.n==registration:raise OSError(errno.EMFILE,'injected register acquisition failure')
                return real.register(*a,**kw)
            def close(inner):
                real.close()
                if close_error:raise OSError('injected selector close error after release')
            def __getattr__(inner,name):return getattr(real,name)
        return Broken()

    def failed_setup(self,cut):
        error=OSError(errno.EMFILE,'injected selector constructor acquisition failure')
        factory=(lambda:(_ for _ in ()).throw(error)) if cut==0 else lambda:self.broken_selector(cut)
        start=time.monotonic()
        with patch.object(P.selectors,'DefaultSelector',side_effect=factory),self.assertRaises(OSError):self.run_child()
        self.assertLess(time.monotonic()-start,1.5)
        self.assertEqual(self.session.operation['state'],'FAILED');self.assertTrue(self.session.operation['launched'])
        self.assertEqual(self.session.sequence,0);self.assert_clean()

    def test_selector_constructor_failure(self):self.failed_setup(0)
    def test_first_registration_failure(self):self.failed_setup(1)
    def test_second_registration_failure(self):self.failed_setup(2)

    def test_normal_completion_buffers_and_session_progress(self):
        result=self.run_child('import sys; print("out"); print("err",file=sys.stderr)')
        self.assertEqual(result,(0,b'out\n',b'err\n'));self.assertEqual(self.session.operation['state'],'RETURNED')
        self.assertEqual(self.session.sequence,1);self.assert_clean()

    def test_failed_spawn_finishes_operation_without_child(self):
        failure=OSError(errno.EAGAIN,'injected failed spawn')
        with patch.object(P.subprocess,'Popen',side_effect=failure),self.assertRaises(OSError) as caught:self.run_child()
        self.assertIs(caught.exception,failure);self.assertEqual(self.children,[])
        self.assertEqual(self.session.operation['state'],'FAILED');self.assertFalse(self.session.operation['launched'])
        self.assertEqual(self.session.sequence,0);self.assert_clean()

    def test_timeout_reaps_real_child(self):
        with self.assertRaisesRegex(HealthFailure,'OPERATION_TIMEOUT'):self.run_child(timeout=.1)
        self.assertEqual(self.session.operation['state'],'OPERATION_TIMEOUT');self.assert_clean()

    def test_cancel_after_spawn_reaps_without_late_success(self):
        def spawn(*a,**kw):
            child=self.tracked_spawn(*a,**kw);self.stop=True;return child
        with patch.object(P.subprocess,'Popen',side_effect=spawn),self.assertRaisesRegex(HealthFailure,'CANCELLED'):self.run_child()
        self.assertEqual(self.session.operation['state'],'CANCELLED');self.assertEqual(self.session.sequence,0);self.assert_clean()

    def test_cleanup_failures_do_not_hide_original_or_skip_other_resources(self):
        original=OSError(errno.EMFILE,'original selector failure');closed=[]
        def spawn(*a,**kw):
            child=self.tracked_spawn(*a,**kw);close=child.stdout.close
            def close_error():
                close();closed.append('stdout');raise OSError('injected close error after release')
            child.stdout.close=close_error
            self.addCleanup(setattr,child.stdout,'close',close)
            return child
        def factory():
            selected=self.broken_selector(1,close_error=True)
            def fail(*a,**kw):raise original
            selected.register=fail;return selected
        with patch.object(P.subprocess,'Popen',side_effect=spawn),patch.object(P.selectors,'DefaultSelector',side_effect=factory),patch.object(P.os,'killpg',side_effect=PermissionError('injected group signal error')),self.assertRaises(OSError) as caught:
            self.run_child()
        self.assertIs(caught.exception,original);self.assertEqual(len(original.__notes__),3)
        self.assertEqual(closed,['stdout']);self.assert_clean(unresolved_groups=1)

    def test_cleanup_failure_after_return_never_reports_progress(self):
        with patch.object(P.selectors,'DefaultSelector',side_effect=lambda:self.broken_selector(0,close_error=True)),self.assertRaisesRegex(OSError,'selector close'):
            self.run_child('print("complete")')
        self.assertEqual(self.session.sequence,0);self.assertEqual(self.session.operation['state'],'FAILED');self.assert_clean()

    def test_reap_error_still_closes_all_handles_and_retains_original(self):
        original=OSError('injected setup interruption');waits=[]
        def spawn(*a,**kw):
            child=self.tracked_spawn(*a,**kw);wait=child.wait
            def wait_error(*args,**kwargs):
                result=wait(*args,**kwargs);waits.append(result)
                child.wait=wait
                raise OSError('injected wait diagnostic after actual reap')
            child.wait=wait_error;return child
        with patch.object(P.subprocess,'Popen',side_effect=spawn),patch.object(P.selectors,'DefaultSelector',side_effect=original),self.assertRaises(OSError) as caught:self.run_child()
        self.assertIs(caught.exception,original);self.assertEqual(len(waits),1)
        self.assertIn('actual reap',original.__notes__[0]);self.assert_clean()

    def test_interruption_during_setup_is_not_swallowed(self):
        failure=KeyboardInterrupt('injected acquisition interruption')
        with patch.object(P.selectors,'DefaultSelector',side_effect=failure),self.assertRaises(KeyboardInterrupt) as caught:self.run_child()
        self.assertIs(caught.exception,failure);self.assertEqual(self.session.operation['state'],'FAILED');self.assert_clean()

    def test_session_cancel_at_completion_never_reports_returned(self):
        def cancelled():raise HealthFailure('CANCELLED')
        with patch.object(self.session,'advance',side_effect=cancelled),self.assertRaisesRegex(HealthFailure,'CANCELLED'):self.run_child('print("done")')
        self.assertEqual(self.session.operation['state'],'CANCELLED');self.assertEqual(self.session.sequence,0);self.assert_clean()

    def test_output_bound_reaps_and_no_domain_evidence_neighbor(self):
        with self.assertRaisesRegex(Rejected,'output bound'):self.run_child('print("x"*100)',output_limit=8)
        self.assert_clean()
        self.assertEqual(P.OwnedChild().run([sys.executable,'-I','-B','-c','print("evidence")'],self.base),(0,b'evidence\n',b''))
        self.assert_clean()

    def test_workflow_possible_launch_keeps_original_unknown_effect(self):
        self.w.draft(discussion());self.w.approval('publish');rid=self.w.current()
        transport=self.w.transport.call;marker=self.base/'isolated-effect';dispatch=[]
        def failure_after_effect():
            until=time.monotonic()+1
            while not marker.exists() and time.monotonic()<until:time.sleep(.01)
            self.assertTrue(marker.exists());raise OSError('selector failed after possible effect')
        def call(args):
            if args[:2]==['issue','create']:
                dispatch.append(args)
                with patch.object(P.selectors,'DefaultSelector',side_effect=failure_after_effect):
                    self.run_child('from pathlib import Path; import time; Path('+repr(str(marker))+').write_bytes(b"effect"); time.sleep(2)')
            return transport(args)
        with patch.object(self.w.transport,'call',side_effect=call):
            with self.assertRaisesRegex(OSError,'possible effect'):self.w.publish()
            effect=self.w.domain.store.effect(rid+':create');self.assertIsNone(effect['response']);self.assertNotEqual(effect['disposition'],'COMMITTED')
            for _ in range(2):
                with self.assertRaises(UnknownOutcome):self.w.publish()
            self.assertEqual(effect,self.w.domain.store.effect(rid+':create'))
        self.assertEqual(len(dispatch),1);self.assertEqual(marker.read_bytes(),b'effect')
        self.assertEqual(self.w.transport.read()['effects'],{'create':0,'assign':0,'execute':0})
        self.assert_clean()


@unittest.skipUnless(sys.platform=='darwin','Real enrolled APFS metadata tests; Linux portable cleanup is separate')
class EnrolledWriterAcquisition(unittest.TestCase):
    def setUp(self):
        from native_fixture import Fixture
        self.f=Fixture();self.addCleanup(self.f.close);self.f.apply()
        self.acquired=[];self.real_flock=D.fcntl.flock;self.real_query=I.persistent_fd
        self.lock=self.f.layout.domain_root/'runner.lock'

    def flock(self,fd,how):
        value=self.real_flock(fd,how)
        if how==fcntl.LOCK_EX|fcntl.LOCK_NB and os.fstat(fd).st_ino==self.lock.stat().st_ino:self.acquired.append(fd)
        return value

    def cut(self,mode):
        queried=[];failure=Rejected('injected required APFS query unavailable')
        def query(fd,path):
            if self.acquired and fd==self.acquired[-1] and Path(path)==self.lock:
                queried.append(fd)
                if mode=='exception':raise failure
                value=self.real_query(fd,path);return {**value,'file_id':0}
            return self.real_query(fd,path)
        with patch.object(D.fcntl,'flock',side_effect=self.flock),patch.object(I,'persistent_fd',side_effect=query),self.assertRaises(Rejected) as caught:self.f.reopen()
        self.assertEqual(len(queried),1)
        if mode=='exception':self.assertIs(caught.exception,failure)
        try:
            with self.assertRaises(OSError):os.fstat(queried[0])
        finally:
            # Only old-source failure controls need this manual cleanup.
            try:os.close(queried[0])
            except OSError:pass
        self.f.reopen();self.f.domain.check()
        self.assertEqual(self.f.fake.calls,[])
        from bridge.mac_local.evolution import writer_probe
        with self.assertRaises(BlockingIOError):
            with writer_probe(self.f.layout.domain_root):pass
        self.f.domain.close();self.f.domain=None
        with writer_probe(self.f.layout.domain_root):pass

    def test_post_flock_required_metadata_exception(self):self.cut('exception')
    def test_post_flock_returned_identity_mismatch(self):self.cut('mismatch')

    def test_post_lock_runtime_snapshot_failure_releases_and_reopens(self):
        runtime=I.runtime
        def fail(path):
            if self.acquired:raise Rejected('injected runtime snapshot failure')
            return runtime(path)
        with patch.object(D.fcntl,'flock',side_effect=self.flock),patch.object(I,'runtime',side_effect=fail),self.assertRaisesRegex(Rejected,'runtime snapshot'):self.f.reopen()
        self.assertTrue(self.acquired)
        with self.assertRaises(OSError):os.fstat(self.acquired[-1])
        self.f.reopen();self.f.domain.check();self.assertEqual(self.f.fake.calls,[])
