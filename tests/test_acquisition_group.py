"""Bounded real fork/flock tests. Only selector/signal failure cuts are injected.

A reaped leader is not group quiescence. No live service/provider is used.
Mac-only controls use the actual isolated admitted Runner/Journal entries.
"""
import errno
import fcntl
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from bridge.mac_local import provider as P
from bridge.mac_local.mock import MockWorkspace
from bridge.mac_local.health import Session,budget,HealthFailure,assess
from bridge.mac_local.local import Rejected
from bridge.mac_local.workflow import DispatchStopped,UnknownOutcome
from bridge.mac_local.fixtures import discussion


class GroupFixture:
    def group_failure(self,domain,base,session,*,failed_signal=True,on_started=lambda:None,reader=None):
        marker=base/'descendant';self.marker=marker;self.children=[]
        self.child_deadline=time.monotonic()+5
        code=('import os,time;from pathlib import Path;p=os.fork();'
              'Path('+repr(str(marker))+').write_text(str(os.getpid())) if p==0 else None;'
              'time.sleep(3);os._exit(0)')
        spawn=P.subprocess.Popen;primary=OSError(errno.EMFILE,'selector failed after real descendant startup')
        def tracked(*a,**kw):
            child=spawn(*a,**kw);self.children.append(child);return child
        def fail():
            end=time.monotonic()+1.5
            while not marker.exists() and time.monotonic()<end:time.sleep(.01)
            self.assertTrue(marker.exists());on_started();raise primary
        real_signal=P.os.killpg
        signal_patch=patch.object(P.os,'killpg',side_effect=PermissionError('injected group signal failure') if failed_signal else real_signal)
        with patch.object(P.subprocess,'Popen',side_effect=tracked),patch.object(P.selectors,'DefaultSelector',side_effect=fail),signal_patch as signals:
            with self.assertRaises(OSError) as caught,budget(seconds=4,session=session):
                args=[sys.executable,'-I','-B','-c',code]
                if reader:reader(args)
                else:P.OwnedChild(domain).run(args,base,category='PROVIDER_READ')
        self.assertIs(caught.exception,primary);self.assertEqual(signals.call_count,1)
        self.assertEqual(len(self.children),1);child=self.children[0]
        self.assertEqual(child.returncode,-9);self.assertTrue(child.stdout.closed and child.stderr.closed)
        with self.assertRaises(ChildProcessError):os.waitpid(child.pid,os.WNOHANG)
        self.assertEqual(domain.owned_children,int(failed_signal));self.assertEqual(domain.stopping,failed_signal)
        self.assertEqual(session.operation['group_unresolved'],failed_signal)
        self.assertEqual(session.operation['state'],'FAILED');self.assertEqual(session.sequence,self.sequence_before)
        if failed_signal:
            self.assertIn('group signal failure',primary.__notes__[0]);os.kill(int(marker.read_text()),0)
        return primary

    def lock_free(self,path):
        fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW)
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return False
            return True
        finally:os.close(fd)

    def wait_release(self,path):
        while not self.lock_free(path) and time.monotonic()<self.child_deadline:time.sleep(.02)
        self.assertTrue(self.lock_free(path),'bounded descendant must actually release its inherited FD')

    def denied(self,work,provider):
        with self.assertRaises((Rejected,HealthFailure,DispatchStopped)):work.before_effect()
        with self.assertRaises((Rejected,HealthFailure,DispatchStopped)):provider._call(['issue','create'])
        with self.assertRaises((Rejected,HealthFailure,DispatchStopped)):provider._call(['project','list'])


class GroupOwnership(GroupFixture,unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-group-');self.base=Path(self.tmp.name).resolve();self.root=self.base/'mock'
        MockWorkspace.create(self.root);self.w=MockWorkspace(self.root);self.lock=self.root/'domain/runner.lock'
        self.session=Session(self.w.domain,lambda:False,lambda:None);self.sequence_before=0
        self.child_deadline=time.monotonic();self.children=[]
    def tearDown(self):
        self.w.close()
        # Non-child descendants self-exit; actual inherited flock release is
        # observed. Never claim waitpid collection of a non-child.
        self.wait_release(self.lock)
        for c in self.children:c.wait(timeout=1)
        self.tmp.cleanup()
    def test_successful_whole_group_cleanup_releases_inherited_writer(self):
        self.group_failure(self.w.domain,self.base,self.session,failed_signal=False)
        self.w.close();start=time.monotonic()
        self.wait_release(self.lock);self.assertLess(time.monotonic()-start,1)
        with MockWorkspace(self.root) as w:w.domain.check();w.workflow.before_effect()
    def test_failed_group_read_without_effect_row_holds_all_entries_and_reopens_only_after_exit(self):
        self.assertEqual(self.w.domain.store.db.execute('SELECT count(*) FROM effects').fetchone()[0],0)
        self.group_failure(self.w.domain,self.base,self.session)
        with patch.object(self.w.transport,'call',side_effect=AssertionError('transport must not run')) as call:self.denied(self.w.workflow,self.w.provider)
        self.assertEqual(call.call_count,0)
        self.w.close();self.assertFalse(self.lock_free(self.lock))
        with self.assertRaises(BlockingIOError):MockWorkspace(self.root)
        self.wait_release(self.lock)
        with MockWorkspace(self.root) as w:
            w.workflow.before_effect();self.assertEqual(w.provider._call(['issue','list','--project',w.project['project_id'],'--offset','0']),({'issues':[],'has_more':False},''));self.assertFalse(w.domain.stopping)
    def test_possible_effect_remains_unknown_after_exact_new_instance_recovery(self):
        self.w.draft(discussion());self.w.approval('publish');rid=self.w.current();original=self.w.transport.call
        def call(args):
            if args[:2]==['issue','create']:self.group_failure(self.w.domain,self.base,self.session);raise OSError('possible effect interrupted')
            return original(args)
        with patch.object(self.w.transport,'call',side_effect=call):
            with self.assertRaisesRegex(OSError,'possible effect'):self.w.publish()
        effect=self.w.domain.store.effect(rid+':create');self.assertIsNone(effect['response']);self.assertNotEqual(effect['disposition'],'COMMITTED')
        self.denied(self.w.workflow,self.w.provider);self.w.close();self.wait_release(self.lock)
        with MockWorkspace(self.root) as w:
            with self.assertRaises(UnknownOutcome):w.publish()
            self.assertEqual(w.domain.store.effect(rid+':create'),effect)
            self.assertEqual(w.transport.read()['effects'],{'create':0,'assign':0,'execute':0})
    def test_late_failure_after_reap_never_signals_reusable_group(self):
        spawn=P.subprocess.Popen;poll=self.session.guard
        def tracked(*a,**kw):
            c=spawn(*a,**kw);self.children.append(c);return c
        def guard(*a,**kw):
            if self.children and self.children[0].returncode is not None:raise HealthFailure('CANCELLED')
            return poll(*a,**kw)
        with patch.object(P.subprocess,'Popen',side_effect=tracked),patch.object(self.session,'guard',side_effect=guard),patch.object(P.os,'killpg') as signals:
            with self.assertRaises(HealthFailure),budget(seconds=2,session=self.session):P.OwnedChild(self.w.domain).run([sys.executable,'-I','-B','-c','print("done")'],self.base)
        self.assertEqual(signals.call_count,0);self.assertEqual(self.w.domain.owned_children,1);self.assertTrue(self.w.domain.stopping)
        self.denied(self.w.workflow,self.w.provider)


@unittest.skipUnless(sys.platform=='darwin','Actual enrolled APFS Runner; portable fork/flock controls above run on Linux')
class GroupControl(GroupFixture,unittest.TestCase):
    def setUp(self):
        from native_fixture import Fixture
        from bridge.mac_local.runner import Runner
        self.f=Fixture();self.f.apply();self.f.reopen();self.base=self.f.base
        self.r=Runner(self.f.domain,self.f.workflow);self.r.tick();self.target=self.r.control_target()
        self.lock=self.f.layout.domain_root/'runner.lock';self.sequence_before=self.r.health.sequence
        self.children=[];self.child_deadline=time.monotonic()
    def tearDown(self):
        self.f.domain.close();self.wait_release(self.lock)
        for c in self.children:c.wait(timeout=1)
        self.f.close()
    def preparing(self):
        self.request=self.r.control.request(self.target)
        self.assertTrue(self.r.prepare_control(self.request,self.target))
        self.assertEqual(self.r.control.inspect(self.request['request_id'])['state'],'PREPARING')
    def test_committed_preparing_group_failure_denies_actual_ready_signal_and_effect_entries(self):
        self.group_failure(self.f.domain,self.base,self.r.health,on_started=self.preparing)
        ready=self.r.control.ready
        with patch.object(self.r.control,'ready',wraps=ready) as actual:self.r.idle_fault_boundary()
        self.assertEqual(actual.call_count,1);self.assertEqual(actual.call_args.kwargs['children'],1)
        rid=self.request['request_id'];self.assertEqual(self.r.control.inspect(rid)['state'],'PREPARING')
        with patch.object(self.f.fake,'call',side_effect=AssertionError('no transport')) as calls:self.denied(self.f.workflow,self.f.provider)
        self.assertEqual(calls.call_count,0)
        verify=lambda:(_ for _ in ()).throw(AssertionError('must not verify/send'))
        with self.assertRaises(Rejected):self.r.control.commit(rid,self.target,verify,verify)
        self.r.control.cancel(rid);self.r.control_held=False;self.r.control_request=None
        self.r.idle_fault_boundary();self.assertTrue(self.r.sync_hold());self.assertEqual(self.f.domain.owned_children,1)
        self.denied(self.f.workflow,self.f.provider);self.assertFalse(assess(self.r._status([],True))['healthy'])
    def test_evidence_reader_without_pending_effect_retains_group_and_blocks_new_ready(self):
        from bridge.mac_local.admission import NativeEvidenceReader
        from types import SimpleNamespace
        reader=object.__new__(NativeEvidenceReader);reader.cwd=SimpleNamespace(root=self.base)
        # _read uses the CURRENT session's actual Domain, including inherited FD.
        self.group_failure(self.f.domain,self.base,self.r.health,reader=lambda args:reader._read(args,1048576))
        self.assertEqual(self.f.domain.store.db.execute("SELECT count(*) FROM effects WHERE disposition!='COMMITTED'").fetchone()[0],0)
        req=self.r.control.request(self.target);self.r.idle_fault_boundary()
        self.assertEqual(self.r.control.inspect(req['request_id'])['state'],'CANCELLED')
        self.denied(self.f.workflow,self.f.provider)
        old_instance=self.r.health.instance;self.f.domain.close()
        with self.assertRaises(BlockingIOError):self.f.permit().open()
        self.wait_release(self.lock);self.f.reopen()
        from bridge.mac_local.runner import Runner
        new=Runner(self.f.domain,self.f.workflow);sample=new.tick()
        self.assertNotEqual(new.health.instance,old_instance);self.assertTrue(assess(sample)['healthy'])
        self.f.workflow.before_effect()
    def test_successful_group_cleanup_allows_actual_ready_at_committed_hold(self):
        self.group_failure(self.f.domain,self.base,self.r.health,failed_signal=False,on_started=self.preparing)
        rid=self.request['request_id'];ready=self.r.control.ready;observed=[]
        def acknowledge(*a,**kw):
            value=ready(*a,**kw);observed.append(value['state']);self.r.control.cancel(rid);return value
        with patch.object(self.r.control,'ready',side_effect=acknowledge):self.r.idle_fault_boundary()
        self.assertEqual(observed,['READY']);self.assertTrue(self.r.sync_hold())
        self.denied(self.f.workflow,self.f.provider)
