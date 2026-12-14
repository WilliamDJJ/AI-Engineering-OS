"""Actual installed lifecycle; only finite service/process metadata is substituted."""
import copy,time,unittest
from unittest.mock import patch
import test_start_confirmation as start_controls
from bridge.mac_local import lifecycle as L,platform_service as P,fs_identity as F
from bridge.mac_local.local import Rejected

class RecoveryStartup(unittest.TestCase):
    setUp=start_controls.StartConfirmation.setUp
    tearDown=start_controls.StartConfirmation.tearDown
    command=start_controls.StartConfirmation.command
    pending=start_controls.StartConfirmation.pending
    retained=start_controls.StartConfirmation.retained
    sample=start_controls.StartConfirmation.sample
    status=start_controls.StartConfirmation.status
    def test_admitted_predecessor_status_is_irrelevant_only_with_complete_other_identity(self):
        self.status(self.sample(revision=0,pid=222,process_identity='prior-process'))
        with patch.object(L,'process_identity',return_value=self.process):self.assertTrue(self.command('start')['confirmed'])
        self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)
    def test_complete_identity_contradictions_and_unknown_sources(self):
        self.pending()
        for delta in ({'pid':222,'process_identity':self.process},{'pid':321,'process_identity':'replacement'},
                      {'pid':True},{'revision':True},{'process_identity':False},{'boot_identity':'unknown-boot'},
                      {'pid':222,'process_identity':'prior','source_sha256':'f'*64},
                      {'revision':0},{'lock_identity':[0,0]}):
            with self.subTest(delta=delta):
                self.status(self.sample(**delta))
                with patch.object(L,'process_identity',return_value=self.process),self.assertRaises(Rejected):self.command('reconcile')
                self.retained()
    def test_shared_classifier_second_read_rejects_wrong_current_source(self):
        with patch.object(L,'process_identity',return_value=self.process):self.command('start')
        manager=L.controller(self.f.path,reader=self.f.reader,layout=self.f.layout,boundary=self.f.boundary,deployment=self.f.deployment)
        with patch.object(L,'process_identity',return_value=self.process):proof=L.start_target(manager,time.monotonic()+15)
        with self.assertRaises(Rejected):L.classify_start_sample(manager,self.sample(source_sha256='f'*64),proof,boot=P.boot_identity())
    def test_incomplete_first_identity_never_becomes_start_confirmation(self):
        self.pending()
        manager=L.controller(self.f.path,reader=self.f.reader,layout=self.f.layout,boundary=self.f.boundary,deployment=self.f.deployment)
        self.status(self.sample(process_identity=None))
        from bridge.mac_local.health import budget
        with patch.object(L,'classify_start_sample',wraps=L.classify_start_sample) as classified:
            with self.assertRaises(Rejected),budget(seconds=1),patch.object(L,'process_identity',return_value=self.process):
                L.confirm_start(manager,'control/00000001')
            self.assertGreater(classified.call_count,0)
        self.retained()

    def test_final_boot_read_cannot_outlive_original_local_or_inherited_deadline(self):
        import types
        self.f.boundary.running=True
        manager=L.controller(self.f.path,reader=self.f.reader,layout=self.f.layout,boundary=self.f.boundary,deployment=self.f.deployment)
        original_boot=P.boot_identity();clock=time.monotonic
        for seconds in (15,.1):
            offset=[0.];calls=[0];deadline=clock()+seconds
            def boot():
                calls[0]+=1
                if calls[0]==2:offset[0]=seconds+1
                return original_boot
            with self.subTest(seconds=seconds),patch.object(L,'process_identity',return_value=self.process),patch.object(P,'boot_identity',side_effect=boot),patch.object(L,'time',types.SimpleNamespace(monotonic=lambda:clock()+offset[0])):
                with self.assertRaisesRegex(Rejected,'expired after final identity read'):L.start_target(manager,deadline)
            self.assertEqual(calls[0],2)
            self.assertEqual(self.f.boundary.calls.count('bootstrap'),0)

    def test_actual_pending_confirmation_waits_for_first_complete_publication(self):
        # Finite external publication schedule; lifecycle/classifier/locks are real.
        self.status(self.sample(process_identity=None,boot_identity=None))
        original=self.f.boundary.call;reads=[]
        def publication(op,target,*a,**kw):
            out=original(op,target,*a,**kw)
            if op=='print':
                reads.append(op)
                if len(reads)==3:self.status(self.sample())
            return out
        with patch.object(L,'process_identity',return_value=self.process),patch.object(self.f.boundary,'call',side_effect=publication):
            self.assertTrue(self.command('start')['confirmed'])
        self.assertGreaterEqual(len(reads),3)
        self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)

    def test_incomplete_identity_cannot_retarget_service_during_wait(self):
        self.status(self.sample(process_identity=None,boot_identity=None))
        calls=[0]
        def replacement(pid,**kw):
            calls[0]+=1
            return self.process if calls[0]<3 else 'replacement '+' '.join(self.args)
        with patch.object(L,'process_identity',side_effect=replacement),self.assertRaisesRegex(Rejected,'retarget'):
            self.command('start')
        self.retained()
    def test_incomplete_other_process_is_not_a_pending_current_identity(self):
        self.status(self.sample(pid=222,process_identity=None,boot_identity=None))
        with patch.object(L,'process_identity',return_value=self.process),self.assertRaisesRegex(Rejected,'Incomplete unrelated'):
            self.command('start')
        self.retained()

    def test_partial_process_contradiction_refuses_before_wait(self):
        self.status(self.sample(process_identity='wrong-process',boot_identity=None))
        with patch.object(L,'process_identity',return_value=self.process),patch.object(L.time,'sleep') as sleep:
            with self.assertRaisesRegex(Rejected,'contradictory identity'):self.command('start')
        sleep.assert_not_called();self.retained()

    def test_pending_publication_disappearance_cannot_confirm_or_reconcile(self):
        from bridge.mac_local.health import budget
        self.pending()
        manager=L.controller(self.f.path,reader=self.f.reader,layout=self.f.layout,boundary=self.f.boundary,deployment=self.f.deployment)
        self.status(self.sample(process_identity=None,boot_identity=None))
        original=self.f.boundary.call;reads=[]
        def publication(op,target,*a,**kw):
            out=original(op,target,*a,**kw)
            if op=='print':
                reads.append(op)
                if len(reads)==3:manager.tree.path('runner-status.json').unlink()
            return out
        with patch.object(L,'process_identity',return_value=self.process),patch.object(self.f.boundary,'call',side_effect=publication):
            with self.assertRaises(Rejected),budget(seconds=.4):L.confirm_start(manager,'control/00000001')
        self.assertTrue(manager.tree.path('control/00000001-completion-required.json').exists())
        with patch.object(L,'process_identity',return_value=self.process):
            with self.assertRaises(Rejected),budget(seconds=.2):L.confirm_start(manager,'control/00000001')
            self.status(self.sample())
            with budget(seconds=15):self.assertEqual(L.confirm_start(manager,'control/00000001')['pid'],321)
        self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)

    def test_pending_then_old_publication_keeps_completion_requirement(self):
        from bridge.mac_local.health import budget
        self.pending();manager=L.controller(self.f.path,reader=self.f.reader,layout=self.f.layout,boundary=self.f.boundary,deployment=self.f.deployment)
        self.status(self.sample(process_identity=None,boot_identity=None));original=self.f.boundary.call;reads=[]
        def publication(op,target,*a,**kw):
            out=original(op,target,*a,**kw)
            if op=='print':
                reads.append(op)
                if len(reads)==3:self.status(self.sample(pid=222,process_identity='prior-process',revision=0))
            return out
        with patch.object(L,'process_identity',return_value=self.process),patch.object(self.f.boundary,'call',side_effect=publication):
            with self.assertRaises(Rejected),budget(seconds=.4):L.confirm_start(manager,'control/00000001')
        self.retained()
