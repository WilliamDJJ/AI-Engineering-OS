"""Isolated ordinary journal/status failures; no signals or live provider calls.

The child subprocess and selector are finite external test doubles. These cases
exercise diagnostic propagation, not process inheritance or group containment.
"""
import copy,errno,io,json,sqlite3,sys,tempfile,unittest,uuid
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch
from bridge.mac_local import runner as R,health as H,provider as P
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.local import Rejected,strict_json
from bridge.mac_local.fault_control import ControlInterrupt,Journal
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

class ControlDiagnostics(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='aieb-control-diagnostic-');self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve();tree=OwnedTree(self.root)
        db=sqlite3.connect(':memory:');self.addCleanup(db.close)
        db.executescript('CREATE TABLE requests(id TEXT); CREATE TABLE effects(disposition TEXT);')
        self.d=NS(tree=tree,read_only=False,envelope={'domain_id':str(uuid.uuid4()),'generation':1},
            admission=NS(evolved=False,config={'revision':1,'source_sha256':'a'*64}),
            store=NS(db=db),lock_identity={'synthetic':True},mode='TEST_ONLY',closed=False,
            stopping=False,owned_children=0,fd=-1,check=lambda:None)
        self.r=R.Runner(self.d,NS());self.r.process_start='SYNTHETIC_PROCESS';self.r.boot_identity='SYNTHETIC_BOOT'
        self.d.control_held=lambda:self.r.control_held
        self.d.control_poll=self.r.poll_control
    def sample(self):return self.r._status([{'reason':'CONTROL_HELD'}] if self.r.control_held else [],True)
    def failure(self):return self.r.health.record()['diagnostics']['control_failure']
    def test_one_fresh_read_per_poll_and_new_lock_for_preparing(self):
        runner = self.r
        journal = runner.control
        with patch.object(journal, 'locked', wraps=journal.locked) as lock:
            runner.poll_control()
            self.assertEqual(lock.call_count, 1)
            runner.last_control_poll = 0
            runner.poll_control()
            self.assertEqual(lock.call_count, 2)
        request = journal.request(runner.control_target())
        runner.last_control_poll = 0
        with patch.object(journal, 'locked', wraps=journal.locked) as lock:
            with self.assertRaises(ControlInterrupt):
                runner.poll_control()
            self.assertEqual(lock.call_count, 2)
        journal.cancel(request['request_id'])
        self.assertTrue(journal.inspect(request['request_id'])['hold_committed'])
        self.assertTrue(runner.sync_hold())

    def test_poll_view_releases_on_error_and_rejects_stale_context(self):
        from contextvars import copy_context
        journal = self.r.control
        with self.assertRaises(OSError):
            with journal.poll_view():
                self.assertIsNone(journal.hold(self.r.control_instance()))
                context = copy_context()
                raise OSError('interrupted poll')
        with self.assertRaises(Rejected):
            context.run(journal.hold, self.r.control_instance())
        self.assertIsNone(journal.hold(self.r.control_instance()))

    def test_real_read_lock_contention_is_not_a_hold_or_failure(self):
        other=Journal(OwnedTree(self.root))
        with other.locked():
            self.assertFalse(self.r.sync_hold());self.r.poll_control();self.r.idle_fault_boundary()
        self.assertFalse(self.r.control_held);self.assertIsNone(self.failure())
        self.assertGreater(self.r.health.diagnostics['contention_count'],0)
        self.assertFalse(self.r.sync_hold());self.assertFalse((self.root/'fault-control.json').exists())
    def test_readonly_projection_and_poll_preserve_journal_and_sqlite(self):
        # One actual journal can be inspected concurrently by independent opens.
        q=self.r.control.request(self.r.control_target());self.r.control.cancel(q['request_id'])
        before=self.d.tree.read('fault-control.json');other=Journal(OwnedTree(self.root))
        for _ in range(5):
            self.assertEqual(other.inspect(q['request_id'])['state'],'CANCELLED')
            self.assertFalse(self.r.sync_hold())
        self.assertEqual(before,self.d.tree.read('fault-control.json'))
        self.assertEqual(self.d.store.db.execute('SELECT count(*) FROM effects').fetchone()[0],0)
    def test_permission_failure_survives_generic_hold_and_status_readback(self):
        with patch.object(self.r.control,'hold',side_effect=PermissionError(errno.EACCES,'PRIVATE_PATH')):
            self.assertTrue(self.r.sync_hold())
        with self.assertRaises(ControlInterrupt):self.r.poll_control()
        s=self.sample();read=strict_json(self.d.tree.read('runner-status.json'))
        self.assertEqual(read,s);f=s['health']['diagnostics']['first_failure']
        self.assertEqual((f['classification'],f['operation'],f['errno']),('FILE_ACCESS_DENIED','CONTROL_HOLD_READ',errno.EACCES))
        self.assertNotIn('PRIVATE_PATH',json.dumps(s));self.assertFalse(H.assess(s)['healthy'])
        self.assertEqual(H.assess(s)['diagnostics'],s['health']['diagnostics'])
    def test_expected_io_and_missing_read_fail_closed_distinct_from_contention(self):
        for error,kind in [(OSError(errno.EIO,'private'),'OS_ERROR'),(FileNotFoundError(errno.ENOENT,'private'),'FILE_NOT_FOUND')]:
            self.r.control_held=False;self.r.health.diagnostics['control_failure']=None
            with patch.object(self.r.control,'hold',side_effect=error):self.assertTrue(self.r.sync_hold())
            self.assertEqual(self.failure()['classification'],kind)
    def test_corrupt_json_and_malformed_shapes_are_bounded_holds(self):
        rid=str(uuid.uuid4())
        for value in [b'{',b'[]',encode({'schema':1,'requests':{rid:[]}}),encode({'schema':1,'requests':{rid:{'request_id':rid,'operation':'PREPARE_SIGKILL','state':[]}}})]:
            self.d.tree.write('fault-control.json',value,replace=True)
            self.r.control_held=False;self.r.health.diagnostics['control_failure']=None
            self.assertTrue(self.r.sync_hold());self.assertEqual(self.failure()['classification'],'STATE_REJECTED')
            self.assertEqual(self.d.tree.read('fault-control.json'),value)
    def test_malformed_deadline_history_target_reject_without_rewriting(self):
        q=self.r.control.request(self.r.control_target());v=strict_json(self.d.tree.read('fault-control.json'))
        for changes in [{'requested_mono':'bad'},{'history':[None]},{'target':None},{'target':{'domain':{},'instance_id':None}}]:
            bad=copy.deepcopy(v);bad['requests'][q['request_id']].update(changes)
            raw=encode(bad);self.d.tree.write('fault-control.json',raw,replace=True)
            self.assertTrue(self.r.sync_hold());self.assertEqual(self.d.tree.read('fault-control.json'),raw)
            self.assertEqual(self.failure()['classification'],'STATE_REJECTED')
    def test_changed_control_object_rejection_stays_held_after_later_good_read(self):
        with patch.object(self.r.control,'hold',side_effect=Rejected('Root identity changed')):self.assertTrue(self.r.sync_hold())
        first=copy.deepcopy(self.failure());self.assertTrue(self.r.sync_hold())
        self.assertEqual(self.failure(),first)
        with self.assertRaises(ControlInterrupt):self.r.control_guard()
    def test_pending_failure_is_retained_with_operation(self):
        with patch.object(self.r.control,'pending',side_effect=OSError(errno.EIO,'private')):
            with self.assertRaises(OSError):self.r.poll_control()
        self.assertTrue(self.r.control_held);self.assertEqual(self.failure()['operation'],'CONTROL_PENDING')
    def test_cancelled_preparing_obligation_retains_exact_history(self):
        q=self.r.control.request(self.r.control_target());self.r.prepare_control(q,self.r.control_target())
        self.r.control.cancel(q['request_id']);before=self.d.tree.read('fault-control.json')
        self.r.idle_fault_boundary();self.assertTrue(self.r.sync_hold())
        with self.assertRaises(ControlInterrupt):self.r.control_guard()
        self.assertEqual(before,self.d.tree.read('fault-control.json'))
        self.assertTrue(self.r.control.inspect(q['request_id'])['hold_committed'])
    def test_expired_preparing_obligation_retains_hold_and_original_record(self):
        at=[1000.];self.r.control.clock=lambda:at[0];self.r.control.wall=lambda:at[0]
        q=self.r.control.request(self.r.control_target());self.r.prepare_control(q,self.r.control_target())
        at[0]+=16;record=self.r.control.inspect(q['request_id'])
        self.assertEqual(record['state'],'EXPIRED');self.assertTrue(record['hold_committed'])
        before=self.d.tree.read('fault-control.json');self.assertTrue(self.r.sync_hold())
        self.r.idle_fault_boundary();self.assertEqual(before,self.d.tree.read('fault-control.json'))
        with self.assertRaises(ControlInterrupt):self.r.control_guard()
    def test_ready_failure_survives_finally_control_held_label(self):
        q=self.r.control.request(self.r.control_target());self.r.prepare_control(q,self.r.control_target())
        before=self.d.tree.read('fault-control.json')
        with patch.object(self.r.control,'ready',side_effect=OSError(errno.ENOSPC,'private')):self.r.idle_fault_boundary()
        self.assertEqual(self.r.last_error,'CONTROL_HELD');self.assertFalse(self.r.control_waiting)
        self.assertEqual(self.failure()['operation'],'CONTROL_READY_WAIT');self.assertEqual(self.failure()['errno'],errno.ENOSPC)
        self.assertEqual(before,self.d.tree.read('fault-control.json'));self.assertTrue(self.r.control_held)
    def test_first_failure_control_failure_and_secondary_are_separate_bounded_records(self):
        self.r.health.record_failure(Rejected('private'*10000),operation='DEPENDENCY_CHECK')
        first=copy.deepcopy(self.r.health.diagnostics['first_failure'])
        with patch.object(self.r.control,'hold',side_effect=PermissionError(errno.EACCES,'private')):self.r.sync_hold()
        for _ in range(20):self.r.health.record_failure(OSError(errno.EIO,'private'),operation='CHILD_CLEANUP',secondary=True)
        d=self.r.health.record()['diagnostics'];self.assertEqual(d['first_failure'],first)
        self.assertEqual(d['control_failure']['classification'],'FILE_ACCESS_DENIED');self.assertEqual(len(d['secondary']),4)
        self.assertLess(len(encode(d)),6000);d['first_failure']['classification']='changed'
        self.assertEqual(self.r.health.diagnostics['first_failure'],first)
    def test_child_spawn_failure_captures_phase_and_no_launch(self):
        error=PermissionError(errno.EACCES,'private')
        with patch.object(P.subprocess,'Popen',side_effect=error),H.budget(session=self.r.health,category='DEPENDENCY'):
            with self.assertRaises(PermissionError) as c:P.OwnedChild(self.d).run(['synthetic'],self.root,category='PROVIDER_READ')
        self.assertIs(c.exception,error);d=self.r.health.diagnostics['first_failure']
        self.assertEqual((d['operation'],d['phase']),('CHILD_SPAWN','DEPENDENCY'))
        self.assertFalse(d['child_operation']['launched']);self.assertEqual(self.d.owned_children,0)
    def test_child_primary_survives_secondary_cleanup_without_real_process(self):
        error=OSError(errno.EIO,'primary private');secondary=OSError(errno.EBADF,'secondary private')
        proc=NS(stdout=io.BytesIO(),stderr=io.BytesIO(),returncode=0,pid=-1)
        class Selector:
            def register(self,*a):pass
            def get_map(self):return {1:True}
            def select(self,*a):raise error
            def close(self):raise secondary
        with patch.object(P.subprocess,'Popen',return_value=proc),patch.object(P.selectors,'DefaultSelector',Selector),patch.object(P.os,'killpg',side_effect=AssertionError('No signal')),self.assertRaises(OSError) as c,H.budget(session=self.r.health,category='DEPENDENCY'):
            P.OwnedChild(self.d).run(['synthetic'],self.root,category='PROVIDER_READ')
        self.assertIs(c.exception,error);diag=self.r.health.diagnostics
        self.assertEqual(diag['first_failure']['operation'],'CHILD_POLL');self.assertEqual(diag['first_failure']['errno'],errno.EIO)
        self.assertEqual(diag['secondary'][0]['errno'],errno.EBADF)
        self.assertTrue(self.d.stopping);self.assertEqual(self.d.owned_children,1)
        self.assertTrue(self.r.health.operation['group_unresolved']);self.assertTrue(proc.stdout.closed and proc.stderr.closed)
    def test_cancellation_diagnostic_does_not_change_deadlines_or_authority(self):
        self.r.health.record_failure(H.HealthFailure('CANCELLED'),operation='CHILD_POLL')
        self.assertEqual(self.r.health.diagnostics['first_failure']['classification'],'CANCELLED')
        self.assertEqual((H.HEARTBEAT_LIMIT,H.DEPENDENCY_LIMIT,H.OPERATION_LIMIT,H.CHECK_LIMIT),(20,45,15,35))
        with self.assertRaises(Rejected):self.r.health.require_dependency()
    def test_status_write_failure_cannot_erase_first_control_failure(self):
        with patch.object(self.r.control,'hold',side_effect=PermissionError(errno.EACCES,'private')):self.r.sync_hold()
        first=copy.deepcopy(self.failure())
        with patch.object(self.d.tree,'write',side_effect=OSError(errno.ENOSPC,'private')):
            with self.assertRaises(OSError):self.sample()
        self.assertEqual(self.failure(),first)
        self.assertEqual(self.r.health.diagnostics['secondary'][0]['operation'],'STATUS_WRITE')
        self.assertTrue(self.r.control_held)
        saved=self.sample();self.assertEqual(saved['health']['diagnostics']['control_failure'],first)
    def test_programming_exception_is_not_blanket_converted_to_control_hold(self):
        with patch.object(self.r.control,'hold',side_effect=RuntimeError('defect')):
            with self.assertRaises(RuntimeError):self.r.sync_hold()
        self.assertFalse(self.r.control_held)

@unittest.skipUnless(sys.platform=='darwin' and sys.prefix!=sys.base_prefix,'Installed Mac fixture required')
class InstalledControlDiagnostics(unittest.TestCase):
    def test_installed_writer_status_and_readonly_gui_projection_preserve_history(self):
        from native_fixture import Fixture
        from bridge.mac_local import desktop_workflow as D
        f=Fixture();self.addCleanup(f.close);f.apply();f.reopen()
        r=R.Runner(f.domain,f.workflow);r.process_start='SYNTHETIC_PROCESS';r.boot_identity='SYNTHETIC_BOOT'
        before={t:[tuple(x) for x in f.domain.store.db.execute('SELECT * FROM '+t)] for t in ('requests','effects','events','admission_revisions')}
        remote=copy.deepcopy(f.fake.read())
        with patch.object(r.control,'hold',side_effect=PermissionError(errno.EACCES,'private')):sample=r.tick()
        self.assertTrue(sample['health']['control_held']);self.assertEqual(sample['health']['diagnostics']['control_failure']['classification'],'FILE_ACCESS_DENIED')
        from bridge.mac_local.lifecycle import open_runtime
        from native_fixture import NativeCLI
        readonly,view_runner=open_runtime(f.path,reader=f.reader,layout=f.layout,transport_factory=NativeCLI,deployment=f.deployment,read_only=True)
        self.addCleanup(readonly.close)
        with patch('bridge.mac_local.platform_service.boot_identity',return_value='SYNTHETIC_BOOT'),patch('bridge.mac_local.lifecycle.process_identity',return_value='SYNTHETIC_PROCESS'):
            view=D.status(readonly,view_runner.workflow,Path(f.config['lanes'][0]['root']))
        self.assertEqual(view['business_effects'],0);self.assertFalse(view['runtime']['health']['healthy'])
        self.assertEqual(view['runtime']['health']['diagnostics'],sample['health']['diagnostics'])
        after={t:[tuple(x) for x in f.domain.store.db.execute('SELECT * FROM '+t)] for t in before}
        self.assertEqual(before,after);self.assertEqual(remote,f.fake.read());self.assertEqual(getattr(f.domain,'owned_children',0),0)

if __name__=='__main__':unittest.main()
