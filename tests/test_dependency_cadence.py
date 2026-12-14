"""Installed real Runner/authority/SQLite/APFS/child tests with synthetic time.

External responses are fixtures, never native service or elapsed-window proof.
The declared RCA timing model is charged inside actual child selector polling.
"""
import copy,datetime as dt,json,sys,tempfile,time,unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from native_fixture import Fixture
from dependency_fixture import run_case
from bridge.mac_local import runner as R,health as H,provider as P,admission as A
from bridge.mac_local.local import Rejected
from bridge.mac_local.protocol.rendering import canonical_json_bytes as enc

@unittest.skipUnless(sys.platform=='darwin' and sys.prefix!=sys.base_prefix,'Real installed APFS consumers required')
class Cadence(unittest.TestCase):
    def probe(self,**kw):
        with tempfile.TemporaryDirectory(prefix='aieb-cadence-') as base:r=run_case(base,**kw)
        self.assertTrue(all(r['preservation'][k] for k in ('tables_unchanged','db_bytes_unchanged','remote_effects_unchanged')))
        self.assertEqual(r['preservation']['owned_children'],0)
        self.assertTrue(all(c['returncode']==0 and c['stdout_closed'] and c['stderr_closed'] for c in r['children']))
        gaps=[b['end']-a['end'] for a,b in zip(r['checks'],r['checks'][1:])]
        self.assertGreaterEqual(len(gaps),2);self.assertLess(max(gaps),40)
        self.assertEqual(r['unhealthy_after_first_success'],[])
        return r
    def test_actual_serve_rca_cadence_and_fresh_routing_read_count(self):
        r=self.probe(cycles=12)
        for tick in r['ticks']:
            counts=tick['counts']
            if counts.get('DEPENDENCY:squad get'):
                self.assertEqual(counts['DEPENDENCY:squad get'],1)
                self.assertEqual(counts['DEPENDENCY:squad member list'],1)
                self.assertEqual(counts['DEPENDENCY:agent get'],4)
                self.assertEqual(counts['DEPENDENCY:project resource list'],2)
        self.assertEqual(r['fixture_counts']['requests'],4)
    def test_actual_serve_plus_six_seconds_bounded_child_delay(self):
        self.probe(cycles=12,recheck_cost=1.7118,late_read_extra=6)
    def test_four_historical_requests_three_admissions_still_revalidated(self):
        r=self.probe(cycles=12,deeper=True)
        self.assertEqual(r['fixture_counts']['admission_revisions'],3)
        self.assertGreater(r['counts'].get('CORE:issue comment list',0),0)

@unittest.skipUnless(sys.platform=='darwin' and sys.prefix!=sys.base_prefix,'Real installed APFS consumers required')
class SchedulingSafety(unittest.TestCase):
    def setUp(self):
        self.f=Fixture();self.f.apply();self.f.reopen();self.addCleanup(self.f.close)
        self.at=1000.;self.wall=time.time();self.visited=[];self.real_sleep=time.sleep
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        for obj,name,fn in [(time,'monotonic',lambda:self.at),(time,'time',lambda:self.wall),(time,'sleep',self.advance),(R,'now',self.utc),(H,'now',self.utc)]:self.stack.enter_context(patch.object(obj,name,fn))
        self.r=R.Runner(self.f.domain,self.f.workflow);self.r.process_start='SYNTHETIC_PROCESS';self.r.boot_identity='SYNTHETIC_BOOT'
        self.before=self.rows();self.remote=copy.deepcopy(self.f.fake.read())
    def utc(self):return dt.datetime.fromtimestamp(self.wall-.001,dt.timezone.utc).isoformat()
    def advance(self,seconds,poll=False):
        end=self.at+seconds;wall_end=self.wall+seconds
        while seconds>0:
            step=min(.05,seconds);self.at+=step;self.wall+=step;seconds-=step
            if poll and H.CURRENT.get():H.CURRENT.get().poll()
        self.at=end;self.wall=wall_end
    def rows(self):return {t:[list(r) for r in self.f.domain.store.db.execute('SELECT * FROM '+t)] for t in ('requests','effects','events','admission_revisions')}
    def preserved(self):self.assertEqual(self.rows(),self.before);self.assertEqual(self.f.fake.read(),self.remote)
    def test_request_backoff_does_not_delay_dependencies_or_next_id(self):
        original=self.r.request_unit;ids=sorted(r['id'] for r in self.f.domain.store.db.execute('SELECT id FROM requests'))
        def unit(rid):
            self.visited.append(rid)
            if rid==ids[0]:raise Rejected('isolated request rejection')
            original(rid);self.advance(2)
        with patch.object(self.r,'request_unit',unit):self.r.serve(interval=5,samples=16)
        self.assertIn(ids[1],self.visited);self.assertGreater(self.visited.count(ids[1]),self.visited.count(ids[0]))
        self.assertIn(ids[0],self.r.request_errors);self.assertIsNotNone(self.r.last_error)
        self.assertLessEqual(self.r.health.dependency_history['max_gap_seconds'],8)
        self.preserved()
    def test_cursor_wrap_and_new_instance_revalidates_without_effects(self):
        original=self.r.request_unit
        def unit(rid):self.visited.append(rid);original(rid);self.advance(3)
        with patch.object(self.r,'request_unit',unit):self.r.serve(interval=5,samples=8)
        ids=sorted(r['id'] for r in self.f.domain.store.db.execute('SELECT id FROM requests'))
        self.assertGreaterEqual(len(self.visited),6);self.assertEqual(self.visited,(ids*8)[:len(self.visited)])
        new=R.Runner(self.f.domain,self.f.workflow);new.process_start='SYNTHETIC';new.boot_identity='SYNTHETIC';new.serve(interval=5,samples=2)
        self.assertNotEqual(new.health.instance,self.r.health.instance);self.preserved()
    def test_dependency_failure_has_bounded_backoff_and_no_request_work(self):
        starts=[]
        def failed():starts.append(self.at);raise Rejected('isolated unavailable author')
        with patch.object(self.f.domain.admission,'recheck',failed),patch.object(self.r,'request_unit',side_effect=AssertionError('No incomplete work')):
            self.r.serve(interval=5,samples=5)
        self.assertEqual([round(b-a,3) for a,b in zip(starts,starts[1:])],[1,2,4,5])
        self.assertEqual(self.r.health.check['state'],'FAILED');self.preserved()
    def test_author_and_resource_drift_after_success_not_cached(self):
        self.r.tick();success=self.r.health.success
        call=self.f.fake.call
        def drift(args):
            value,error=call(args)
            if args[:3]==['project','resource','list']:value=[]
            return value,error
        self.advance(5)
        with patch.object(self.f.fake,'call',drift):self.r.tick()
        self.assertEqual(self.r.health.success,success);self.assertEqual(self.r.health.check['state'],'FAILED')
        self.assertIsNotNone(self.r.last_error)
        self.assert_effects_closed('DEPENDENCY_INCOMPLETE');self.preserved()
    def assert_effects_closed(self,code):
        calls=len(self.f.fake.calls)
        for call in (self.f.workflow.before_effect,lambda:self.f.provider._call(['issue','create'])):
            with self.assertRaises(Rejected) as caught:call()
            self.assertTrue(any(x in str(caught.exception) for x in (code if isinstance(code,tuple) else (code,))),str(caught.exception))
        self.assertFalse(any(c[:2]==['issue','create'] for c in self.f.fake.calls[calls:]))
    def test_incomplete_stale_and_stop_both_effect_gates(self):
        self.r.tick();self.r.health.begin();self.assert_effects_closed('DEPENDENCY_INCOMPLETE')
        self.r.health.complete()
        for _ in range(46):self.advance(1);self.r.health.guard()
        self.assert_effects_closed('DEPENDENCY_STALE');self.r.stop()
        for call in (self.f.workflow.before_effect,lambda:self.f.provider._call(['issue','create'])):
            with self.assertRaises(Rejected):call()
        self.preserved()
    def test_completed_projection_tamper_is_not_skipped_by_cursor(self):
        rid=next(r['id'] for r in self.f.domain.store.db.execute('SELECT id FROM requests'))
        row=self.f.domain.store.request(rid);lane=self.f.domain.store.project(row['data']['project_key'])
        p=Path(lane['data']['root'])/'.ai/bridge/outbox/receipts'/f'{rid}.json';p.write_bytes(b'changed')
        self.r.serve(interval=5,samples=4)
        self.assertIn(rid,self.r.request_errors);self.assertIsNotNone(self.r.last_error);self.preserved()
    def test_operation_and_traversal_deadlines_reap_actual_child(self):
        for seconds,expected in [(15,'OPERATION_TIMEOUT'),(35,'CHECK_TIMEOUT')]:
            with self.subTest(seconds=seconds):
                self.r.health.begin();spawn=P.subprocess.Popen;children=[]
                def tracked(*a,**kw):
                    c=spawn(*a,**kw);children.append(c);wait=c.wait
                    def real_wait(*args,**kwargs):
                        # Keep real OS reap delay separate from charged read time.
                        with patch.object(time,'sleep',self.real_sleep):return wait(*args,**kwargs)
                    c.wait=real_wait;return c
                original=P.selectors.DefaultSelector
                class Slow:
                    def __init__(inner):inner.s=original();inner.used=False
                    def select(inner,t=None):
                        if not inner.used:inner.used=True;self.advance(seconds+.1,poll=True)
                        return inner.s.select(t)
                    def __getattr__(inner,k):return getattr(inner.s,k)
                with patch.object(P.subprocess,'Popen',tracked),patch.object(P.selectors,'DefaultSelector',Slow),self.assertRaisesRegex(H.HealthFailure,expected),H.budget(session=self.r.health):
                    P.OwnedChild(self.f.domain).run([sys.executable,'-I','-B','-c','import time; time.sleep(60)'],self.f.base,category='PROVIDER_READ')
                self.assertEqual(self.f.domain.owned_children,0)
                self.assertTrue(all(c.returncode is not None and c.stdout.closed and c.stderr.closed for c in children))
        self.preserved()

    def test_fresh_reviewer_content_and_standalone_roster_rejection(self):
        self.r.tick();ref=self.f.config['review'];row=self.f.reader.rows[ref['comment_id']]
        saved=copy.deepcopy(row);row['content']+='changed';self.advance(5)
        self.r.tick();self.assertEqual(self.r.health.check['state'],'FAILED');self.assert_effects_closed(('DEPENDENCY_INCOMPLETE','Evidence contents changed/incomplete'))
        row.clear();row.update(saved);self.advance(5);self.r.tick();self.assertEqual(self.r.health.check['state'],'SUCCESS')
        call=self.f.fake.call
        for endpoint in ('squad','agent','resource'):
            def drift(args):
                value,error=call(args)
                if endpoint=='squad' and args[:3]==['squad','member','list']:value=value+value[:1]
                if endpoint=='agent' and args[:2]==['agent','get']:value=dict(value,runtime_id='foreign')
                if endpoint=='resource' and args[:3]==['project','resource','list']:value=value+value
                return value,error
            with patch.object(self.f.fake,'call',drift),self.assertRaises(Rejected):self.f.provider.check_routing(self.f.config['lanes'][0]['key'])
        self.preserved()

    def test_actual_native_reviewer_run_parser_rejects_changed_inventory(self):
        import uuid
        reader=object.__new__(A.NativeEvidenceReader);reader.executable=Path(sys.executable);reader.profile_args=[];reader.deployment=self.f.deployment
        task=str(uuid.uuid4());row={'source_task_id':task}
        run={'id':task,'agent_id':self.f.deployment.binding('reviewer'),'issue_id':self.f.deployment.binding('coordination_issue'),'runtime_id':self.f.deployment.binding('runtime'),'status':'completed'}
        def read(rows):return lambda args,limit:(0,enc(rows),b'')
        with patch.object(reader,'_read',read([run])):reader.verify_review_run(row)
        for records in [[],[run,run],[dict(run,status='running')],[dict(run,agent_id=self.f.deployment.binding('builder'))],[dict(run,runtime_id='foreign')],{'page':[run]}]:
            with patch.object(reader,'_read',read(records)),self.assertRaises(Rejected):reader.verify_review_run(row)
        self.preserved()

    def test_added_unapproved_row_and_unknown_effect_never_gain_authority(self):
        import uuid
        store=self.f.domain.store;rid=next(r['id'] for r in store.db.execute('SELECT id FROM requests'));row=store.request(rid)
        # Deliberately insert a historical masquerade via the isolated DB fault
        # boundary; it must be visited and rejected by the real ancestor check.
        columns=[x[1] for x in store.db.execute('PRAGMA table_info(requests)')]
        record=list(store.db.execute('SELECT * FROM requests WHERE id=?',(rid,)).fetchone());newid=str(uuid.uuid4());record[columns.index('id')]=newid;record[columns.index('issue_id')]=None
        with store.db:
            store.db.execute('INSERT INTO requests VALUES('+','.join('?' for _ in record)+')',record)
            store.db.execute("UPDATE effects SET disposition='OUTCOME_UNKNOWN' WHERE key=(SELECT key FROM effects LIMIT 1)")
        self.before=self.rows();self.r.serve(interval=5,samples=8)
        self.assertIn(newid,self.r.request_errors);self.assertGreater(self.r._status([],True)['unknown'],0);self.preserved()

    def interrupted_read(self, disposition):
        self.r.tick();self.r.control.clock=lambda:self.at;self.r.control.wall=lambda:self.wall
        original=P.selectors.DefaultSelector;spawn=P.subprocess.Popen;children=[];observed=[]
        def tracked(*a,**kw):c=spawn(*a,**kw);children.append(c);return c
        owner=self
        class Interrupt:
            def __init__(inner):inner.s=original();inner.used=False
            def select(inner,t=None):
                if not inner.used:
                    inner.used=True;request=owner.r.control.request(owner.r.control_target());rid=request['request_id']
                    owner.assertTrue(owner.r.prepare_control(request,owner.r.control_target()))
                    owner.assertEqual(owner.r.control.inspect(rid)['state'],'PREPARING')
                    if disposition=='CANCELLED':owner.r.control.cancel(rid)
                    else:owner.at+=16;owner.wall+=16
                    observed.append(owner.r.control.inspect(rid));H.CURRENT.get().poll()
                return inner.s.select(t)
            def __getattr__(inner,k):return getattr(inner.s,k)
        from bridge.mac_local.fault_control import ControlInterrupt
        with patch.object(P.subprocess,'Popen',tracked),patch.object(P.selectors,'DefaultSelector',Interrupt),self.assertRaises(ControlInterrupt),H.budget(session=self.r.health):
            P.OwnedChild(self.f.domain).run([sys.executable,'-I','-B','-c','import time; time.sleep(60)'],self.f.base,category='ADMISSION_READ')
        self.assertEqual(observed[0]['state'],disposition);self.assertEqual(self.f.domain.owned_children,0)
        self.assertTrue(all(c.returncode is not None and c.stdout.closed and c.stderr.closed for c in children))
        self.r.control_held=False;self.r.control_request=None
        # Passage beyond the former retry never removes committed hold.
        for _ in range(30):self.at+=1;self.wall+=1;self.r.tick()
        self.assertTrue(self.r.sync_hold());self.assertFalse(H.assess(self.r._status([],True))['healthy'])
        with patch.object(self.f.fake,'call',side_effect=AssertionError('no resumed transport')) as transport:
            for fn in (self.f.workflow.before_effect,lambda:self.f.provider._call(['issue','create']),lambda:self.f.provider._call(['squad','get','none'])):
                with self.assertRaises(Rejected):fn()
        self.assertEqual(transport.call_count,0);self.assertFalse(self.r.stopping);self.assertFalse(self.f.domain.stopping)
        with self.assertRaises(Rejected):self.r.control.commit(observed[0]['request_id'],self.r.control_target(),lambda:None,lambda:None)
        self.preserved();self.r.stop();self.f.domain.close();self.f.domain=None;self.f.reopen()
        new=R.Runner(self.f.domain,self.f.workflow);new.process_start='SYNTHETIC';new.boot_identity='SYNTHETIC'
        self.assertFalse(new.sync_hold());new.tick();self.f.workflow.before_effect();self.preserved()
    def test_cancel_after_preparing_during_actual_read_never_resumes(self):self.interrupted_read('CANCELLED')
    def test_expiry_after_preparing_during_actual_read_never_resumes(self):self.interrupted_read('EXPIRED')
