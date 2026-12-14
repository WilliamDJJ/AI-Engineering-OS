"""Real installed entries, flock/SQLite, and isolated explicit member/provider choices.

No native service or genuine decision is changed. External author/provider records
and process identity samples are injected; admission and effect consumers are real.
"""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import contextlib,io,json,os,sqlite3,sys,time,unittest,uuid
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import desktop_workflow as D,desktop_decisions as C,lifecycle as L
from bridge.mac_local import __main__ as public
from bridge.mac_local.local import Rejected,save_draft
from bridge.mac_local.fixtures import discussion
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha
from native_fixture import Fixture,NativeCLI

class MemberFixture:
    def __init__(self,f):self.f=f;self.posts=0;self.loss=False;self.hidden=False;self.wrong=False
    def actor(self):return {'id':self.f.deployment.binding('human'),'type':'agent' if self.wrong else 'member'}
    def inventory(self):return [] if self.hidden else list(self.f.reader.rows.values())
    def post(self,issue,body):
        self.posts+=1;cid=str(uuid.uuid4());self.f.reader.rows[cid]={'id':cid,'issue_id':issue,'author_id':self.actor()['id'],'author_type':self.actor()['type'],'content':body.decode()}
        if self.loss:raise TimeoutError('isolated response loss')

@unittest.skipUnless(sys.platform=='darwin','Actual APFS isolated fixture required')
class ReadAndDecide(unittest.TestCase):
    def setUp(self):
        self.f=Fixture();self.addCleanup(self.f.close);self.f.apply();self.f.reopen();self.root=Path(self.f.config['lanes'][0]['root'])
        self.rid=next(r['id'] for r in [self.f.domain.store.request(x['id']) for x in self.f.domain.store.db.execute('SELECT id FROM requests')] if r['data']['project_key']==self.f.config['lanes'][0]['key'])
        self.client=MemberFixture(self.f);self.f.reader.decision_inventory=lambda:list(self.f.reader.rows.values())
    def read(self):
        return L.open_runtime(self.f.path,reader=self.f.reader,layout=self.f.layout,transport_factory=NativeCLI,deployment=self.f.deployment,read_only=True)
    def entry(self,verb,*args):
        original=L.open_runtime
        def injected(path,**kw):return original(path,reader=self.f.reader,layout=self.f.layout,transport_factory=NativeCLI,deployment=self.f.deployment,**kw)
        out=io.StringIO();err=io.StringIO()
        with patch.object(L,'open_runtime',side_effect=injected),patch.object(sys,'argv',['ai-engineering-os','desktop-native',verb,'--config',str(self.f.path),'--root',str(self.root),*args]),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            try:public.main();rc=0
            except SystemExit as e:rc=e.code
        return rc,json.loads(out.getvalue()) if out.getvalue() else err.getvalue()
    def test_actual_installed_active_owner_status_preparation_and_writer_denial(self):
        before=self.f.fake.read();db=self.f.domain.store.db;rows=[tuple(x) for x in db.execute('SELECT * FROM events')]
        rc,status=self.entry('status');self.assertEqual(rc,0,status);self.assertEqual(status['view'],'READ_ONLY_SNAPSHOT');self.assertEqual(len(status['requests']),1);self.assertFalse(status['runtime']['health']['healthy'])
        rc,v=self.entry('prepare','--request-id',self.rid,'--action','capture');self.assertEqual(rc,0,v)
        with self.assertRaises(BlockingIOError):self.f.permit().open()
        d,r=self.read()
        try:
            self.assertTrue(d.read_only);calls=len(r.workflow.provider.transport.calls)
            with self.assertRaises(Rejected):r.workflow.before_effect()
            with self.assertRaises(Rejected):r.workflow.provider._call(['issue','create'])
            with self.assertRaises(Rejected):d.store.blob(b'forbidden')
            with self.assertRaises(sqlite3.DatabaseError):d.store.db.execute("INSERT INTO meta VALUES ('bad','bad')")
            from bridge.mac_local.native import execute_operation
            with self.assertRaises(Rejected):execute_operation(d,r.workflow,v['operation'])
            self.assertEqual(len(r.workflow.provider.transport.calls),calls)
        finally:d.close()
        self.assertEqual(self.f.fake.read(),before);self.assertEqual(rows,[tuple(x) for x in db.execute('SELECT * FROM events')])
    def test_read_snapshot_stays_consistent_and_mutations_keep_exclusive_owner(self):
        # WAL is a legitimate fixture-owned SQLite mode, never a live conversion.
        writer = self.f.domain.store.db
        self.assertEqual(writer.execute('PRAGMA journal_mode=WAL').fetchone()[0], 'wal')
        with writer:
            self.f.domain.store.event('TEST_SNAPSHOT', 'wal-committed', {})
        d,r=self.read()
        try:
            count=d.store.db.execute('SELECT count(*) FROM events').fetchone()[0]
            with self.f.domain.store.db:self.f.domain.store.event('TEST_SNAPSHOT','x',{})
            self.assertEqual(d.store.db.execute('SELECT count(*) FROM events').fetchone()[0],count)
        finally:d.close()
        d,r=self.read()
        try:self.assertEqual(d.store.db.execute('SELECT count(*) FROM events').fetchone()[0],count+1)
        finally:d.close()
    def test_default_journal_actual_entry_slow_provider_never_holds_writer(self):
        self.assertEqual(self.f.domain.store.db.execute('PRAGMA journal_mode').fetchone()[0],'delete')
        original = L.open_runtime
        before = self.f.fake.read()
        observations = []
        for delay in (0.05, 20.2):
            entered, released = Event(), Event()
            class SlowRead(NativeCLI):
                def call(self, args):
                    if args[:2] == ['issue','get'] and not entered.is_set():
                        entered.set()
                        if not released.wait(24):
                            raise AssertionError('Concurrent writer did not finish')
                    return super().call(args)
            def injected(path, **kw):
                kw.update(reader=self.f.reader, layout=self.f.layout,
                          transport_factory=SlowRead, deployment=self.f.deployment)
                return original(path, **kw)
            def status():
                out, err = io.StringIO(), io.StringIO()
                argv = ['ai-engineering-os','desktop-native','status','--config',str(self.f.path),'--root',str(self.root)]
                with patch.object(L,'open_runtime',side_effect=injected), patch.object(sys,'argv',argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    try:
                        public.main()
                        return 0, err.getvalue()
                    except SystemExit as error:
                        return error.code, err.getvalue()
            # Only the reader owns the desktop read deadline. The original writer
            # commits on its owning thread while the actual provider call waits.
            with ThreadPoolExecutor(max_workers=1) as pool:
                result = pool.submit(status)
                try:
                    self.assertTrue(entered.wait(8), 'Provider read did not start')
                    start = time.monotonic()
                    for phase in ('before','after'):
                        if phase == 'after':
                            time.sleep(delay)
                        with self.f.domain.store.db:
                            self.f.domain.store.event('TEST_DURING_READ',phase,{})
                    observations.append(time.monotonic() - start)
                finally:
                    released.set()
                rc, stderr = result.result(timeout=5)
            self.assertEqual(rc, 0 if delay < 20 else 2, stderr)
            if delay > 20:
                self.assertEqual(json.loads(stderr)['classification'], 'DESKTOP_TIMEOUT')
            self.assertLess(observations[-1] - delay, 2)
        self.assertEqual(len(observations),2);self.assertEqual(self.f.fake.read(),before)
        self.assertEqual(self.f.domain.store.db.execute('PRAGMA journal_mode').fetchone()[0],'delete')
    def test_read_snapshot_rejects_new_admission_and_failed_backup_releases_reader(self):
        from bridge.mac_local import store as S
        d,r=self.read()
        try:
            original=self.f.domain.store.db.execute('SELECT config_sha256 FROM admission_revisions WHERE revision=1').fetchone()[0]
            with self.f.domain.store.db:self.f.domain.store.db.execute('UPDATE admission_revisions SET config_sha256=? WHERE revision=1',('0'*64,))
            with self.assertRaises(Rejected):D.status(d,r.workflow,self.root)
            with self.f.domain.store.db:self.f.domain.store.db.execute('UPDATE admission_revisions SET config_sha256=? WHERE revision=1',(original,))
        finally:d.close()
        connect=sqlite3.connect
        def fail_memory(path,*a,**kw):
            if path==':memory:':raise sqlite3.OperationalError('isolated snapshot acquisition failure')
            return connect(path,*a,**kw)
        with patch.object(S.sqlite3,'connect',side_effect=fail_memory),self.assertRaises(sqlite3.OperationalError):self.read()
        with self.f.domain.store.db:self.f.domain.store.event('TEST_READER_CLEANUP','healthy',{})
        self.assertEqual(self.entry('status')[0],0)
    def test_wrong_root_replacement_swap_and_corrupt_store_fail_without_effects(self):
        before=self.f.fake.read();d,r=self.read()
        try:
            with self.assertRaises(Rejected):D.status(d,r.workflow,self.f.base)
            old=self.root.with_name('root-before');self.root.rename(old);self.root.mkdir()
            with self.assertRaises(Rejected):D.status(d,r.workflow,self.root)
            self.root.rmdir();old.rename(self.root)
        finally:d.close()
        p=self.f.layout.domain_root/'state.sqlite3';old=p.with_name('saved-db');p.rename(old);p.write_bytes(old.read_bytes());p.chmod(0o600)
        try:self.assertEqual(self.entry('status')[0],2)
        finally:p.unlink();old.rename(p)
        raw=p.read_bytes()
        try:
            with p.open('r+b') as stream:stream.write(b'not sqlite header')
            self.assertEqual(self.entry('status')[0],2)
        finally:p.write_bytes(raw)
        self.assertEqual(self.f.fake.read(),before)
    def test_fresh_stale_wrong_boot_process_and_progress_are_distinct(self):
        d,r=self.read()
        try:
            now=time.monotonic();instance=str(uuid.uuid4());sample={'at':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),'domain':d.envelope,'revision':d.admission.config['revision'],'source_sha256':d.admission.config['source_sha256'],'lock_identity':d.lock_identity,'pid':os.getpid(),'process_identity':'isolated-process','boot_identity':'isolated-boot','unknown':0,'held':0,'health':{'schema':1,'instance_id':instance,'sample_mono':now,'dependency_success_mono':now,'core_progress_mono':now,'core_sequence':7,'check':{'state':'SUCCESS','instance_id':instance},'stopping':False,'control_held':False}}
            with patch('bridge.mac_local.platform_service.boot_identity',return_value='isolated-boot'),patch.object(L,'process_identity',return_value='isolated-process'):
                for field in (None,'dependency_success_mono','core_progress_mono','sample_mono'):
                    v=json.loads(json.dumps(sample))
                    if field:v['health'][field]-=60
                    self.f.domain.tree.write('runner-status.json',encode(v),replace=True);out=D.runtime_status(d)
                    self.assertEqual(out['health']['healthy'],field is None);self.assertTrue(out['liveness_confirmed'])
                self.f.domain.tree.write('runner-status.json',encode(sample),replace=True)
                with patch('bridge.mac_local.platform_service.boot_identity',return_value='other'):self.assertFalse(D.runtime_status(d)['liveness_confirmed'])
                with patch.object(L,'process_identity',side_effect=Rejected('gone')):self.assertFalse(D.runtime_status(d)['health']['healthy'])
        finally:d.close()
    def fresh_draft(self):return save_draft(self.root,discussion())['request_id']
    def test_separate_decision_exact_reentry_loss_and_real_publication_consumer(self):
        rid=self.fresh_draft();d,r=self.read();before=len(self.f.fake.read()['issues'])
        try:
            v=D.prepare(d,r.workflow,self.root,rid,'publish');self.client.loss=True
            with self.assertRaises(Rejected):D.decide(d,r.workflow,self.root,'publish',rid,'0'*64,client=self.client)
            out=D.decide(d,r.workflow,self.root,'publish',rid,v['binding_sha256'],client=self.client)
            self.assertEqual(out['disposition'],'CONFIRMED');self.assertEqual(D.decide(d,r.workflow,self.root,'publish',rid,v['binding_sha256'],client=self.client),out);self.assertEqual(self.client.posts,1)
        finally:d.close()
        self.assertEqual(len(self.f.fake.read()['issues']),before)
        from bridge.mac_local.native import execute_operation
        result=execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=self.root)
        self.assertEqual(result,execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=self.root));self.assertEqual(len(self.f.fake.read()['issues']),before+1);self.assertEqual(self.f.provider.runs(rid),[])
        v=D.prepare(self.f.domain,self.f.workflow,self.root,rid,'bind-execution');self.assertNotEqual(v['binding_sha256'],out['binding_sha256'])
    def test_intent_interruption_zero_match_and_hidden_response_hold_no_repost(self):
        rid=self.fresh_draft();v=D.prepare(self.f.domain,self.f.workflow,self.root,rid,'publish')
        def stop(at):raise InterruptedError(at)
        with self.assertRaises(InterruptedError):C.confirm(self.f.domain,'publish',v['binding'],v['binding_sha256'],client=self.client,checkpoint=stop)
        out=C.confirm(self.f.domain,'publish',v['binding'],v['binding_sha256'],client=self.client);self.assertEqual(out['disposition'],'OUTCOME_UNKNOWN');self.assertEqual(self.client.posts,0)
        rid=self.fresh_draft();v=D.prepare(self.f.domain,self.f.workflow,self.root,rid,'publish');self.client.hidden=True;self.client.loss=True
        out=C.confirm(self.f.domain,'publish',v['binding'],v['binding_sha256'],client=self.client);self.assertEqual(out['disposition'],'OUTCOME_UNKNOWN');self.assertEqual(self.client.posts,1)
        self.client.hidden=False;self.assertEqual(C.confirm(self.f.domain,'publish',v['binding'],v['binding_sha256'],client=self.client)['disposition'],'CONFIRMED');self.assertEqual(self.client.posts,1)
    def test_wrong_member_task_context_duplicate_and_changed_config_denials(self):
        rid=self.fresh_draft();v=D.prepare(self.f.domain,self.f.workflow,self.root,rid,'publish');self.client.wrong=True
        with self.assertRaises(Rejected):C.confirm(self.f.domain,'publish',v['binding'],v['binding_sha256'],client=self.client)
        self.assertEqual(self.client.posts,0)
        with patch.object(C,'task_context',return_value=True),self.assertRaises(Rejected):C.MemberClient(self.f.domain.admission)
        self.client.wrong=False;C.confirm(self.f.domain,'publish',v['binding'],v['binding_sha256'],client=self.client)
        row=next(x for x in self.f.reader.rows.values() if 'AIEB-DESKTOP-INTENT-V1' in x['content']);duplicate=dict(row,id=str(uuid.uuid4()));self.f.reader.rows[duplicate['id']]=duplicate
        with self.assertRaises(Rejected):C.confirm(self.f.domain,'publish',v['binding'],v['binding_sha256'],client=self.client)
        self.assertEqual(self.entry('decide','--request-id',rid,'--action','publish','--confirm-binding-sha256',v['binding_sha256'],'--config-sha256','0'*64)[0],2)
    def test_actual_decide_entry_uses_typed_binding_not_manual_operation_json(self):
        rid=self.fresh_draft();v=D.prepare(self.f.domain,self.f.workflow,self.root,rid,'publish')
        with patch.object(C,'MemberClient',return_value=self.client):
            rc,out=self.entry('decide','--request-id',rid,'--action','publish','--confirm-binding-sha256',v['binding_sha256'],'--config-sha256',sha(self.f.path.read_bytes()))
        self.assertEqual(rc,0,out);self.assertEqual(out['disposition'],'CONFIRMED');self.assertEqual(self.client.posts,1);self.assertIsNone(self.f.domain.store.request(rid,required=False))
    def test_typed_idea_immutable_memory_promotion_replay_and_separate_publication(self):
        from bridge.mac_local.desktop import Plans
        from bridge.mac_local.native import execute_operation
        idea=self.f.layout.incubator/'new-owned-idea';idea.mkdir();plans=Plans(idea);p=plans.create(discussion());plans.operate('approve',p['plan_id'],1,expected_sha256=p['spec_sha256'])
        kw={'plan_id':p['plan_id'],'revision':1,'spec_sha256':p['spec_sha256'],'folder':'New-Approved-Project'};before=len(self.f.fake.read()['issues'])
        v=D.registration(self.f.domain,self.f.workflow,idea,**kw);self.assertEqual(v,D.registration(self.f.domain,self.f.workflow,idea,**kw));self.assertFalse(Path(v['root']).exists())
        out=D.decide(self.f.domain,self.f.workflow,idea,'promote',None,v['binding_sha256'],client=self.client,registration_args=kw)
        self.assertFalse(Path(v['root']).exists());result=execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=Path(v['root']))
        self.assertEqual(result,execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=Path(v['root'])));self.assertEqual(len(self.f.fake.read()['issues']),before)
        self.assertEqual(plans.status(p['plan_id'])['spec_sha256'],p['spec_sha256']);self.assertTrue(Path(result['root']).is_dir())
        with self.assertRaises(Rejected):D.registration(self.f.domain,self.f.workflow,idea,**{**kw,'spec_sha256':'0'*64})
    def test_registered_existing_root_reuses_identity_without_remote_mutation(self):
        before=self.f.fake.read();rc,value=self.entry('projects');self.assertEqual(rc,0,value);self.assertTrue(value['registered']);self.assertEqual(value['root'],str(self.root));self.assertEqual(self.f.fake.read(),before)

    def test_typed_unregistered_existing_project_exact_resource_and_real_reentry(self):
        from bridge.mac_local.native import execute_operation
        root=self.f.layout.desktop/'Existing-Other';root.mkdir();pid=str(uuid.uuid4());resource=str(uuid.uuid4());data=self.f.fake.read()
        data['projects'][pid]={'id':pid,'workspace_id':self.f.deployment.binding('workspace'),'title':'Selected existing project','description':'owned synthetic project','status':'active'};self.f.fake.save(data)
        provider=self.f.provider;original=provider._call
        ref={'local_path':str(root),'daemon_id':self.f.deployment.binding('daemon'),'execution_mode':'in_place'}
        def call(args,**kw):
            if args==['project','resource','list',pid]:return [{'id':resource,'workspace_id':self.f.deployment.binding('workspace'),'project_id':pid,'type':'local_directory','resource_ref':ref}],''
            return original(args,**kw)
        before=self.f.fake.read()
        with patch.object(provider,'_call',side_effect=call):
            choices=D.existing_choices(self.f.domain,self.f.workflow,root);self.assertEqual(choices['choices'][0]['project_id'],pid)
            ref['daemon_id']=str(uuid.uuid4())
            with self.assertRaises(Rejected):D.registration(self.f.domain,self.f.workflow,root,project_id=pid)
            ref['daemon_id']=self.f.deployment.binding('daemon')
            v=D.registration(self.f.domain,self.f.workflow,root,project_id=pid)
            out=D.decide(self.f.domain,self.f.workflow,root,'register',None,v['binding_sha256'],client=self.client,registration_args={'project_id':pid})
            result=execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=root)
            self.assertEqual(result,execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=root))
            self.assertTrue(D.existing_choices(self.f.domain,self.f.workflow,root)['registered'])
        self.assertEqual(self.f.fake.read(),before);self.assertEqual(result['project_id'],pid);self.assertEqual(result['resource_id'],resource)

    def test_promotion_interruption_retains_exact_decision_and_materials(self):
        from bridge.mac_local.desktop import Plans
        from bridge.mac_local.native import execute_operation
        from bridge.mac_local.initializer import Initializer
        idea=self.f.layout.incubator/'interrupted-idea';idea.mkdir();plans=Plans(idea);p=plans.create(discussion());plans.operate('approve',p['plan_id'],1,expected_sha256=p['spec_sha256'])
        kw={'plan_id':p['plan_id'],'revision':1,'spec_sha256':p['spec_sha256'],'folder':'Interrupted-Project'}
        v=D.registration(self.f.domain,self.f.workflow,idea,**kw);self.client.loss=True
        out=D.decide(self.f.domain,self.f.workflow,idea,'promote',None,v['binding_sha256'],client=self.client,registration_args=kw)
        original=Initializer.initialize
        def cut(obj,*args,**kwargs):
            def stop(point):
                if point=='promotion:rename':raise InterruptedError(point)
            obj.checkpoint=stop;return original(obj,*args,**kwargs)
        with patch.object(Initializer,'initialize',cut),self.assertRaises(InterruptedError):execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=Path(v['root']))
        again=D.decide(self.f.domain,self.f.workflow,idea,'promote',None,v['binding_sha256'],client=self.client,registration_args=kw)
        self.assertEqual(again,out);self.assertEqual(self.client.posts,1)
        before=len(self.f.fake.read()['issues']);result=execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=Path(v['root']))
        self.assertEqual(len(self.f.fake.read()['issues']),before);self.assertTrue(Path(result['root']).exists())



class MemberTransport(unittest.TestCase):
    def test_configured_default_member_client_preserves_task_denial_and_exact_argv(self):
        from types import SimpleNamespace
        class Reader:
            def __init__(self,*args,**kw):self.profile_args=['--profile',kw['profile']];self.executable=Path('/isolated/multica');self.calls=[];self.cwd=SimpleNamespace(root=Path('/isolated'));self.check=lambda:None
            def _read(self,args,limit):self.calls.append(args);return 0,encode({'id':human}),b''
        human=str(uuid.uuid4());dep=SimpleNamespace(test=False,value={'profile':'approved.example.test','endpoint':'https://synthetic.invalid'},binding=lambda name:human)
        permit=SimpleNamespace(test=False,config={'service':{'cli':'/isolated/multica','cli_sha256':'0'*64,'cwd':'/isolated','profile':'approved.example.test'}},deployment=dep)
        with patch.object(C,'task_context',return_value=False),patch('bridge.mac_local.scope.task_context',return_value=False),patch('bridge.mac_local.admission.NativeEvidenceReader',Reader):
            client=C.MemberClient(permit);self.assertEqual(client.actor(),{'id':human,'type':'member'});args=client.reader.calls[0]
            self.assertEqual(args[:3],['/isolated/multica','--profile','approved.example.test']);self.assertIn('--workspace-id',args);self.assertEqual(args[-5:],['user','profile','get','--output','json'])
            with patch.object(C,'task_context',return_value=True),self.assertRaises(Rejected):client.actor()
            self.assertEqual(len(client.reader.calls),1)
            permit.config['service']['profile']='unapproved'
            with self.assertRaises(Rejected):C.MemberClient(permit)

if __name__=='__main__':unittest.main()
