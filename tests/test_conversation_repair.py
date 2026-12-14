"""Installed repair integration; actual adapter/provider/store with isolated evidence.

CLI tests substitute task/installation attestation only for the existing synthetic
native Fixture, and inject its provider/member/manager. Actual parsing, source
hashes, serialization, native/controller, reconciliation and classification run.
No production context is removed, installed code is loaded by verified bootstrap.
"""
import contextlib,contextvars,copy,io,json,sys,threading,unittest,uuid
from pathlib import Path
from unittest.mock import patch
from dataclasses import asdict,replace
from test_conversation import NativeConversation,origin,source,agreed
from bridge.mac_local import conversation as C,desktop_decisions as D,desktop_workflow as W
from bridge.mac_local.local import Rejected
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha
from bridge.mac_local.native import execute_operation
from bridge.mac_local.fixtures import comments

@unittest.skipUnless(sys.platform=='darwin','Isolated APFS native fixture required')
class ClaimRepair(unittest.TestCase):
    prepare=NativeConversation.prepare;confirm=NativeConversation.confirm;edit=NativeConversation.edit;cancel=NativeConversation.cancel
    def setUp(self):
        from native_fixture import Fixture
        self.f=Fixture();self.addCleanup(self.f.close);self.f.apply();self.f.reopen();NativeConversation.setUp(self)
    def test_original_nested_provider_create_repro(self):
        self.prepare();f=self.f;actual=f.fake.call;nested=[];entered=[]
        def call(args):
            value=actual(args)
            if args[:2]==['issue','create'] and not entered:
                entered.append(True)
                # The exact original repro enters before the outer response commits.
                try:f.provider.create_issue(self.e['request_id'])
                except Rejected as error:nested.append(str(error))
                else:self.fail('A second provider call reused one active claim')
            return value
        with patch.object(f.fake,'call',side_effect=call):a=execute_operation(f.domain,f.workflow,self.op)
        self.assertEqual(len(nested),1);self.assertIn('consumed',nested[0]);self.assertEqual(f.fake.read()['effects']['create']-self.before['create'],1)
        self.assertEqual(len(C.rows(f.domain,'CHAT_EFFECT_START',self.e['request_id']+':create')),1)
        self.assertEqual(a,execute_operation(f.domain,f.workflow,self.op))
    def test_execution_and_assignment_claims_are_single_use(self):
        self.prepare();f=self.f;actual=f.fake.call;blocked=[]
        def call(args):
            value=actual(args)
            if args[:2] in (['issue','assign'],['issue','status']) and args[1] not in blocked:
                blocked.append(args[1])
                fn=f.provider.assign if args[1]=='assign' else f.provider._release_once
                with self.assertRaisesRegex(Rejected,'consumed'):fn(self.e['request_id'])
            return value
        with patch.object(f.fake,'call',side_effect=call):
            execute_operation(f.domain,f.workflow,self.op)
            v=W.prepare(f.domain,f.workflow,self.root,self.e['request_id'],'bind-execution');d=self.confirm('execute',v['binding'])['decision']
            op=W.prepare(f.domain,f.workflow,self.root,self.e['request_id'],'bind-execution',d['sha256'])['operation'];execute_operation(f.domain,f.workflow,C.extend_operation(f.domain,self.e,self.ref,op)['operation'])
            op=W.prepare(f.domain,f.workflow,self.root,self.e['request_id'],'execute')['operation'];v=execute_operation(f.domain,f.workflow,C.extend_operation(f.domain,self.e,self.ref,op)['operation'])
        self.assertTrue(v['execution_confirmed']);self.assertEqual(blocked,['assign','status']);self.assertEqual(f.fake.read()['effects']['execute']-self.before['execute'],1)
    def test_registration_claims_single_use_through_original_promotion_path(self):
        f=self.f;actual=f.fake.call;blocked=[]
        def call(args):
            value=actual(args)
            kind='project' if args[:2]==['project','create'] else 'resource' if args[:3]==['project','resource','add'] else None
            if kind and kind not in blocked:
                blocked.append(kind)
                claim=C._claim.get();self.assertIsNotNone(claim)
                with self.assertRaisesRegex(Rejected,'consumed'):f.provider._call(args,effect_key=claim.key)
            return value
        with patch.object(f.fake,'call',side_effect=call):NativeConversation.test_chat_promotion_draft_plan_registration_and_immutable_reentry(self)
        self.assertEqual(blocked,['project','resource'])
    def test_copied_context_concurrent_and_late_use_after_lost_response(self):
        self.prepare();f=self.f;actual=f.fake.call;copies=[];thread_results=[]
        def call(args):
            value=actual(args)
            if args[:2]==['issue','create'] and not copies:
                ctx=contextvars.copy_context();copies.append(ctx)
                with self.assertRaisesRegex(Rejected,'consumed'):ctx.run(f.provider.create_issue,self.e['request_id'])
                # Real SQLite has one writer thread. Exercise the shared token in
                # a copied concurrent context without bypassing SQLite affinity.
                other=contextvars.copy_context()
                def contender():
                    try:other.run(lambda:C._claim.get().consume())
                    except Rejected:thread_results.append('denied')
                t=threading.Thread(target=contender);t.start();t.join(5);self.assertFalse(t.is_alive())
                raise TimeoutError('Synthetic response lost after exactly one effect')
            return value
        with patch.object(f.fake,'call',side_effect=call),self.assertRaises(TimeoutError):execute_operation(f.domain,f.workflow,self.op)
        key=self.e['request_id']+':create';self.assertEqual(thread_results,['denied']);self.assertEqual(f.domain.store.effect(key)['disposition'],'OUTCOME_UNKNOWN')
        with self.assertRaisesRegex(Rejected,'consumed|expired'):copies[0].run(f.provider.create_issue,self.e['request_id'])
        execute_operation(f.domain,f.workflow,self.op);self.assertEqual(f.fake.read()['effects']['create']-self.before['create'],1);self.assertEqual(f.domain.store.effect(key)['disposition'],'COMMITTED')
    def test_unused_claim_revoked_when_transport_entry_is_interrupted(self):
        self.prepare();f=self.f;contexts=[];original=C.provider_scope
        def cut(*args):
            contexts.append(contextvars.copy_context());raise InterruptedError('Before transport scope consumption')
        with patch.object(C,'provider_scope',side_effect=cut),self.assertRaises(InterruptedError):execute_operation(f.domain,f.workflow,self.op)
        self.assertEqual(f.fake.read()['effects'],self.before)
        with self.assertRaisesRegex(Rejected,'expired'):contexts[0].run(f.provider.create_issue,self.e['request_id'])
        self.assertEqual(len(C.rows(f.domain,'CHAT_EFFECT_START',self.e['request_id']+':create')),1)

class SupervisionRepair(ClaimRepair):
    # Explicit test loader below excludes inherited claim methods from this class.
    def adapter(self):
        from native_fixture import NativeCLI
        from bridge.mac_local.lifecycle import open_runtime
        from bridge.mac_local.native import run_command
        f=self.f;f.domain.close();f.domain=None
        def opened(path,**kw):return open_runtime(path,reader=f.reader,layout=f.layout,deployment=f.deployment,transport_factory=NativeCLI,**kw)
        def send(path,verb,rel,**kw):return run_command(path,verb,rel,reader=f.reader,layout=f.layout,deployment=f.deployment,transport_factory=NativeCLI,boundary=f.boundary,**kw)
        self.a=C.Coordinator(f.path,self.root,open_runtime=opened,submit=send,client=self.client,test=True)
        return self.a
    def entry(self,verb,*,envelope=None,origin_value=None):
        a=self.a;f=self.f;args=['--config',str(f.path),'--root',str(self.root)]
        if verb=='submit':
            path=f.base/'submitted.json';path.write_bytes(encode(envelope));args+=['--submission',str(path),'--submission-sha256',sha(path.read_bytes())]
        else:
            path=f.base/'origin.json';path.write_bytes(encode(origin_value or self.o));args+=['--submission-id',self.e['submission_id'],'--origin',str(path)]
        out=io.StringIO();err=io.StringIO()
        def entry_attestation(cfg,argv):
            self.assertEqual(cfg,f.config);self.assertTrue(a.test);self.assertEqual(cfg['source_sha256'],C.sha((Path(C.__file__).parent/'package-files.json').read_bytes()))
        with patch('bridge.mac_local.scope.task_context',return_value=False),patch('bridge.mac_local.installation.isolated_entry',side_effect=entry_attestation),patch.object(C,'Coordinator',return_value=a),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            rc=C.main([verb,*args])
        self.assertEqual(rc,0,err.getvalue());return json.loads(out.getvalue())
    def begin(self):
        self.adapter();return self.entry('submit',envelope=self.e)
    def remote(self,status=None,run_status=None,handoff=False,missing=False):
        f=self.f
        with self.a.runtime() as (d,w):
            row=d.store.request(self.e['request_id']);iid=row['issue_id'];data=f.fake.read()
            if status:data['issues'][iid]['status']=status
            if run_status:
                for run in data['runs'][iid]:run['status']=run_status
            if missing:data['runs'][iid]=[]
            f.fake.save(data)
            if handoff:
                issue=w.provider.get_issue(row['id']);data['comments'][iid]=[asdict(x) for x in comments(issue,deployment=f.deployment).records];f.fake.save(data)
        return data
    def test_actual_entry_completed_failed_running_later_handoff_and_replay(self):
        first=self.begin();self.assertEqual(first['state'],'REPAIR_REQUIRED');self.assertEqual(first['details']['category'],'COMPLETED_WITHOUT_ELIGIBLE_HANDOFF')
        counts=self.f.fake.read()['effects'].copy();posts=len(self.posts);ops={p.name:p.read_bytes() for p in self.c.tree.path(self.c.base(self.e['submission_id'])+'/operations').iterdir()}
        self.remote(run_status='running');running=self.entry('resume');self.assertEqual(running['state'],'RUNNING');self.assertEqual(running['details']['observation'],'FRESH_SCOPED_NATIVE_READ')
        self.remote(run_status='failed');failed=self.entry('resume');self.assertEqual(failed['state'],'REPAIR_REQUIRED');self.assertEqual(failed['details']['category'],'NATIVE_RUN_FAILED')
        self.assertEqual(running,self.c.read('.ai/conversation/returns/'+running['return_id']+'/manifest.json'))
        self.remote(status='in_review',run_status='completed',handoff=True);ready=self.entry('resume');self.assertEqual(ready['state'],'READY_FOR_HUMAN_REVIEW');self.assertEqual(ready,self.entry('resume'))
        self.assertEqual(self.f.fake.read()['effects'],counts);self.assertEqual(len(self.posts),posts);self.assertEqual(ops,{p.name:p.read_bytes() for p in self.c.tree.path(self.c.base(self.e['submission_id'])+'/operations').iterdir()})
        accepted=self.c.accept_return(ready['return_id'],ready['payload_sha256'],self.o);self.assertEqual(accepted['delivery'],'UNKNOWN_UNTIL_EXACT_DESTINATION_RECEIPT');self.assertEqual(ready,self.entry('resume'))
    def test_timeout_at_actual_capture_is_retryable_not_human_and_reentry_finishes(self):
        self.adapter();send=self.a.send
        def timeout(path,verb,*args,**kw):
            if verb=='capture':raise TimeoutError('PRIVATE synthetic read deadline')
            return send(path,verb,*args,**kw)
        with patch.object(self.a,'send',side_effect=timeout):v=self.entry('submit',envelope=self.e)
        self.assertEqual(v['state'],'RETRYABLE_ERROR');self.assertEqual(v['details']['category'],'SCOPED_OBSERVATION_TIMEOUT');self.assertNotIn('PRIVATE',json.dumps(v));self.assertTrue(v['details']['context']['operation_id'])
        counts=self.f.fake.read()['effects'].copy();self.remote(status='in_review',handoff=True);self.assertEqual(self.entry('resume')['state'],'READY_FOR_HUMAN_REVIEW');self.assertEqual(self.f.fake.read()['effects'],counts)
    def test_unknown_create_loss_at_actual_submit_remains_unknown_without_repost(self):
        from native_fixture import NativeCLI
        actual=NativeCLI.call;hit=[]
        self.adapter()
        def lost(transport,args):
            result=actual(transport,args)
            if args[:2]==['issue','create']:hit.append(1);raise TimeoutError('PRIVATE lost create response')
            return result
        with patch.object(NativeCLI,'call',lost):v=self.entry('submit',envelope=self.e)
        self.assertEqual(v['state'],'OUTCOME_UNKNOWN');self.assertEqual(len(hit),1);self.assertIn(self.e['request_id']+':create',v['details']['unresolved_effects']);self.assertNotIn('PRIVATE',json.dumps(v))
        self.assertEqual(self.entry('resume')['state'],'REPAIR_REQUIRED');self.assertEqual(self.f.fake.read()['effects']['create']-self.before['create'],1)
    def test_guard_os_and_programming_errors_are_not_human_blockers(self):
        self.begin();send=self.a.send
        for error,expected in [(Rejected('PRIVATE exact guard'),'SCOPED_GUARD_REJECTED'),(OSError('PRIVATE read unavailable'),'OWNED_STATE_UNAVAILABLE')]:
            def broken(path,verb,*args,**kw):
                if verb=='capture':raise error
                return send(path,verb,*args,**kw)
            with patch.object(self.a,'send',side_effect=broken):v=self.entry('resume')
            self.assertEqual(v['state'],'RECONCILIATION_REQUIRED');self.assertEqual(v['details']['category'],expected);self.assertNotIn('PRIVATE',json.dumps(v))
        with patch.object(self.a,'send',side_effect=TypeError('programming defect')),self.assertRaises(TypeError):self.entry('resume')
    def test_actual_scope_change_has_specific_human_action_no_new_effect(self):
        self.begin();counts=self.f.fake.read()['effects'].copy();self.edit();v=self.entry('resume')
        self.assertEqual(v['state'],'HUMAN_BLOCKER');self.assertEqual(v['details']['actor'],'original user');self.assertIn('changed plan scope',v['details']['required_action']);self.assertEqual(self.f.fake.read()['effects'],counts)
    def test_missing_run_and_foreign_origin_cannot_mask_stranded_execution(self):
        self.begin();self.remote(missing=True);v=self.entry('resume');self.assertEqual(v['state'],'RECONCILIATION_REQUIRED');self.assertEqual(v['details']['category'],'CONFIRMED_RUN_UNAVAILABLE')
        with self.assertRaises(Rejected):self.a.resume(self.e['submission_id'],{**self.o,'conversation_id':'foreign'})
    def test_late_handoff_after_terminal_cancel_preserves_return_and_no_resume(self):
        self.begin();counts=self.f.fake.read()['effects'].copy();v=self.a.cancel(self.e['submission_id'],source(self.o,'aios-cancel'));self.assertEqual(v['state'],'CANCELLED')
        self.remote(status='in_review',handoff=True)
        # Actual writer captures observation-only handoff after cancellation.
        with self.a.runtime() as (d,w):
            saved=self.c.read(self.c.base(self.e['submission_id'])+'/operations/capture.json')
        self.a.execute(self.e,saved)
        late=self.entry('resume');self.assertEqual(late['state'],'LATE_AFTER_CANCEL');self.assertEqual(self.f.fake.read()['effects'],counts);self.assertEqual(late,self.entry('resume'))

    def test_later_observation_write_interruption_and_exact_ancestor_replay(self):
        from bridge.mac_local import evolution as E,lifecycle as L
        from bridge.mac_local.domain import OwnedTree
        from test_installed_evolution import InstalledEvolution
        from native_fixture import NativeCLI
        self.begin();f=self.f;counts=f.fake.read()['effects'].copy()
        saved=self.c.read(self.c.base(self.e['submission_id'])+'/operations/capture.json');op=saved['operation'];key=op['operation_id']
        first=f.layout.domain_root/('submissions/'+key+'/operation-result.json');original=first.read_bytes()
        self.remote(status='in_review',handoff=True)
        write=OwnedTree.write;cuts=[]
        def cut(tree,relative,raw,**kw):
            if relative.startswith('submissions/'+key+'/observations/'):
                value=write(tree,relative,raw,**kw);cuts.append(relative);raise InterruptedError('After immutable observation, before pointer')
            return write(tree,relative,raw,**kw)
        with patch.object(OwnedTree,'write',cut):v=self.entry('resume')
        self.assertEqual(v['state'],'RECONCILIATION_REQUIRED');self.assertTrue(cuts);self.assertEqual(first.read_bytes(),original)
        ready=self.entry('resume');self.assertEqual(ready['state'],'READY_FOR_HUMAN_REVIEW');self.assertEqual(first.read_bytes(),original)
        # Existing accepted evolution machinery snapshots the exact new projection;
        # ancestor replay may only return a result present at that actual boundary.
        InstalledEvolution.advance(self);f.apply()
        kwargs=dict(reader=f.reader,layout=f.layout,deployment=f.deployment,transport_factory=NativeCLI,boundary=f.boundary)
        result=L.submit(f.path,op,**kwargs);self.assertTrue(result['result']['captured'])
        pointer=f.layout.domain_root/('submissions/'+key+'/result.json');record=json.loads(pointer.read_bytes());observed=f.layout.domain_root/('submissions/'+key+'/observations/'+record['operation_result_sha256']+'.json');raw=observed.read_bytes()
        observed.write_bytes(raw+b' ')
        try:self.assertRaises(Rejected,L.submit,f.path,op,**kwargs)
        finally:observed.write_bytes(raw)
        altered=copy.deepcopy(op);altered['request_id']=str(uuid.uuid4());self.assertRaises(Rejected,L.submit,f.path,altered,**kwargs)
        self.assertEqual(result,L.submit(f.path,op,**kwargs));self.assertEqual(f.fake.read()['effects'],counts)

    def test_result_pointer_interruption_reentry_preserves_first_observation(self):
        from bridge.mac_local.domain import OwnedTree
        self.begin();self.remote(status='in_review',handoff=True);f=self.f;counts=f.fake.read()['effects'].copy()
        saved=self.c.read(self.c.base(self.e['submission_id'])+'/operations/capture.json');key=saved['operation']['operation_id'];first=f.layout.domain_root/('submissions/'+key+'/operation-result.json');original=first.read_bytes();write=OwnedTree.write
        def cut(tree,relative,raw,**kw):
            if relative=='submissions/'+key+'/result.json':raise InterruptedError('Before refreshed pointer')
            return write(tree,relative,raw,**kw)
        with patch.object(OwnedTree,'write',cut):v=self.entry('resume')
        self.assertEqual(v['state'],'RECONCILIATION_REQUIRED');self.assertEqual(self.entry('resume')['state'],'READY_FOR_HUMAN_REVIEW');self.assertEqual(first.read_bytes(),original);self.assertEqual(f.fake.read()['effects'],counts)

    def test_legacy_first_result_projection_remains_exact_ancestor_compatible(self):
        from bridge.mac_local import lifecycle as L
        from test_installed_evolution import InstalledEvolution
        from native_fixture import NativeCLI
        self.begin();f=self.f;counts=f.fake.read()['effects'].copy();saved=self.c.read(self.c.base(self.e['submission_id'])+'/operations/publish.json');op=saved['operation'];key=op['operation_id']
        # Explicit synthetic legacy-format input, before accepted evolution; the
        # original publication command/result and all native event hashes stay real.
        pointer=f.layout.domain_root/('submissions/'+key+'/result.json');old=json.loads(pointer.read_bytes());old.pop('operation_result_sha256');pointer.write_bytes(encode(old))
        first=(f.layout.domain_root/('submissions/'+key+'/operation-result.json')).read_bytes();self.assertEqual(old['result'],json.loads(first))
        InstalledEvolution.advance(self);f.apply()
        value=L.submit(f.path,op,reader=f.reader,layout=f.layout,deployment=f.deployment,transport_factory=NativeCLI,boundary=f.boundary)
        self.assertEqual(value,old);self.assertEqual(self.f.fake.read()['effects'],counts)


def load_tests(loader,tests,pattern):
    # Count each method once; helper inheritance must not duplicate claim evidence.
    suite=unittest.TestSuite()
    for cls in (ClaimRepair,SupervisionRepair):
        for name in sorted(n for n in cls.__dict__ if n.startswith('test_')):suite.addTest(cls(name))
    return suite
