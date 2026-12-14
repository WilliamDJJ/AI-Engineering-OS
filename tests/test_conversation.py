from comment_fixture import comment, response
"""Synthetic original frontend and member transport; real plans, native effects,
APFS, store, provider, workflow and locks. No real account/profile/provider calls.
"""
import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from unittest.mock import patch
from types import SimpleNamespace
from bridge.mac_local import conversation as C, desktop_decisions as D
from bridge.mac_local.fixtures import discussion,comments
from bridge.mac_local.local import Rejected,save_draft
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha


def origin(root):return {'schema':1,'surface':'CODEX_LOCAL','conversation_id':'synthetic-original-conversation','turn_id':None,'item_id':None,'project':C.persistent(root),'route':'ACTIVE_TURN'}
def source(o,verb='aios-submit'):
    return {'schema':1,'kind':'ACTIVE_TURN_ATTESTATION','role':'user','content':'Synthetic explicit '+verb+' for the exact saved scope.','message_id':None,'capture_id':str(uuid.uuid4()),'explicit_command':verb,'origin_sha256':C.digest(o),'host_readback':None}
def agreed():return {'discussion':discussion(),'outline':['Implement the agreed requirement.','Validate the exact acceptance criteria.']}

@unittest.skipUnless(sys.platform=='darwin','Real isolated APFS identity required')
class Documents(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve();self.c=C.Conversation(self.root);self.o=origin(self.root);self.pid=str(uuid.uuid4());self.input=agreed()
    def test_readable_summary_reentry_no_operational_state(self):
        a=self.c.summary(self.input,self.o,self.pid);before={str(p):p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        self.assertEqual(a,self.c.summary(self.input,self.o,self.pid));self.assertEqual(before,{str(p):p.read_bytes() for p in self.root.rglob('*') if p.is_file()})
        self.assertIn('## Agreed steps',Path(a['plan_path']).read_text());self.assertIn('## Goal',Path(a['spec_path']).read_text());self.assertFalse(list(self.root.rglob('*.sqlite3')));self.assertEqual(a['provider_effects'],0)
    def test_outline_only_revision_and_a_b_a_do_not_reuse_request(self):
        a=self.c.summary(self.input,self.o,self.pid);ids=[]
        for outline in (['Different approved outline'],self.input['outline']):
            m=self.c.documents(self.pid);ids.append(C.uid(self.pid,{k:m[k] for k in ('revision','spec_sha256','plan_sha256')}))
            self.c.summary({**self.input,'outline':outline},self.o,str(uuid.uuid4()),plan_id=self.pid,expected_revision=m['revision'],expected_spec_sha256=m['spec_sha256'],expected_plan_sha256=m['plan_sha256'])
        m=self.c.documents(self.pid);ids.append(C.uid(self.pid,{k:m[k] for k in ('revision','spec_sha256','plan_sha256')}));self.assertEqual(m['revision'],3);self.assertEqual(len(set(ids)),3);self.assertEqual(m['spec_sha256'],a['spec_sha256'])
    def test_each_summary_commit_interruption_recovers_same_revision(self):
        for cut in ('summary:intent','summary:event','summary:spec','summary:plan','summary:manifest'):
            pid=str(uuid.uuid4())
            def checkpoint(where):
                if where==cut:raise InterruptedError(cut)
            with self.assertRaises(InterruptedError):self.c.summary(self.input,self.o,pid,checkpoint=checkpoint)
            a=self.c.summary(self.input,self.o,pid);self.assertEqual(a['revision'],1);self.assertEqual(len(self.c.plans.events(pid)),1)
    def test_stale_wrong_origin_changed_intent_and_corrupt_documents_reject(self):
        a=self.c.summary(self.input,self.o,self.pid)
        with self.assertRaises(Rejected):self.c.summary({**self.input,'outline':['changed']},self.o,self.pid)
        with self.assertRaises(Rejected):self.c.summary(self.input,{**self.o,'conversation_id':''},str(uuid.uuid4()))
        with self.assertRaises(Rejected):self.c.summary(self.input,self.o,str(uuid.uuid4()),plan_id=self.pid,expected_revision=9,expected_spec_sha256=a['spec_sha256'],expected_plan_sha256=a['plan_sha256'])
        Path(a['plan_path']).write_text('corrupt');self.assertRaises(Rejected,self.c.documents,self.pid)
    def test_old_app_edit_and_cancel_invalidate_current_documents(self):
        a=self.c.summary(self.input,self.o,self.pid);new=copy.deepcopy(self.input['discussion']);new['goal']+=' Changed'
        self.c.plans.operate('change',self.pid,1,discussion=new)
        self.assertRaises((Rejected,FileNotFoundError),self.c.documents,self.pid)
        self.assertEqual(self.c.documents(self.pid,1,current=False)['spec_sha256'],a['spec_sha256'])
    def test_returns_exact_origin_hash_immutable_and_acceptance_not_delivery(self):
        m=self.c.summary(self.input,self.o,self.pid);e={'submission_id':str(uuid.uuid4()),'origin':self.o,'plan':self.c.documents(self.pid),'request_id':str(uuid.uuid4())}
        r=self.c.make_return(e,'RUNNING','Synthetic pending response\n',{'resume_command':'synthetic resume'})
        self.assertEqual(r,self.c.make_return(e,'RUNNING','Synthetic pending response\n',{'resume_command':'synthetic resume'}))
        self.assertRaises(Rejected,self.c.accept_return,r['return_id'],'0'*64,self.o)
        self.assertRaises(Rejected,self.c.accept_return,r['return_id'],r['payload_sha256'],{**self.o,'conversation_id':'foreign'})
        v=self.c.accept_return(r['return_id'],r['payload_sha256'],self.o);self.assertEqual(v['state'],'ACCEPTED');self.assertIn('UNKNOWN',v['delivery']);self.assertEqual(v,self.c.accept_return(r['return_id'],r['payload_sha256'],self.o))
        with self.assertRaises(Rejected):self.c.make_return(e,'HUMAN_BLOCKER','blocked',{})


@unittest.skipUnless(sys.platform=='darwin','Real isolated native APFS consumer required')
class NativeConversation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from native_fixture import Fixture
        cls.f=Fixture();cls.f.apply();cls.f.reopen()
    @classmethod
    def tearDownClass(cls):cls.f.close()
    def setUp(self):
        if self._testMethodName in ('test_one_invocation_capture_real_adapter_native_submission_and_reentry','test_real_preparing_hold_precedes_chat_source_reads_at_both_gates'):
            from native_fixture import Fixture
            self.f=Fixture();self.addCleanup(self.f.close);self.f.apply();self.f.reopen()
        f=self.f;self.root=Path(f.config['lanes'][0]['root']);self.c=C.Conversation(self.root);self.o=origin(self.root);self.pid=str(uuid.uuid4());self.input=agreed();self.c.summary(self.input,self.o,self.pid)
        m=self.c.documents(self.pid);self.e={'schema':1,'submission_id':str(uuid.uuid4()),'origin':self.o,'source':source(self.o),'plan':m,'request_id':C.uid(self.pid,{k:m[k] for k in ('revision','spec_sha256','plan_sha256')}),'domain':f.domain.envelope,'admission_sha256':f.domain.admission.sha,'revision':f.config['revision'],'package_sha256':f.config['source_sha256'],'target':{'mode':'registered','root':str(self.root),'project_id':f.config['lanes'][0]['project_id'],'folder':None},'actions':['publish','execute'],'limits':{'objects':None,'runs':None},'cancel_policy':'WITHDRAW_UNSTARTED_RECONCILE_STARTED','final_boundary':'READY_FOR_HUMAN_REVIEW'}
        self.member_rows={};self.posts=[];self.hidden=False;self.loss=False
        # Real MemberClient.call/post, content-file serialization and evidence GET;
        # only remote _read and configured identity construction are synthetic.
        client=object.__new__(D.MemberClient);client.permit=f.domain.admission
        from bridge.mac_local.admission import NativeEvidenceReader
        reader=object.__new__(NativeEvidenceReader);reader.deployment=f.deployment;reader.executable=Path(sys.executable);reader.profile_args=[];reader.check=lambda:None;reader.cwd=f.fake.cwd
        def transport(args,limit):
            if 'user' in args:return 0,encode({'id':f.deployment.binding('human')}),b''
            if 'add' in args:
                raw=Path(args[args.index('--content-file')+1]).read_bytes();self.posts.append(raw);cid=str(uuid.uuid4());self.member_rows[cid]=comment({'id':cid,'issue_id':f.deployment.binding('coordination_issue'),'author_id':f.deployment.binding('human'),'author_type':'member','content':raw.decode()});f.reader.rows[cid]=self.member_rows[cid]
                if self.loss:raise TimeoutError('Synthetic lost response')
                return 0,encode(self.member_rows[cid]),b''
            return response(args, [] if self.hidden and '--thread' not in args else self.member_rows.values())
        reader._read=transport;client.reader=reader;self.client=client
        self.patch=patch.object(D,'task_context',return_value=False);self.patch.start();self.addCleanup(self.patch.stop)
        f.reader.decision_inventory=client.inventory
        self.before=f.fake.read()['effects'].copy();self.c.write(self.c.base(self.e['submission_id'])+'/envelope.json',self.e)
    def confirm(self,action,binding):
        return D.confirm(self.f.domain,action,binding,C.digest({'action':action,'binding':binding}),client=self.client,chat_source=C.source_ref(self.e) if action not in ('submit','cancel') else None)
    def prepare(self):
        from bridge.mac_local import desktop_workflow as W
        f=self.f;e=self.e;ref=self.confirm('submit',C.source_ref(e))['decision'];tree,base=D.operation_tree(f.domain);tree.write(base+'chat/'+e['submission_id']+'/source.json',encode({'root':str(self.root),'envelope':e}));self.c.write(self.c.base(e['submission_id'])+'/source-decision.json',ref)
        save_draft(self.root,self.input['discussion'],request_id=e['request_id']);v=W.prepare(f.domain,f.workflow,self.root,e['request_id'],'publish');decision=self.confirm('publish',v['binding'])['decision'];v=W.prepare(f.domain,f.workflow,self.root,e['request_id'],'publish',decision['sha256'])
        self.ref=ref;self.op=C.extend_operation(f.domain,e,ref,v['operation'])['operation'];return self.op
    def edit(self):
        m=self.c.documents(self.pid);return self.c.summary({**self.input,'outline':['Changed agreed steps']},self.o,str(uuid.uuid4()),plan_id=self.pid,expected_revision=m['revision'],expected_spec_sha256=m['spec_sha256'],expected_plan_sha256=m['plan_sha256'])
    def cancel(self):
        source_value=source(self.o,'aios-cancel');base=self.c.base(self.e['submission_id']);self.c.write(base+'/cancel-source.json',source_value)
        binding={'submission':C.source_ref(self.e),'control':0,'source_sha256':C.digest(source_value)};ref=self.confirm('cancel',binding)['decision']
        with self.c.tree.lock(C.LOCK):self.c.cancel_intent_locked(self.e,source_value,ref)
        op=C.extend_operation(self.f.domain,self.e,self.ref,{'operation':'chat-control','action':'cancel','expected_control_seq':0,'decision':ref})['operation'];return op
    def test_real_member_source_serialization_lost_response_and_changed_author(self):
        self.loss=True;self.hidden=True;a=self.confirm('submit',C.source_ref(self.e));self.assertEqual(a['disposition'],'OUTCOME_UNKNOWN');self.assertEqual(self.confirm('submit',C.source_ref(self.e))['disposition'],'OUTCOME_UNKNOWN');self.assertEqual(len(self.posts),1)
        self.hidden=False;v=self.confirm('submit',C.source_ref(self.e));self.assertEqual(v['disposition'],'CONFIRMED');C.verify_source(self.f.domain,self.e,v['decision']);self.member_rows[v['decision']['comment_id']]['author_type']='agent';self.assertRaises(Rejected,C.verify_source,self.f.domain,self.e,v['decision']);self.assertEqual(len(self.posts),1)
    def test_actual_native_publish_replay_execution_and_independent_handoff(self):
        from bridge.mac_local.native import execute_operation
        from bridge.mac_local import desktop_workflow as W
        from dataclasses import asdict,replace
        f=self.f;self.prepare();r=execute_operation(f.domain,f.workflow,self.op,expected_project_root=self.root);self.assertEqual(r,execute_operation(f.domain,f.workflow,self.op));rid=self.e['request_id'];self.assertEqual(f.fake.read()['effects']['create']-self.before['create'],1);self.assertEqual(f.provider.runs(rid),[])
        v=W.prepare(f.domain,f.workflow,self.root,rid,'bind-execution');decision=self.confirm('execute',v['binding'])['decision'];op=W.prepare(f.domain,f.workflow,self.root,rid,'bind-execution',decision['sha256'])['operation'];execute_operation(f.domain,f.workflow,C.extend_operation(f.domain,self.e,self.ref,op)['operation'])
        op=W.prepare(f.domain,f.workflow,self.root,rid,'execute')['operation'];op=C.extend_operation(f.domain,self.e,self.ref,op)['operation'];a=execute_operation(f.domain,f.workflow,op);self.assertTrue(a['execution_confirmed']);self.assertEqual(a,execute_operation(f.domain,f.workflow,op));self.assertEqual(f.fake.read()['effects']['execute']-self.before['execute'],1)
        data=f.fake.read();data['issues'][r['issue_id']]['status']='in_review';f.fake.save(data);issue=replace(f.provider.get_issue(rid),status='in_review');data['comments'][issue.id]=[asdict(x) for x in comments(issue,deployment=f.deployment).records];f.fake.save(data)
        op=W.prepare(f.domain,f.workflow,self.root,rid,'capture')['operation'];result=execute_operation(f.domain,f.workflow,C.extend_operation(f.domain,self.e,self.ref,op)['operation']);self.assertTrue(result['captured']);self.assertIn('HUMAN',Path(result['root'],result['body_relative']).read_text().upper());self.assertNotEqual(f.provider.get_issue(rid).status,'done')
    def test_edit_before_real_effect_start_rejects_both_gates_no_transport(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();f=self.f;seen=[]
        def checkpoint(stage):
            if stage=='create:intent':
                t=threading.Thread(target=lambda:seen.append(self.edit()));t.start();t.join(10);self.assertFalse(t.is_alive())
        f.workflow.checkpoint=checkpoint
        try:
            with self.assertRaises(Rejected):execute_operation(f.domain,f.workflow,self.op)
        finally:f.workflow.checkpoint=lambda _:None
        key=self.e['request_id']+':create';self.assertTrue(seen);self.assertEqual(f.fake.read()['effects'],self.before);self.assertEqual(f.domain.store.effect(key)['disposition'],'OUTCOME_UNKNOWN');self.assertRaises(Rejected,f.workflow.before_effect,key);self.assertRaises(Rejected,f.provider.create_issue,self.e['request_id'])
    def test_edit_after_reservation_allows_only_original_call_then_holds_next_step(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();f=self.f;original=f.fake.call;changes=[]
        def call(args):
            if args[:2]==['issue','create']:
                self.assertEqual(len(C.rows(f.domain,'CHAT_EFFECT_START',self.e['request_id']+':create')),1)
                t=threading.Thread(target=lambda:changes.append(self.edit()));t.start();t.join(10);self.assertFalse(t.is_alive())
            return original(args)
        with patch.object(f.fake,'call',side_effect=call),self.assertRaises(Rejected):execute_operation(f.domain,f.workflow,self.op)
        self.assertEqual(len(changes),1);self.assertEqual(f.fake.read()['effects']['create']-self.before['create'],1);self.assertEqual(f.fake.read()['effects']['assign'],self.before['assign']);self.assertEqual(f.domain.store.effect(self.e['request_id']+':create')['disposition'],'COMMITTED')
        with self.assertRaises(Rejected):f.provider.create_issue(self.e['request_id'])
    def test_cancel_before_reservation_real_control_terminal_replay_and_both_gates(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();C.bind_operation(self.f.domain,self.op);op=self.cancel();a=execute_operation(self.f.domain,self.f.workflow,op);self.assertEqual(a['state'],'CANCELLED');self.assertEqual(a,execute_operation(self.f.domain,self.f.workflow,op));self.assertEqual(self.f.fake.read()['effects'],self.before)
        with self.assertRaises(Rejected):execute_operation(self.f.domain,self.f.workflow,self.op)
        self.assertRaises(Rejected,self.f.workflow.before_effect,self.e['request_id']+':create')
        op['action']='resume';op['operation_id']=str(uuid.uuid4());self.assertRaises(Rejected,execute_operation,self.f.domain,self.f.workflow,op)
    def test_actual_plan_lock_excludes_edit_during_reservation_commit(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();f=self.f;original=f.domain.store.event;observed=[]
        def event(kind,key,data):
            if kind=='CHAT_EFFECT_START' and key.endswith(':create'):
                def contender():
                    try:self.edit();observed.append('BAD_EDIT')
                    except Rejected as error:observed.append(str(error))
                t=threading.Thread(target=contender);t.start();t.join(10);self.assertFalse(t.is_alive())
            return original(kind,key,data)
        with patch.object(f.domain.store,'event',side_effect=event):execute_operation(f.domain,f.workflow,self.op)
        self.assertEqual(observed,['Another local operation holds the lock']);self.assertEqual(f.fake.read()['effects']['create']-self.before['create'],1)
    def test_possible_effect_lost_response_reconciles_without_repost(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();f=self.f;f.fake.fault='create_lost'
        try:self.assertRaises(TimeoutError,execute_operation,f.domain,f.workflow,self.op)
        finally:f.fake.fault=None
        execute_operation(f.domain,f.workflow,self.op);self.assertEqual(f.fake.read()['effects']['create']-self.before['create'],1);self.assertEqual(f.domain.store.effect(self.e['request_id']+':create')['disposition'],'COMMITTED')
    def test_foreign_scope_missing_scope_mixed_schema_and_task_denied(self):
        from bridge.mac_local.native import execute_operation,validate_operation
        self.prepare();bad=copy.deepcopy(self.op);bad['request_id']=str(uuid.uuid4());self.assertRaises(Rejected,execute_operation,self.f.domain,self.f.workflow,bad)
        self.assertRaises(Rejected,self.f.provider._call,['issue','create','--title','forbidden'])
        bad=copy.deepcopy(self.op);bad['schema_version']=1;self.assertRaises(Rejected,validate_operation,bad)
        with patch('bridge.mac_local.scope.task_context',return_value=True):self.assertRaises(Rejected,C.Coordinator,self.f.path,self.root)
        for change in ({'explicit_command':'aios-summary'},{'role':'assistant'},{'kind':'HOST_READBACK'}):
            e=copy.deepcopy(self.e);e['source'].update(change);self.assertRaises(Rejected,C.validate_envelope,self.c,e,self.f.domain)
        self.assertEqual(self.f.fake.read()['effects'],self.before)
    def test_cancel_contends_at_commit_and_after_reservation_cannot_start_assignment(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();f=self.f;cancel_source=source(self.o,'aios-cancel');binding={'submission':C.source_ref(self.e),'control':0,'source_sha256':C.digest(cancel_source)};decision=self.confirm('cancel',binding)['decision'];attempts=[]
        def cancel_thread():
            try:
                with self.c.tree.lock(C.LOCK):self.c.cancel_intent_locked(self.e,cancel_source,decision)
                attempts.append('COMMITTED')
            except Rejected:attempts.append('LOCK_BUSY')
        event=f.domain.store.event;call=f.fake.call
        def at_event(kind,key,data):
            if kind=='CHAT_EFFECT_START' and key.endswith(':create'):
                t=threading.Thread(target=cancel_thread);t.start();t.join(10);self.assertFalse(t.is_alive())
            return event(kind,key,data)
        def at_call(args):
            if args[:2]==['issue','create']:
                t=threading.Thread(target=cancel_thread);t.start();t.join(10);self.assertFalse(t.is_alive())
            return call(args)
        with patch.object(f.domain.store,'event',side_effect=at_event),patch.object(f.fake,'call',side_effect=at_call),self.assertRaises(Rejected):execute_operation(f.domain,f.workflow,self.op)
        self.assertEqual(attempts,['LOCK_BUSY','COMMITTED']);self.assertEqual(f.fake.read()['effects']['create']-self.before['create'],1);self.assertEqual(f.fake.read()['effects']['assign'],self.before['assign']);self.assertRaises(Rejected,f.workflow.before_effect,self.e['request_id']+':assign')
        self.assertRaises(Rejected,f.provider._call,['issue','assign','foreign','--no-start'],effect_key=self.e['request_id']+':assign')
    def test_one_invocation_capture_real_adapter_native_submission_and_reentry(self):
        from native_fixture import NativeCLI
        from bridge.mac_local.lifecycle import open_runtime
        from bridge.mac_local.native import run_command
        f=self.f;f.domain.close();f.domain=None
        def opened(path,**kw):return open_runtime(path,reader=f.reader,layout=f.layout,deployment=f.deployment,transport_factory=NativeCLI,**kw)
        def send(path,verb,rel,**kw):return run_command(path,verb,rel,reader=f.reader,layout=f.layout,deployment=f.deployment,transport_factory=NativeCLI,boundary=f.boundary,**kw)
        try:
            adapter=C.Coordinator(f.path,self.root,open_runtime=opened,submit=send,client=self.client,test=True)
            inp={'schema':1,'submission_id':str(uuid.uuid4()),'origin':self.o,'source':source(self.o),'capture':{'input':agreed(),'intent_id':str(uuid.uuid4()),'plan_id':None,'expected_revision':None,'expected_spec_sha256':None,'expected_plan_sha256':None},'target':self.e['target'],'actions':['publish','execute'],'limits':{'objects':None,'runs':None}}
            envelope=C.capture_submission(adapter,inp);v=adapter.submit(envelope);self.assertEqual(v['state'],'REPAIR_REQUIRED',v);self.assertEqual(v['details']['category'],'COMPLETED_WITHOUT_ELIGIBLE_HANDOFF')
            replay=adapter.resume(envelope['submission_id'],self.o);self.assertEqual(v,replay)
            with adapter.runtime() as (d,w):
                row=d.store.request(envelope['request_id']);self.assertEqual(row['phase'],'COMPLETED');self.assertEqual(len(w.provider.runs(row['id'])),1);self.assertEqual(d.store.effect(row['id']+':execute')['disposition'],'COMMITTED')
            self.assertEqual(len(self.posts),3) # source, publication, execution
        finally:f.reopen()
    def test_decision_duplicate_changed_body_and_action_reject_no_new_effect(self):
        ref=self.confirm('submit',C.source_ref(self.e))['decision'];row=self.member_rows[ref['comment_id']];original=copy.deepcopy(row);n=len(self.posts)
        for mutation in ('duplicate','body','action'):
            self.member_rows.clear();self.member_rows[ref['comment_id']]=copy.deepcopy(original)
            if mutation=='duplicate':cid=str(uuid.uuid4());self.member_rows[cid]={**original,'id':cid}
            else:self.member_rows[ref['comment_id']]['content']+=(' ' if mutation=='body' else '\nAIEB-CHAT-SOURCE-V1 {}')
            self.assertRaises(Rejected,self.confirm,'submit',C.source_ref(self.e));self.assertEqual(len(self.posts),n)
        self.assertEqual(self.f.fake.read()['effects'],self.before)
    def test_chat_promotion_draft_plan_registration_and_immutable_reentry(self):
        from bridge.mac_local import desktop_workflow as W
        from bridge.mac_local.native import execute_operation
        f=self.f;idea=f.layout.incubator/('Chat-'+str(uuid.uuid4()));idea.mkdir();self.root=idea;self.c=C.Conversation(idea);self.o=origin(idea);self.pid=str(uuid.uuid4());self.c.summary(self.input,self.o,self.pid);m=self.c.documents(self.pid)
        self.e.update(origin=self.o,source=source(self.o),plan=m,request_id=C.uid(self.pid,{k:m[k] for k in ('revision','spec_sha256','plan_sha256')}),actions=['promote','publish'],target={'mode':'new_idea','root':str(f.layout.desktop/('Promoted-'+self.pid)),'project_id':None,'folder':'Promoted-'+self.pid})
        self.c.write(self.c.base(self.e['submission_id'])+'/envelope.json',self.e);C.validate_envelope(self.c,self.e,f.domain)
        ref=self.confirm('submit',C.source_ref(self.e))['decision'];tree,base=D.operation_tree(f.domain);tree.write(base+'chat/'+self.e['submission_id']+'/source.json',encode({'root':str(idea),'envelope':self.e}))
        v=W.registration(f.domain,f.workflow,idea,plan_id=self.pid,revision=1,spec_sha256=m['spec_sha256'],folder=self.e['target']['folder'],chat_request_id=self.e['request_id']);decision=self.confirm('promote',v['binding'])['decision'];op=C.extend_operation(f.domain,self.e,ref,{'operation':'register-project','registration':v['binding'],'decision':decision})['operation']
        before=f.fake.read()['effects'].copy();a=execute_operation(f.domain,f.workflow,op);self.assertEqual(a,execute_operation(f.domain,f.workflow,op));after=f.fake.read()['effects'];self.assertEqual(after.get('project',0)-before.get('project',0),1);self.assertEqual(after.get('resource',0)-before.get('resource',0),1);self.assertEqual(after['create'],before['create']);self.assertEqual(after['execute'],before['execute'])
        self.assertEqual(self.c.plans.status(self.pid)['state'],'DRAFT');self.assertTrue(Path(self.e['target']['root'],'.ai/PROJECT.md').is_file())
        changed=copy.deepcopy(op);changed['registration']['root']=str(f.layout.desktop/'Wrong');self.assertRaises(Rejected,execute_operation,f.domain,f.workflow,changed);self.assertEqual(f.fake.read()['effects'],after)
    def test_direct_provider_cannot_recreate_claim_after_intent_interruption(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();f=self.f
        def cut(stage):
            if stage=='create:intent':raise InterruptedError('Before reservation')
        f.workflow.checkpoint=cut
        try:self.assertRaises(InterruptedError,execute_operation,f.domain,f.workflow,self.op)
        finally:f.workflow.checkpoint=lambda _:None
        self.assertEqual(C.rows(f.domain,'CHAT_EFFECT_START',self.e['request_id']+':create'),[])
        self.assertRaises(Rejected,f.provider.create_issue,self.e['request_id']);self.assertEqual(f.fake.read()['effects'],self.before)
    def test_cancel_commits_concurrently_before_effect_boundary_no_call(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();f=self.f;src=source(self.o,'aios-cancel');binding={'submission':C.source_ref(self.e),'control':0,'source_sha256':C.digest(src)};ref=self.confirm('cancel',binding)['decision'];observed=[]
        def cancel_thread():
            with self.c.tree.lock(C.LOCK):self.c.cancel_intent_locked(self.e,src,ref)
            observed.append('committed')
        def cut(stage):
            if stage=='create:intent':
                t=threading.Thread(target=cancel_thread);t.start();t.join(10);self.assertFalse(t.is_alive())
        f.workflow.checkpoint=cut
        try:self.assertRaises(Rejected,execute_operation,f.domain,f.workflow,self.op)
        finally:f.workflow.checkpoint=lambda _:None
        self.assertEqual(observed,['committed']);self.assertEqual(f.fake.read()['effects'],self.before);self.assertRaises(Rejected,f.provider.create_issue,self.e['request_id'])
    def test_reservation_write_failure_preserves_unknown_and_never_launches(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();f=self.f;event=f.domain.store.event
        def fail(kind,key,data):
            if kind=='CHAT_EFFECT_START':raise OSError('Synthetic reservation write failure')
            return event(kind,key,data)
        with patch.object(f.domain.store,'event',side_effect=fail):self.assertRaises(OSError,execute_operation,f.domain,f.workflow,self.op)
        key=self.e['request_id']+':create';self.assertEqual(f.domain.store.effect(key)['disposition'],'OUTCOME_UNKNOWN');self.assertEqual(C.rows(f.domain,'CHAT_EFFECT_START',key),[]);self.assertEqual(f.fake.read()['effects'],self.before);self.assertRaises(Rejected,f.provider.create_issue,self.e['request_id'])
    def test_fresh_resume_control_is_scoped_and_never_clears_terminal_cancel(self):
        from bridge.mac_local.native import execute_operation
        self.prepare();C.bind_operation(self.f.domain,self.op);src=source(self.o,'aios-resume');base=self.c.base(self.e['submission_id']);self.c.write(base+'/control-sources/'+C.digest(src)+'.json',src)
        binding={'submission':C.source_ref(self.e),'control':0,'source_sha256':C.digest(src)};ref=D.confirm(self.f.domain,'resume',binding,C.digest({'action':'resume','binding':binding}),client=self.client)['decision']
        op=C.extend_operation(self.f.domain,self.e,self.ref,{'operation':'chat-control','action':'resume','expected_control_seq':0,'decision':ref})['operation'];v=execute_operation(self.f.domain,self.f.workflow,op);self.assertEqual(v['state'],'RESUMED_CHECKPOINT');self.assertEqual(v,execute_operation(self.f.domain,self.f.workflow,op));self.assertEqual(self.f.fake.read()['effects'],self.before)
        bad=copy.deepcopy(op);bad['operation_id']=str(uuid.uuid4());self.assertRaises(Rejected,execute_operation,self.f.domain,self.f.workflow,bad)
    def test_explicit_limits_are_not_invented_or_silently_ignored(self):
        self.assertEqual(C.validate_envelope(self.c,self.e,self.f.domain)['limits'],{'objects':None,'runs':None})
        for limits in ({'objects':0,'runs':None},{'objects':None,'runs':2}):
            e=copy.deepcopy(self.e);e['limits']=limits;self.assertRaises(Rejected,C.validate_envelope,self.c,e,self.f.domain)
        self.assertEqual(self.f.fake.read()['effects'],self.before)
    def test_real_preparing_hold_precedes_chat_source_reads_at_both_gates(self):
        from bridge.mac_local.native import execute_operation
        from bridge.mac_local.runner import Runner
        from bridge.mac_local.fault_control import ControlInterrupt
        self.prepare();f=self.f
        def cut(stage):
            if stage=='create:intent':raise InterruptedError('Isolated prelaunch boundary')
        f.workflow.checkpoint=cut
        try:self.assertRaises(InterruptedError,execute_operation,f.domain,f.workflow,self.op)
        finally:f.workflow.checkpoint=lambda _:None
        runner=Runner(f.domain,f.workflow);runner.process_start='synthetic-owned-instance';runner.boot_identity='synthetic-boot'
        target=runner.control_target();request=runner.control.request(target);self.assertTrue(runner.prepare_control(request,target))
        self.assertEqual(runner.control.inspect(request['request_id'])['state'],'PREPARING');runner.control.cancel(request['request_id'])
        with patch.object(C,'load_bound',wraps=C.load_bound) as read:
            self.assertRaises(ControlInterrupt,f.workflow.before_effect,self.e['request_id']+':create')
            self.assertRaises(ControlInterrupt,f.provider.create_issue,self.e['request_id'])
            self.assertEqual(read.call_count,0)
        self.assertEqual(f.fake.read()['effects'],self.before);self.assertTrue(runner.control_held)
    def test_nested_schema_and_boolean_revision_reject_before_effect(self):
        for field,value in (('plan',{}),('plan',None),('revision',True),('schema',True),('domain',{'domain_id':self.e['domain']['domain_id'],'generation':True})):
            e=copy.deepcopy(self.e);e[field]=value;self.assertRaises(Rejected,C.validate_envelope,self.c,e,self.f.domain)
        self.assertEqual(self.f.fake.read()['effects'],self.before)
