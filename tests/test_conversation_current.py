"""Actual installed chat/native entries; isolated APFS and synthetic remote authority.

Cuts target committed local withdrawal, native binding and command projection.
They never replace the affected controller, provider, store or parser.
"""
import copy
import json
import unittest
import uuid
from unittest.mock import patch
from test_conversation_repair import SupervisionRepair
from test_conversation import source
from bridge.mac_local import conversation as C
from bridge.mac_local.native import execute_operation
from bridge.mac_local.local import Rejected


class CurrentReturn(SupervisionRepair):
    def ready(self):
        self.begin();self.remote(status='in_review',run_status='completed',handoff=True)
        result=self.entry('resume');self.assertEqual(result['state'],'READY_FOR_HUMAN_REVIEW');return result
    def test_historical_handoff_never_masks_reopen_or_blocked_and_valid_reentry(self):
        ready=self.ready();counts=self.f.fake.read()['effects'].copy();posts=len(self.posts)
        raw=self.c.tree.read(ready['body_relative']);manifest=self.c.tree.read('.ai/conversation/returns/'+ready['return_id']+'/manifest.json')
        for status,run,expected in [('in_progress','running','RUNNING'),('blocked','failed','RECONCILIATION_REQUIRED'),('in_review','failed','RECONCILIATION_REQUIRED'),('in_review','completed','READY_FOR_HUMAN_REVIEW')]:
            self.remote(status=status,run_status=run);value=self.entry('resume');self.assertEqual(value['state'],expected)
            if expected=='READY_FOR_HUMAN_REVIEW':self.assertEqual(value,ready)
        self.assertEqual(self.c.tree.read(ready['body_relative']),raw);self.assertEqual(self.c.tree.read('.ai/conversation/returns/'+ready['return_id']+'/manifest.json'),manifest)
        self.assertEqual(counts,self.f.fake.read()['effects']);self.assertEqual(posts,len(self.posts))
    def test_captured_handoff_requires_current_complete_author_and_content_inventory(self):
        ready=self.ready();baseline=self.f.fake.read();iid=ready['identities']['issue_id'];counts=baseline['effects'].copy()
        for kind in ('missing','foreign','wrong-author','changed'):
            data=copy.deepcopy(baseline)
            if kind=='missing':data['comments'][iid]=[]
            elif kind=='foreign':data['comments'][iid][-1]['issue_id']=str(uuid.uuid4())
            elif kind=='wrong-author':data['comments'][iid][-1]['author_id']=str(uuid.uuid4())
            else:data['comments'][iid][-1]['content']+='\nChanged published bytes'
            self.f.fake.save(data);self.assertEqual(self.entry('resume')['state'],'RECONCILIATION_REQUIRED',kind)
            self.assertEqual(self.f.fake.read()['effects'],counts)
        self.f.fake.save(baseline);self.assertEqual(self.entry('resume'),ready)
    def test_captured_handoff_current_run_inventory_and_active_successor(self):
        ready=self.ready();baseline=self.f.fake.read();iid=ready['identities']['issue_id'];counts=baseline['effects'].copy()
        for kind in ('missing','foreign','duplicate','unknown','active','old-failure'):
            data=copy.deepcopy(baseline);runs=data['runs'][iid]
            if kind=='missing':data['runs'][iid]=[]
            elif kind=='foreign':runs[0]['runtime_id']=str(uuid.uuid4())
            elif kind=='duplicate':runs.append(copy.deepcopy(runs[0]))
            elif kind=='unknown':runs[0]['status']='unrecognized'
            else:runs.append({**runs[0],'id':str(uuid.uuid4()),'status':'waiting_local_directory' if kind=='active' else 'failed'})
            self.f.fake.save(data);result=self.entry('resume')
            self.assertEqual(result['state'],'RUNNING' if kind=='active' else 'READY_FOR_HUMAN_REVIEW' if kind=='old-failure' else 'RECONCILIATION_REQUIRED',kind)
            self.assertEqual(self.f.fake.read()['effects'],counts)
        self.f.fake.save(baseline);self.assertEqual(self.entry('resume'),ready)
    def test_current_eligibility_rejects_run_inventory_drift(self):
        from native_fixture import NativeCLI
        self.ready();counts=self.f.fake.read()['effects'].copy();call=NativeCLI.call;reads=[]
        def drift(transport,args):
            value=call(transport,args)
            if args[:2]==['issue','runs'] and self.a.current_step=='supervise':
                reads.append(True)
                if len(reads)==2:
                    rows,err=value;rows=copy.deepcopy(rows);rows[0]['status']='running';return rows,err
            return value
        with patch.object(NativeCLI,'call',drift):self.assertEqual(self.entry('resume')['state'],'RECONCILIATION_REQUIRED')
        self.assertEqual(len(reads),2);self.assertEqual(self.f.fake.read()['effects'],counts)
    def test_publication_only_backlog_is_nonrunning_and_drift_is_not_authority(self):
        self.e['actions']=['publish'];self.e['submission_id']=str(uuid.uuid4());result=self.begin()
        self.assertEqual(result['state'],'PUBLISHED_BACKLOG');counts=self.f.fake.read()['effects'].copy()
        self.assertEqual(counts['execute'],self.before['execute']);self.assertEqual(self.entry('resume'),result)
        self.remote(status='in_progress');self.assertEqual(self.entry('resume')['state'],'RECONCILIATION_REQUIRED');self.assertEqual(self.f.fake.read()['effects'],counts)


class CancellationTail(SupervisionRepair):
    def cut(self):
        self.begin();src=source(self.o,'aios-cancel')
        with patch.object(self.a,'operation',side_effect=InterruptedError('After durable withdrawal')),self.assertRaises(InterruptedError):self.a.cancel(self.e['submission_id'],src)
        return src
    def fresh(self):
        a=self.a;self.a=C.Coordinator(a.config,a.c.root,open_runtime=a.opened,submit=a.send,client=a.client,test=True)
    def test_original_cut_fresh_cancel_and_resume_then_late_handoff_no_effect(self):
        src=self.cut();counts=self.f.fake.read()['effects'].copy();posts=len(self.posts);intent=self.c.tree.read(self.c.base(self.e['submission_id'])+'/cancel.json');self.fresh()
        self.assertEqual(self.entry('resume')['state'],'CANCELLED');self.assertEqual(self.a.cancel(self.e['submission_id'],src)['state'],'CANCELLED')
        with self.a.runtime() as (d,w):self.assertEqual(len(C.rows(d,'CHAT_CANCEL_REQUESTED',self.e['submission_id'])),1)
        self.remote(status='in_review',handoff=True);late=self.entry('resume');self.assertEqual(late['state'],'LATE_AFTER_CANCEL');self.assertEqual(self.entry('resume'),late)
        self.assertEqual(self.c.tree.read(self.c.base(self.e['submission_id'])+'/cancel.json'),intent);self.assertEqual(counts,self.f.fake.read()['effects']);self.assertEqual(posts,len(self.posts))
        with self.assertRaisesRegex(Rejected,'Terminal|cancellation'):self.a.resume_control(self.e,source(self.o,'aios-resume'))
    def test_cancel_intent_and_operation_projection_neighbor_cuts_reenter(self):
        self.begin();src=source(self.o,'aios-cancel');base=self.c.base(self.e['submission_id']);original=self.a.c.write
        for relative in (base+'/cancel.json',base+'/operations/chat-control.json'):
            hit=[]
            def cut(rel,value):
                if rel==relative and not hit:hit.append(True);raise InterruptedError('Before exact projection')
                return original(rel,value)
            with patch.object(self.a.c,'write',side_effect=cut),self.assertRaises(InterruptedError):self.a.cancel(self.e['submission_id'],src)
            self.assertEqual(hit,[True])
        counts=self.f.fake.read()['effects'].copy();posts=len(self.posts);value=self.a.cancel(self.e['submission_id'],src)
        self.assertEqual(value['state'],'CANCELLED');self.assertEqual(value,self.entry('resume'));self.assertEqual(posts,len(self.posts));self.assertEqual(counts,self.f.fake.read()['effects'])
    def test_missing_or_conflicting_saved_authority_cannot_reconstruct(self):
        self.cut();base=self.c.base(self.e['submission_id']);counts=self.f.fake.read()['effects'].copy();posts=len(self.posts)
        paths=[base+'/cancel.json',base+'/cancel-source.json',base+'/source-decision.json']
        for rel in paths:
            p=self.c.tree.path(rel);raw=p.read_bytes();p.write_bytes(b'{}\n')
            try:
                with self.assertRaises(Rejected):self.a.inspect_cancel(self.e)
            finally:p.write_bytes(raw)
        ref=self.c.read(base+'/cancel.json')['decision'];row=self.f.reader.rows[ref['comment_id']];old=row['author_type'];row['author_type']='agent'
        try:
            with self.assertRaises(Rejected):self.a.inspect_cancel(self.e)
        finally:row['author_type']=old
        self.assertFalse(self.c.tree.path(base+'/operations/chat-control.json').exists());self.assertEqual(posts,len(self.posts));self.assertEqual(counts,self.f.fake.read()['effects']);self.assertEqual(self.entry('resume')['state'],'CANCELLED')
    def test_recovered_cancel_uses_authenticated_nonzero_sequence(self):
        self.begin();self.a.resume_control(self.e,source(self.o,'aios-resume'));src=source(self.o,'aios-cancel')
        with patch.object(self.a,'operation',side_effect=InterruptedError('Before projection')),self.assertRaises(InterruptedError):self.a.cancel(self.e['submission_id'],src)
        posts=len(self.posts);self.fresh();self.assertEqual(self.entry('resume')['state'],'CANCELLED')
        with self.a.runtime() as (d,w):
            history=C.rows(d,'CHAT_CONTROL',self.e['submission_id']);self.assertEqual([x['sequence'] for x in history],[1,2]);self.assertEqual(history[-1]['state'],'CANCELLED')
        self.assertEqual(len(self.posts),posts)
    def test_cancel_native_committed_but_result_lost_replays_one_control(self):
        self.begin();src=source(self.o,'aios-cancel');send=self.a.send;hit=[]
        def lost(path,verb,*args,**kw):
            value=send(path,verb,*args,**kw)
            if verb=='chat-control' and not hit:hit.append(True);raise TimeoutError('Control committed; caller response lost')
            return value
        with patch.object(self.a,'send',side_effect=lost),self.assertRaises(TimeoutError):self.a.cancel(self.e['submission_id'],src)
        counts=self.f.fake.read()['effects'].copy();posts=len(self.posts);self.fresh();self.assertEqual(self.entry('resume')['state'],'CANCELLED')
        with self.a.runtime() as (d,w):self.assertEqual(len(C.rows(d,'CHAT_CANCEL_REQUESTED',self.e['submission_id'])),1)
        self.assertEqual(counts,self.f.fake.read()['effects']);self.assertEqual(posts,len(self.posts))
    def test_unknown_business_effect_stays_unknown_after_cancellation(self):
        from native_fixture import NativeCLI
        actual=NativeCLI.call;self.adapter()
        def lost(transport,args):
            value=actual(transport,args)
            if args[:2]==['issue','create']:raise TimeoutError('Synthetic response lost')
            return value
        with patch.object(NativeCLI,'call',lost):self.assertEqual(self.entry('submit',envelope=self.e)['state'],'OUTCOME_UNKNOWN')
        counts=self.f.fake.read()['effects'].copy();src=source(self.o,'aios-cancel')
        with self.assertRaisesRegex(Rejected,'retains unresolved effects'):self.a.cancel(self.e['submission_id'],src)
        self.fresh();self.assertEqual(self.entry('resume')['state'],'CANCELLED')
        with self.a.runtime() as (d,w):self.assertEqual(d.store.effect(self.e['request_id']+':create')['disposition'],'OUTCOME_UNKNOWN')
        self.assertEqual(counts,self.f.fake.read()['effects'])


    def prepare_unknown_request(self):
        from native_fixture import NativeCLI
        actual = NativeCLI.call
        self.adapter()
        def interrupted(transport, args):
            value = actual(transport, args)
            if args[:2] == ['issue', 'create']:
                raise TimeoutError('Synthetic create response was lost')
            return value
        with patch.object(NativeCLI, 'call', interrupted):
            self.assertEqual(self.entry('submit', envelope=self.e)['state'], 'OUTCOME_UNKNOWN')

    def prepare_unknown_withdrawal(self, *, prior_resume=False, before_projection=False):
        self.prepare_unknown_request()
        if prior_resume:
            with self.assertRaisesRegex(Rejected, 'retains unresolved effects'):
                self.a.resume_control(self.e, source(self.o, 'aios-resume'))
        if before_projection:
            with patch.object(self.a, 'operation', side_effect=InterruptedError('Before projection')):
                with self.assertRaises(InterruptedError):
                    self.a.cancel(self.e['submission_id'], source(self.o, 'aios-cancel'))
        else:
            with self.assertRaisesRegex(Rejected, 'retains unresolved effects'):
                self.a.cancel(self.e['submission_id'], source(self.o, 'aios-cancel'))
        self.fresh()

    def held_state(self):
        with self.a.runtime() as (domain, _):
            sql = [list(map(tuple, domain.store.db.execute('SELECT * FROM ' + table + ' ORDER BY rowid')))
                   for table in ('events', 'effects', 'requests')]
            from bridge.mac_local.desktop_decisions import operation_tree
            inputs, prefix = operation_tree(domain)
            roots = (domain.tree.root / 'submissions', self.c.tree.path(self.c.base(self.e['submission_id'])),
                     inputs.path(prefix.rstrip('/')) if prefix else inputs.root)
            files = [{str(p.relative_to(root)): C.sha(p.read_bytes()) for p in root.rglob('*') if p.is_file()}
                     for root in roots]
            locks = [(p.stat().st_dev, p.stat().st_ino, C.sha(p.read_bytes()))
                     for p in (self.c.tree.path(C.LOCK), domain.tree.path('fault-control.lock'))]
        return sql, files, locks, self.f.fake.read(), list(self.posts), list(self.f.boundary.calls)

    def test_withdrawal_readback_preserves_business_and_lifecycle_holds(self):
        self.prepare_unknown_withdrawal()
        before = self.held_state()
        sid = self.e['submission_id']
        def forbidden(*args, **kwargs):
            self.fail('Readback attempted to execute or materialize an operation')
        with patch.object(self.a, 'send', forbidden), patch.object(self.a, 'operation', forbidden), patch.object(self.a, 'execute', forbidden):
            result = self.entry('resume')
            self.assertEqual(result, self.entry('resume'))
        self.assertEqual(result['state'], 'CANCELLED')
        self.assertEqual(result['remote_stop'], 'NOT_REQUESTED_OR_PROVEN')
        self.assertEqual(result['lifecycle'], 'HELD_FOR_RECONCILIATION')
        self.assertEqual(result['service_restoration'], 'UNCONFIRMED')
        self.assertEqual(result['unresolved_effects'], [{'key': self.e['request_id'] + ':create', 'disposition': 'OUTCOME_UNKNOWN'}])
        self.assertEqual(self.held_state(), before)
        with self.a.runtime() as (domain, _):
            self.assertEqual(len(C.rows(domain, 'CHAT_CANCEL_REQUESTED', sid)), 1)

    def test_withdrawal_rejects_missing_or_contradictory_records_before_send(self):
        self.prepare_unknown_withdrawal()
        actual = C.rows
        sid = self.e['submission_id']
        with self.a.runtime() as (d, _):
            terminal = actual(d, 'CHAT_CANCEL_REQUESTED', sid)[0]
            root = d.tree.root / 'submissions' / terminal['operation_id']
        before = self.held_state()
        cases = [('CHAT_OPERATION_INPUT', []), ('NATIVE_COMMAND', []), ('NATIVE_RESULT', [{'sha256': '0' * 64}]),
                 ('CHAT_CANCEL_REQUESTED', []), ('CHAT_CONTROL', [dict(terminal, sequence=True)]),
                 ('CHAT_CONTROL', [terminal, terminal]), ('CHAT_EFFECT_SCOPE', [{'submission_id': str(uuid.uuid4())}])]
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected submission')):
            for kind, replacement in cases:
                def changed(domain, name, key):
                    return replacement if name == kind else actual(domain, name, key)
                with self.subTest(kind=kind), patch.object(C, 'rows', changed), self.assertRaises(Rejected):
                    self.a.inspect_cancel(self.e)
            self.assertEqual(self.held_state(), before)
            intent = root / 'intent.json'
            original = intent.read_bytes()
            value = json.loads(original)
            try:
                for changed in (dict(value, config_sha256='0' * 64), dict(value, was_running=1)):
                    intent.write_bytes(C.encode(changed))
                    with self.assertRaises(Rejected):
                        self.a.inspect_cancel(self.e)
                intent.write_bytes(C.encode(dict(value, was_running=True)))
                self.assertEqual(self.a.inspect_cancel(self.e)['service_restoration'], 'UNCONFIRMED')
            finally:
                intent.write_bytes(original)
            (root / 'operation-result.json').write_bytes(b'{}\n')
            with self.assertRaisesRegex(Rejected, 'Incomplete cancellation lifecycle'):
                self.a.inspect_cancel(self.e)


    def test_withdrawal_inspection_requires_existing_lock_files(self):
        self.prepare_unknown_withdrawal()
        before = self.held_state()
        with self.a.runtime() as (domain, _):
            locks = (self.c.tree.path(C.LOCK), domain.tree.path('fault-control.lock'))
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected submission')):
            for lock in locks:
                with self.subTest(lock=lock.name):
                    backup = lock.with_suffix('.saved-lock')
                    lock.rename(backup)
                    try:
                        with self.assertRaisesRegex(Rejected, 'existing lock'):
                            self.a.inspect_cancel(self.e)
                        self.assertFalse(lock.exists())
                    finally:
                        backup.rename(lock)
        self.assertEqual(self.held_state(), before)

    def test_withdrawal_partial_disk_or_database_tail_rejects_before_materialization(self):
        self.prepare_unknown_withdrawal()
        before = self.held_state()
        sid = self.e['submission_id']
        actual = C.rows
        with self.a.runtime() as (domain, _):
            key = actual(domain, 'CHAT_CANCEL_REQUESTED', sid)[0]['operation_id']
            directory = domain.tree.path('submissions/' + key)
        forbid = AssertionError('Partial evidence reached the writable path')
        with patch.object(self.a, 'operation', side_effect=forbid), patch.object(self.a, 'send', side_effect=forbid):
            receipt = directory / 'result.json'
            receipt.write_bytes(b'{}\n')
            try:
                with self.assertRaisesRegex(Rejected, 'Incomplete cancellation'):
                    self.a.inspect_cancel(self.e)
            finally:
                receipt.unlink()
            backup = directory.with_suffix('.saved')
            directory.rename(backup)
            tail_kinds = {'CHAT_CANCEL_REQUESTED', 'CHAT_CONTROL', 'NATIVE_COMMAND', 'NATIVE_RESULT', 'CHAT_OPERATION_INPUT'}
            try:
                for retained in ('CHAT_CONTROL', 'NATIVE_RESULT'):
                    def partial(domain, kind, subject):
                        if subject in (key, sid) and kind in tail_kinds and kind != retained:
                            return []
                        return actual(domain, kind, subject)
                    with self.subTest(retained=retained), patch.object(C, 'rows', partial):
                        with self.assertRaisesRegex(Rejected, 'lacks its lifecycle intent'):
                            self.a.inspect_cancel(self.e)
            finally:
                backup.rename(directory)
        self.assertEqual(self.held_state(), before)

    def test_withdrawal_authenticates_prior_resume_sequence(self):
        self.prepare_unknown_withdrawal(prior_resume=True)
        before = self.held_state()
        sid = self.e['submission_id']
        actual = C.rows
        result = self.a.inspect_cancel(self.e)
        self.assertEqual((result['state'], result['sequence']), ('CANCELLED', 2))
        with self.a.runtime() as (domain, _):
            prior, terminal = actual(domain, 'CHAT_CONTROL', sid)
        for field, value in (('state', 'CANCELLED'), ('sequence', True),
                             ('envelope_sha256', '0' * 64), ('operation_id', terminal['operation_id']),
                             ('decision', terminal['decision'])):
            changed = dict(prior, **{field: value})
            def inconsistent(domain, kind, subject):
                if subject == sid and kind == 'CHAT_CONTROL':
                    return [changed, terminal]
                if subject == sid and kind == 'CHAT_RESUMED':
                    return [changed]
                return actual(domain, kind, subject)
            with self.subTest(field=field), patch.object(C, 'rows', inconsistent), self.assertRaises(Rejected):
                self.a.inspect_cancel(self.e)
        self.assertEqual(self.held_state(), before)


    def test_unstarted_withdrawal_requires_authenticated_prior_history_before_first_send(self):
        self.prepare_unknown_withdrawal(prior_resume=True, before_projection=True)
        sid = self.e['submission_id']
        before = self.held_state()
        actual = C.rows
        with self.a.runtime() as (domain, _):
            prior, = actual(domain, 'CHAT_CONTROL', sid)
        for control, resumed in (([], []), ([prior], []), ([prior, prior], [prior, prior]),
                                 ([dict(prior, state='CANCELLED')], [dict(prior, state='CANCELLED')])):
            def inconsistent(domain, kind, subject):
                if subject == sid and kind == 'CHAT_CONTROL':
                    return control
                if subject == sid and kind == 'CHAT_RESUMED':
                    return resumed
                return actual(domain, kind, subject)
            with self.subTest(history=control), patch.object(C, 'rows', inconsistent):
                with patch.object(self.a, 'operation', side_effect=AssertionError('Premature materialization')):
                    with self.assertRaisesRegex(Rejected, 'Prior control'):
                        self.a.inspect_cancel(self.e)
        self.assertEqual(self.held_state(), before)
        effects = self.f.fake.read()['effects'].copy()
        with self.assertRaisesRegex(Rejected, 'retains unresolved effects'):
            self.a.inspect_cancel(self.e)
        self.fresh()
        result = self.entry('resume')
        self.assertEqual((result['state'], result['sequence']), ('CANCELLED', 2))
        self.assertEqual(result['lifecycle'], 'HELD_FOR_RECONCILIATION')
        self.assertEqual(self.f.fake.read()['effects'], effects)
        with self.a.runtime() as (domain, _):
            self.assertEqual(len(actual(domain, 'CHAT_CANCEL_REQUESTED', sid)), 1)

    def test_initial_withdrawal_rejects_orphaned_control_before_member_confirmation(self):
        self.prepare_unknown_request()
        sid = self.e['submission_id']
        before = self.held_state()
        actual = C.rows
        def incomplete(domain, kind, subject):
            if subject == sid and kind == 'CHAT_RESUMED':
                return [{'state': 'RESUMED_CHECKPOINT'}]
            return actual(domain, kind, subject)
        with patch.object(C, 'rows', incomplete), self.assertRaisesRegex(Rejected, 'Prior control'):
            self.a.cancel(sid, source(self.o, 'aios-cancel'))
        self.assertFalse(self.c.tree.path(self.c.base(sid) + '/cancel.json').exists())
        self.assertEqual(self.held_state(), before)

    def test_explicit_saved_resume_after_withdrawal_never_executes(self):
        self.prepare_unknown_withdrawal(prior_resume=True)
        before = self.held_state()
        sid = self.e['submission_id']
        with patch.object(self.a, 'execute', side_effect=AssertionError('Terminal resume executed')):
            with self.assertRaisesRegex(Rejected, 'Terminal cancellation'):
                self.a.resume(sid, self.o, source(self.o, 'aios-resume'))
        self.assertEqual(self.held_state(), before)


class OperationIdentity(SupervisionRepair):
    def snapshot(self):
        d=self.f.domain
        return {'events':[tuple(r) for r in d.store.db.execute('SELECT * FROM events ORDER BY seq')],
                'blobs':{str(p.relative_to(d.tree.root)):C.sha(p.read_bytes()) for p in (d.tree.root/'artifacts').rglob('*') if p.is_file()},'effects':self.f.fake.read()['effects']}
    def test_original_cancel_collision_rejects_before_any_native_write(self):
        self.prepare();first=execute_operation(self.f.domain,self.f.workflow,self.op);op=self.cancel();op['operation_id']=self.op['operation_id'];before=self.snapshot()
        for entry in (lambda:C.bind_operation(self.f.domain,op),lambda:execute_operation(self.f.domain,self.f.workflow,op)):
            with self.assertRaisesRegex(Rejected,'Operation ID reused'):entry()
            self.assertEqual(before,self.snapshot())
        self.assertFalse(C.rows(self.f.domain,'CHAT_CANCEL_REQUESTED',self.e['submission_id']))
    def test_shared_binding_paths_conflict_without_blobs_or_events(self):
        self.prepare();execute_operation(self.f.domain,self.f.workflow,self.op);d=self.f.domain
        alternatives=[{**self.op,'request_id':str(uuid.uuid4())}]
        for verb,extra in [('capture',{'request_id':self.e['request_id']}),('bind-execution',{'request_id':self.e['request_id'],'decision':self.op['decision']}),('execute',{'request_id':self.e['request_id'],'approval_sha256':'a'*64}),('register-project',{'registration':{},'decision':self.op['decision']})]:
            op={k:v for k,v in self.op.items() if k in ('schema_version','operation_id','chat_binding')};op.update(operation=verb,**extra);op['chat_binding']={**op['chat_binding'],'step':verb};alternatives.append(op)
        before=self.snapshot()
        for op in alternatives:
            for entry in (lambda:C.bind_operation(d,op),lambda:execute_operation(d,self.f.workflow,op)):
                with self.assertRaisesRegex(Rejected,'Operation ID reused'):entry()
                self.assertEqual(before,self.snapshot())
    def test_interrupted_binding_reserves_exact_input_and_healthy_replay(self):
        self.prepare();d=self.f.domain;event=d.store.event;hit=[]
        def cut(kind,*args):
            if kind=='CHAT_SUBMISSION_BOUND' and not hit:hit.append(True);raise InterruptedError('After exact input reservation')
            return event(kind,*args)
        with patch.object(d.store,'event',side_effect=cut),self.assertRaises(InterruptedError):execute_operation(d,self.f.workflow,self.op)
        self.assertFalse(C.rows(d,'NATIVE_COMMAND',self.op['operation_id']));self.assertEqual(len(C.rows(d,'CHAT_OPERATION_INPUT',self.op['operation_id'])),1)
        wrong={**self.op,'request_id':str(uuid.uuid4())};before=self.snapshot()
        with self.assertRaisesRegex(Rejected,'Operation ID reused'):execute_operation(d,self.f.workflow,wrong)
        self.assertEqual(before,self.snapshot());value=execute_operation(d,self.f.workflow,self.op);self.assertEqual(value,execute_operation(d,self.f.workflow,self.op));self.assertEqual(self.f.fake.read()['effects']['create']-self.before['create'],1)
    def test_control_commit_before_command_cut_is_exactly_recoverable(self):
        self.prepare();C.bind_operation(self.f.domain,self.op);op=self.cancel();d=self.f.domain;event=d.store.event
        def cut(kind,*args):
            if kind=='NATIVE_COMMAND':raise InterruptedError('Before command after control commit')
            return event(kind,*args)
        with patch.object(d.store,'event',side_effect=cut),self.assertRaises(InterruptedError):execute_operation(d,self.f.workflow,op)
        self.assertEqual(len(C.rows(d,'CHAT_CANCEL_REQUESTED',self.e['submission_id'])),1);before=self.snapshot();wrong=copy.deepcopy(op);wrong['action']='resume'
        with self.assertRaisesRegex(Rejected,'Operation ID reused'):execute_operation(d,self.f.workflow,wrong)
        self.assertEqual(before,self.snapshot());value=execute_operation(d,self.f.workflow,op);self.assertEqual(value['state'],'CANCELLED');self.assertEqual(value,execute_operation(d,self.f.workflow,op));self.assertEqual(len(C.rows(d,'CHAT_CANCEL_REQUESTED',self.e['submission_id'])),1)


def load_tests(loader,tests,pattern):
    return unittest.TestSuite(cls(name) for cls in (CurrentReturn,CancellationTail,OperationIdentity) for name in sorted(cls.__dict__) if name.startswith('test_'))
