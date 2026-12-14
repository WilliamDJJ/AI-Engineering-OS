"""Installed supervision/public-boundary regressions, isolated native dependencies.

Whole real C.main/native/controller/provider paths, synthetic remote run snapshots,
member/config/entry attestation as inherited from the existing native fixture.
No real dispatch, host connection, callback, credential or service is exercised.
"""
import contextlib,copy,io,json,unittest,uuid
from unittest.mock import patch
from test_conversation_repair import SupervisionRepair
from test_conversation_entries import InstalledChat
from bridge.mac_local import conversation as C
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

class ScopedSupervision(SupervisionRepair):
    def test_resume_reconciles_unsubmitted_input_then_reads_committed_preparation(self):
        self.adapter()
        sender = self.a.send
        submissions = []
        interrupt_next = True
        before = self.f.fake.read()['effects']

        def stop_once(path, verb, relative, **kwargs):
            nonlocal interrupt_next
            submissions.append((verb, relative, kwargs['expected_input_sha256']))
            if interrupt_next:
                interrupt_next = False
                raise InterruptedError('Stopped before first native command')
            return sender(path, verb, relative, **kwargs)

        self.a.send = stop_once
        stopped = self.entry('submit', envelope=self.e)
        self.assertEqual(stopped['state'], 'RECONCILIATION_REQUIRED')
        self.assertEqual(self.f.fake.read()['effects'], before)
        self.assertEqual(submissions[0][0], 'publish')
        self.assertEqual(self.entry('resume')['state'], 'REPAIR_REQUIRED')
        self.assertEqual(submissions[1], submissions[0])
        committed = self.snapshot()
        self.assertEqual({k: committed[0]['effects'][k] - before[k] for k in before},
                         {'create': 1, 'assign': 1, 'execute': 1})
        submissions.clear()
        self.assertEqual(self.entry('resume')['state'], 'REPAIR_REQUIRED')
        self.assertEqual([verb for verb, _, _ in submissions], ['execute', 'capture'])
        self.unchanged(committed)

    def test_saved_step_content_disagreement_stops_before_further_submission(self):
        self.begin()
        before = self.snapshot()
        path = self.c.base(self.e['submission_id']) + '/operations/publish.json'
        saved = self.c.read(path)
        saved['input_sha256'] = '0' * 64
        self.c.tree.write(path, encode(saved), replace=True)
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected native submission')):
            result = self.entry('resume')
        self.assertEqual(result['state'], 'RECONCILIATION_REQUIRED')
        self.assertEqual(result['details']['failed_step'], 'publish')
        after = self.snapshot()
        self.assertEqual(after[0]['effects'], before[0]['effects'])
        self.assertEqual(after[2], before[2])
        self.assertEqual(after[4], before[4])

    def test_native_publication_commit_without_lifecycle_receipt_holds_same_id(self):
        from bridge.mac_local.domain import OwnedTree
        self.e['actions'] = ['publish']
        self.e['submission_id'] = str(uuid.uuid4())
        before = self.f.fake.read()['effects'].copy()
        write = OwnedTree.write

        def interrupt(tree, relative, data, **kwargs):
            if relative.startswith('submissions/') and relative.endswith('/operation-result.json'):
                raise OSError('Interrupted after native commit')
            return write(tree, relative, data, **kwargs)

        with patch.object(OwnedTree, 'write', interrupt):
            self.assertEqual(self.begin()['state'], 'RECONCILIATION_REQUIRED')
        saved = self.c.read(self.c.base(self.e['submission_id']) + '/operations/publish.json')
        key = saved['operation']['operation_id']
        tail = self.f.layout.domain_root / 'submissions' / key
        self.assertTrue((tail / 'intent.json').is_file())
        self.assertFalse((tail / 'result.json').exists())
        with self.a.runtime() as (domain, _):
            self.assertEqual(len(C.rows(domain, 'NATIVE_RESULT', key)), 1)
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected resubmission')):
            held = self.entry('resume')
        self.assertEqual(held['state'], 'RECONCILIATION_REQUIRED')
        self.assertEqual(held['details']['context']['operation_id'], key)
        after = self.f.fake.read()['effects']
        self.assertEqual({k: after[k] - before[k] for k in before}, {'create': 1, 'assign': 1, 'execute': 0})
        self.assertFalse((tail / 'result.json').exists())

    def test_completed_lifecycle_repairs_missing_chat_result_without_resubmission(self):
        self.e['actions'] = ['publish']
        self.e['submission_id'] = str(uuid.uuid4())
        before = self.f.fake.read()['effects'].copy()
        self.adapter()
        journal = self.a.c.journal

        def interrupt(sid, kind, data):
            if kind == 'NATIVE_RESULT':
                raise OSError('Interrupted before conversation projection')
            return journal(sid, kind, data)

        with patch.object(self.a.c, 'journal', interrupt):
            self.assertEqual(self.entry('submit', envelope=self.e)['state'], 'RECONCILIATION_REQUIRED')
        sid = self.e['submission_id']
        saved = self.c.read(self.c.base(sid) + '/operations/publish.json')
        key = saved['operation']['operation_id']
        self.assertTrue((self.f.layout.domain_root / 'submissions' / key / 'result.json').is_file())
        self.assertFalse(any(v['kind'] == 'NATIVE_RESULT' for v in self.c.events(sid)))
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected resubmission')):
            first = self.entry('resume')
            self.assertEqual(first, self.entry('resume'))
        self.assertEqual(first['state'], 'PUBLISHED_BACKLOG')
        self.assertEqual(first['identities']['issue_id'], first['details']['issue_id'])
        receipts = [v['data'] for v in self.c.events(sid) if v['kind'] == 'NATIVE_RESULT']
        self.assertEqual([r['operation_id'] for r in receipts], [key])
        after = self.f.fake.read()['effects']
        self.assertEqual({k: after[k] - before[k] for k in before}, {'create': 1, 'assign': 1, 'execute': 0})

    def test_final_receipt_requires_observation_digest_and_restoration_intent(self):
        self.e['actions'] = ['publish']
        self.e['submission_id'] = str(uuid.uuid4())
        self.assertEqual(self.begin()['state'], 'PUBLISHED_BACKLOG')
        sid = self.e['submission_id']
        saved = self.c.read(self.c.base(sid) + '/operations/publish.json')
        key = saved['operation']['operation_id']
        tail = self.f.layout.domain_root / 'submissions' / key
        final = tail / 'result.json'
        original = final.read_bytes()
        original_effects = self.f.fake.read()['effects']
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected resubmission')):
            for new_value in ({'operation_result_sha256': '0' * 64}, {'resumed': True}, None):
                with self.subTest(change=list(new_value) if new_value else 'missing final'):
                    if new_value is None:
                        final.unlink()
                    else:
                        final.write_bytes(encode({**json.loads(original), **new_value}))
                    try:
                        held = self.entry('resume')
                        self.assertEqual(held['state'], 'RECONCILIATION_REQUIRED')
                        self.assertEqual(held['details']['context']['operation_id'], key)
                    finally:
                        final.write_bytes(original)
            self.assertEqual(self.entry('resume')['state'], 'PUBLISHED_BACKLOG')
        self.assertEqual(self.f.fake.read()['effects'], original_effects)

    def test_native_same_id_reentry_with_later_observation_time_preserves_chat_return(self):
        self.e['actions'] = ['publish']
        self.e['submission_id'] = str(uuid.uuid4())
        original = self.begin()
        self.assertEqual(original['state'], 'PUBLISHED_BACKLOG')
        sid = self.e['submission_id']
        saved = self.c.read(self.c.base(sid) + '/operations/publish.json')
        key = saved['operation']['operation_id']
        originals = [v['data'] for v in self.c.events(sid) if v['kind'] == 'NATIVE_RESULT']
        self.assertEqual(len(originals), 1)
        before = self.f.fake.read()['effects']
        repeated = self.a.send(self.a.config, 'publish', saved['input_relative'], submit_mode=True,
                               expected_input_sha256=saved['input_sha256'],
                               expected_config_sha256=self.e['admission_sha256'],
                               expected_project_root=self.e['target']['root'])
        self.assertEqual(repeated['operation_id'], key)
        self.assertEqual(repeated['result'], originals[0]['result'])
        self.assertNotEqual(repeated['at'], originals[0]['at'])
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected native submission')):
            self.assertEqual(self.entry('resume'), original)
            self.assertEqual(self.entry('resume'), original)
        self.assertEqual([v['data'] for v in self.c.events(sid) if v['kind'] == 'NATIVE_RESULT'], originals)
        self.assertEqual(self.f.fake.read()['effects'], before)

    def test_reconstructed_response_needs_verified_lineage_and_restores_observation(self):
        # The exact authority-read seam returns a synthetic terminal digest.
        # All submission, store, observation and chat-replay code is installed.
        from bridge.mac_local import maintenance_recovery as recovery
        self.e['actions'] = ['publish']
        self.e['submission_id'] = str(uuid.uuid4())
        original = self.begin()
        self.assertEqual(original['state'], 'PUBLISHED_BACKLOG')
        sid = self.e['submission_id']
        saved = self.c.read(self.c.base(sid) + '/operations/publish.json')
        key = saved['operation']['operation_id']
        tail = self.f.layout.domain_root / 'submissions' / key
        intent = tail / 'intent.json'
        final = tail / 'result.json'
        raw = (tail / 'operation-result.json').read_bytes()
        observation = tail / 'observations' / (C.sha(raw) + '.json')
        expected = C.digest({'fixture': 'completed terminal proof'})
        intent.write_bytes(encode({**json.loads(intent.read_bytes()), 'recovery_origin': expected}))
        original_effects = self.f.fake.read()['effects']
        observation.unlink()
        final.unlink()
        with patch.object(recovery, 'reject_ordinary', return_value=expected) as verified:
            response = self.a.send(self.a.config, 'publish', saved['input_relative'], submit_mode=True,
                                   expected_input_sha256=saved['input_sha256'],
                                   expected_config_sha256=self.e['admission_sha256'],
                                   expected_project_root=self.e['target']['root'])
            self.assertTrue(response['reconstructed'])
            self.assertEqual(observation.read_bytes(), raw)
            with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected native submission')):
                self.assertEqual(self.entry('resume'), original)
            self.assertTrue(any(c.kwargs.get('submission_key') == key for c in verified.call_args_list))
        # Ordinary admission on this genuine fixture has no terminal proof.
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected native submission')):
            self.assertEqual(self.entry('resume')['state'], 'RECONCILIATION_REQUIRED')
            with patch.object(recovery, 'reject_ordinary', return_value='f' * 64):
                self.assertEqual(self.entry('resume')['state'], 'RECONCILIATION_REQUIRED')
        self.assertEqual(self.f.fake.read()['effects'], original_effects)

    def test_missing_terminal_proof_does_not_authorize_a_reconstructed_projection(self):
        self.e['actions'] = ['publish']
        self.e['submission_id'] = str(uuid.uuid4())
        self.assertEqual(self.begin()['state'], 'PUBLISHED_BACKLOG')
        sid = self.e['submission_id']
        saved = self.c.read(self.c.base(sid) + '/operations/publish.json')
        tail = self.f.layout.domain_root / 'submissions' / saved['operation']['operation_id']
        for name, updates in [('intent.json', {'recovery_origin': '1' * 64}), ('result.json', {'reconstructed': True})]:
            p = tail / name
            p.write_bytes(encode({**json.loads(p.read_bytes()), **updates}))
        before = self.f.fake.read()['effects']
        with patch.object(self.a, 'send', side_effect=AssertionError('Unexpected native submission')):
            self.assertEqual(self.entry('resume')['state'], 'RECONCILIATION_REQUIRED')
        self.assertEqual(self.f.fake.read()['effects'], before)

    def test_admission_change_during_source_read_stops_before_preparation(self):
        self.e['actions'] = ['publish']
        self.e['submission_id'] = str(uuid.uuid4())
        self.assertEqual(self.begin()['state'], 'PUBLISHED_BACKLOG')
        sid = self.e['submission_id']
        ref = self.c.read(self.c.base(sid) + '/source-decision.json')
        original = self.f.path.read_bytes()
        effects = self.f.fake.read()['effects']
        reader = self.f.reader.comment
        changed = []
        def change_config(reference):
            returned = reader(reference)
            if reference == ref and not changed:
                self.f.path.write_bytes(encode({**json.loads(original), 'source_sha256': '0' * 64}))
                changed.append(True)
            return returned
        try:
            with patch.object(self.f.reader, 'comment', side_effect=change_config), patch.object(
                    self.a, 'send', side_effect=AssertionError('Unexpected submission')):
                with self.assertRaises(C.Rejected):
                    self.a.resume(sid, self.o)
        finally:
            self.f.path.write_bytes(original)
        self.assertEqual(changed, [True])
        self.assertEqual(self.f.fake.read()['effects'], effects)

    def test_recovered_observation_reads_the_current_captured_handoff(self):
        from bridge.mac_local import lifecycle, maintenance_recovery as recovery
        from native_fixture import NativeCLI
        self.assertEqual(self.begin()['state'], 'REPAIR_REQUIRED')
        sid = self.e['submission_id']
        saved = self.c.read(self.c.base(sid) + '/operations/capture.json')
        key = saved['operation']['operation_id']
        prefix = self.f.layout.domain_root / 'submissions' / key
        originals = {p.relative_to(prefix): p.read_bytes() for p in prefix.rglob('*.json')}
        self.assertFalse(json.loads(originals[next(k for k in originals if k.as_posix() == 'operation-result.json')])['captured'])
        before = self.f.fake.read()['effects']
        proof = C.digest({'fixture': 'verified terminal read seam'})
        self.remote(status='in_review', handoff=True)
        with patch.object(recovery, 'reject_ordinary', return_value=proof):
            waiting = self.entry('resume')
        self.assertEqual(waiting['state'], 'RECONCILIATION_REQUIRED')
        diagnostic = self.c.read(self.c.base(sid) + '/diagnostics/' + waiting['details']['diagnostic_sha256'] + '.json')
        self.assertIn('eligible handoff', diagnostic['error'].lower())

        # Project it using the original isolated Runner unit and its writer.
        # The test does not activate a system service or grant recovery authority.
        d, runner = lifecycle.open_runtime(self.f.path, reader=self.f.reader, layout=self.f.layout,
                                           deployment=self.f.deployment, transport_factory=NativeCLI)
        try:
            runner.request_unit(self.e['request_id'])
        finally:
            d.close()
        self.assertEqual(set(originals), {p.relative_to(prefix) for p in prefix.rglob('*.json')})
        with patch.object(recovery, 'reject_ordinary', return_value=proof):
            ready = self.entry('resume')
            self.assertEqual(ready['state'], 'READY_FOR_HUMAN_REVIEW')
            self.assertEqual(ready, self.entry('resume'))
        self.assertTrue(ready['details']['result']['captured'])
        self.assertEqual(ready['identities']['handoff'], ready['details']['result']['handoff'])
        observations = [ev['data'] for ev in self.c.events(sid) if ev['kind'] == 'CURRENT_NATIVE_READBACK']
        self.assertTrue(any(v['operation_id'] == key and v['result']['captured'] for v in observations))
        self.assertEqual({p.relative_to(prefix): p.read_bytes() for p in prefix.rglob('*.json')}, originals)
        self.assertEqual(self.f.fake.read()['effects'], before)

    def test_recovered_observation_rejects_wrong_project_or_changed_receipt(self):
        from bridge.mac_local import maintenance_recovery as recovery
        self.begin()
        saved = self.c.read(self.c.base(self.e['submission_id']) + '/operations/capture.json')
        key = saved['operation']['operation_id']
        prefix = self.f.layout.domain_root / 'submissions' / key
        opts = dict(submit_mode=True, expected_config_sha256=self.e['admission_sha256'],
                    expected_input_sha256=saved['input_sha256'])
        proof = C.digest({'fixture': 'terminal read seam'})
        before = self.f.fake.read()['effects']
        with patch.object(recovery, 'reject_ordinary', return_value=proof):
            with self.assertRaises(C.Rejected):
                self.a.send(self.a.config, 'capture', saved['input_relative'], **opts,
                            expected_project_root=str(self.root.parent))
            pointer = prefix / 'result.json'
            raw = pointer.read_bytes()
            try:
                pointer.write_bytes(encode({**json.loads(raw), 'operation_result_sha256': '0' * 64}))
                with self.assertRaises(C.Rejected):
                    self.a.send(self.a.config, 'capture', saved['input_relative'], **opts,
                                expected_project_root=self.e['target']['root'])
            finally:
                pointer.write_bytes(raw)
        self.assertEqual(self.f.fake.read()['effects'], before)

    def test_recovery_preparation_checks_selected_project_before_any_receipt_write(self):
        from bridge.mac_local import maintenance_recovery as recovery
        self.e['actions'] = ['publish']
        self.e['submission_id'] = str(uuid.uuid4())
        self.assertEqual(self.begin()['state'], 'PUBLISHED_BACKLOG')
        saved = self.c.read(self.c.base(self.e['submission_id']) + '/operations/publish.json')
        key = saved['operation']['operation_id']
        prefix = self.f.layout.domain_root / 'submissions' / key
        opts = dict(submit_mode=True, expected_input_sha256=saved['input_sha256'],
                    expected_config_sha256=self.e['admission_sha256'])
        before = self.f.fake.read()['effects']
        proof = C.digest({'fixture': 'verified terminal read seam'})
        with patch.object(recovery, 'reject_ordinary', return_value=proof):
            for complete in (True, False):
                if not complete:
                    (prefix / 'result.json').unlink()
                original = {p.relative_to(prefix): p.read_bytes() for p in prefix.rglob('*.json')}
                with self.assertRaises(C.Rejected):
                    self.a.send(self.a.config, 'publish', saved['input_relative'], **opts,
                                expected_project_root=str(self.root.parent))
                self.assertEqual(original, {p.relative_to(prefix): p.read_bytes() for p in prefix.rglob('*.json')})
            repaired = self.a.send(self.a.config, 'publish', saved['input_relative'], **opts,
                                   expected_project_root=str(self.root))
            self.assertTrue(repaired['reconstructed'])
        self.assertEqual(self.f.fake.read()['effects'], before)

    def test_recovery_readback_requires_successful_current_execution_inventory(self):
        from bridge.mac_local import maintenance_recovery as recovery
        from bridge.mac_local.provider import ScopedProvider
        self.begin()
        saved = self.c.read(self.c.base(self.e['submission_id']) + '/operations/execute.json')
        opts = dict(submit_mode=True, expected_input_sha256=saved['input_sha256'],
                    expected_config_sha256=self.e['admission_sha256'], expected_project_root=str(self.root))
        proof = C.digest({'fixture': 'verified terminal read seam'})
        before = self.f.fake.read()['effects']
        with patch.object(recovery, 'reject_ordinary', return_value=proof):
            with patch.object(ScopedProvider, 'runs', side_effect=TimeoutError('current inventory unavailable')):
                with self.assertRaises(TimeoutError):
                    self.a.send(self.a.config, 'execute', saved['input_relative'], **opts)
            current = self.a.send(self.a.config, 'execute', saved['input_relative'], **opts)
        self.assertEqual(current['kind'], 'CURRENT_NATIVE_READBACK')
        self.assertTrue(current['result']['execution_confirmed'])
        self.assertEqual(current['observed_result_sha256'], C.digest(current['result']))
        self.assertEqual(self.f.fake.read()['effects'], before)

    def test_recovery_rebuilds_observation_tail_before_independent_fresh_readback(self):
        from bridge.mac_local import maintenance_recovery as recovery
        self.begin()
        saved = self.c.read(self.c.base(self.e['submission_id']) + '/operations/capture.json')
        key = saved['operation']['operation_id']
        prefix = self.f.layout.domain_root / 'submissions' / key
        first = (prefix / 'operation-result.json').read_bytes()
        observation = prefix / 'observations' / (C.sha(first) + '.json')
        pointer = prefix / 'result.json'
        before = self.f.fake.read()['effects']
        original = json.loads(pointer.read_bytes())
        pointer.unlink()
        observation.unlink()
        proof = C.digest({'fixture': 'verified terminal read seam'})
        opts = dict(submit_mode=True, expected_input_sha256=saved['input_sha256'],
                    expected_config_sha256=self.e['admission_sha256'])
        with patch.object(recovery, 'reject_ordinary', return_value=proof):
            with self.assertRaises(C.Rejected):
                self.a.send(self.a.config, 'capture', saved['input_relative'], **opts,
                            expected_project_root=str(self.root.parent))
            self.assertFalse(pointer.exists())
            self.assertFalse(observation.exists())
            result = self.a.send(self.a.config, 'capture', saved['input_relative'], **opts,
                                 expected_project_root=str(self.root))
            self.assertEqual(result['kind'], 'CURRENT_NATIVE_READBACK')
            self.assertEqual(result['result'], original['result'])
            self.assertEqual(observation.read_bytes(), first)
            self.assertEqual((prefix / 'operation-result.json').read_bytes(), first)
            repaired = pointer.read_bytes()
            self.assertEqual(C.sha(repaired), result['historical_receipt_sha256'])
            self.assertEqual(json.loads(repaired)['reconstruction_origin'], proof)
            self.a.send(self.a.config, 'capture', saved['input_relative'], **opts,
                        expected_project_root=str(self.root))
            self.assertEqual(pointer.read_bytes(), repaired)
        self.assertEqual(self.f.fake.read()['effects'], before)

    def snapshot(self):
        data=self.f.fake.read()
        with self.a.runtime() as (d,w):
            iid=d.store.request(self.e['request_id'])['issue_id']
            records={k:d.store.effect(self.e['request_id']+':'+k) for k in ('create','assign','execute')}
        ops={p.name:p.read_bytes() for p in self.c.tree.path(self.c.base(self.e['submission_id'])+'/operations').iterdir()}
        return data,iid,records,ops,len(self.posts)
    def unchanged(self,before):
        data,iid,records,ops,posts=self.snapshot()
        self.assertEqual(data['effects'],before[0]['effects']);self.assertEqual(iid,before[1])
        self.assertEqual(records,before[2]);self.assertEqual(ops,before[3]);self.assertEqual(posts,before[4])
    def successor(self,original,status):
        row=copy.deepcopy(original);row['id']=str(uuid.uuid5(uuid.UUID(original['id']),'successor-'+status));row['status']=status;return row
    def test_old_failure_and_each_authorized_active_successor_preserve_whole_history(self):
        self.begin();before=self.snapshot();base,iid,*_=before
        for status in ('queued','dispatched','running','waiting_local_directory'):
            with self.subTest(status=status):
                data=copy.deepcopy(base)
                for row in data['runs'][iid]:row['status']='failed'
                data['runs'][iid].append(self.successor(data['runs'][iid][0],status));self.f.fake.save(data)
                value=self.entry('resume');self.assertEqual(value['state'],'RUNNING')
                self.assertEqual(value['details']['category'],'NATIVE_RUN_WAITING_LOCAL_DIRECTORY' if status=='waiting_local_directory' else 'NATIVE_RUN_ACTIVE')
                self.assertEqual({x['status'] for x in value['details']['runs']},{'failed',status})
                self.assertEqual({x['id'] for x in value['details']['runs']},{x['id'] for x in data['runs'][iid]})
                self.assertEqual(value,self.entry('resume'));self.unchanged(before)
    def test_waiting_first_release_has_exact_causal_confirmation_without_retrigger(self):
        from native_fixture import NativeCLI
        call=NativeCLI.call
        def waiting(transport,args):
            value=call(transport,args)
            if args[:2]==['issue','status']:
                data=self.f.fake.read()
                for row in data['runs'][args[2]]:row['status']='waiting_local_directory'
                self.f.fake.save(data)
            return value
        with patch.object(NativeCLI,'call',waiting):value=self.begin()
        self.assertEqual(value['state'],'RUNNING');self.assertEqual(value['details']['category'],'NATIVE_RUN_WAITING_LOCAL_DIRECTORY')
        before=self.snapshot();self.assertEqual(before[2]['execute']['disposition'],'COMMITTED');self.assertTrue(value['details']['confirmed_run_ids'])
        self.assertEqual(value,self.entry('resume'));self.unchanged(before)
    def test_waiting_with_false_causality_remains_unknown_and_never_releases_twice(self):
        from native_fixture import NativeCLI
        call=NativeCLI.call
        def foreign_cause(transport,args):
            value=call(transport,args)
            if args[:2]==['issue','status']:
                data=self.f.fake.read()
                for row in data['runs'][args[2]]:
                    row['status']='waiting_local_directory';row['attribution']['precise']=False
                self.f.fake.save(data)
            return value
        with patch.object(NativeCLI,'call',foreign_cause):value=self.begin()
        self.assertEqual(value['state'],'OUTCOME_UNKNOWN');counts=self.f.fake.read()['effects'].copy()
        self.assertEqual(self.entry('resume')['state'],'OUTCOME_UNKNOWN');self.assertEqual(self.f.fake.read()['effects'],counts)
    def test_no_active_terminal_missing_and_unknown_future_states_fail_closed(self):
        self.begin();before=self.snapshot();base,iid,*_=before
        for status in ('failed','cancelled','canceled','timed_out','completed',None,'future_wait_state'):
            with self.subTest(status=status):
                data=copy.deepcopy(base)
                if status is None:data['runs'][iid]=[]
                else:
                    for row in data['runs'][iid]:row['status']=status
                if status=='future_wait_state':data['runs'][iid].append(self.successor(data['runs'][iid][0],'running'))
                self.f.fake.save(data);value=self.entry('resume')
                self.assertEqual(value['state'],'RECONCILIATION_REQUIRED' if status in (None,'future_wait_state') else 'REPAIR_REQUIRED')
                if status=='completed':self.assertEqual(value['details']['category'],'COMPLETED_WITHOUT_ELIGIBLE_HANDOFF')
                elif status is None:self.assertEqual(value['details']['category'],'CONFIRMED_RUN_UNAVAILABLE')
                elif status!='future_wait_state':self.assertEqual(value['details']['category'],'NATIVE_RUN_FAILED')
                self.unchanged(before)
    def test_active_cannot_mask_foreign_duplicate_or_missing_confirmed_inventory(self):
        self.begin();before=self.snapshot();base,iid,*_=before
        for field in ('agent_id','runtime_id','issue_id','duplicate','missing-confirmed'):
            with self.subTest(field=field):
                data=copy.deepcopy(base);row=self.successor(data['runs'][iid][0],'running')
                if field in ('agent_id','runtime_id','issue_id'):row[field]=str(uuid.uuid4())
                if field=='duplicate':row['id']=data['runs'][iid][0]['id']
                if field=='missing-confirmed':data['runs'][iid]=[]
                data['runs'][iid].append(row);self.f.fake.save(data)
                value=self.entry('resume');self.assertEqual(value['state'],'RECONCILIATION_REQUIRED');self.unchanged(before)
    def test_held_issue_then_active_successor_then_late_eligible_handoff(self):
        self.begin();before=self.snapshot();base,iid,*_=before
        data=copy.deepcopy(base)
        for row in data['runs'][iid]:row['status']='failed'
        data['runs'][iid].append(self.successor(data['runs'][iid][0],'running'));data['issues'][iid]['status']='blocked';self.f.fake.save(data)
        held=self.entry('resume');self.assertEqual(held['state'],'RECONCILIATION_REQUIRED')
        data['issues'][iid]['status']='in_progress';self.f.fake.save(data);active=self.entry('resume');self.assertEqual(active['state'],'RUNNING')
        self.remote(status='in_review',run_status='completed',handoff=True);ready=self.entry('resume');self.assertEqual(ready['state'],'READY_FOR_HUMAN_REVIEW')
        self.assertEqual(ready,self.entry('resume'));self.assertEqual(active,self.c.read('.ai/conversation/returns/'+active['return_id']+'/manifest.json'));self.unchanged(before)
    def test_unattended_submit_and_resume_reject_before_config_or_member_preparation(self):
        # Only genuine-entry attestation is synthetic; responsible capability code,
        # strict input hashes, serialization and actual C.main parser all execute.
        self.adapter();counts=self.f.fake.read()['effects'].copy();posts=len(self.posts)
        envelope_path=self.c.tree.path(self.c.base(self.e['submission_id'])+'/envelope.json')
        original_envelope=envelope_path.read_bytes()  # NativeConversation.setUp already saved this
        origin={**self.o,'route':'UNATTENDED'};e={**self.e,'origin':origin}
        file=self.f.base/'disconnected.json';file.write_bytes(encode(e));op=self.f.base/'unattended-origin.json';op.write_bytes(encode(origin))
        for verb,args in [('submit',['--submission',str(file),'--submission-sha256',C.sha(file.read_bytes())]),('resume',['--origin',str(op),'--submission-id',e['submission_id']])]:
            out=io.StringIO();err=io.StringIO()
            with patch('bridge.mac_local.scope.task_context',return_value=False),patch('bridge.mac_local.installation.isolated_entry',side_effect=AssertionError('Config admission must not run')),patch.object(C,'Coordinator',side_effect=AssertionError('No member preparation')),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
                rc=C.main([verb,'--root',str(self.root),'--config',str(self.f.base/'does-not-exist'),*args])
            self.assertEqual(rc,2);value=json.loads(err.getvalue());self.assertEqual(value['category'],'UNATTENDED_RETURN_UNAVAILABLE');self.assertEqual(value['effects'],0)
        with patch.object(self.a,'runtime',side_effect=AssertionError('No runtime read')):
            with self.assertRaises(C.ReturnCapabilityUnavailable):self.a.submit(e)
        self.assertEqual(self.f.fake.read()['effects'],counts);self.assertEqual(len(self.posts),posts);self.assertEqual(envelope_path.read_bytes(),original_envelope)

class PublicCapabilities(InstalledChat):
 def test_both_installed_surfaces_expose_protocol_and_deny_unattended_without_writes(self):
  for surface in ('CODEX_LOCAL','CODEX_CLI','WORK_LOCAL'):
   for route in ('ACTIVE_TURN','UNATTENDED'):
    self.origin_file.write_bytes(encode({**self.origin,'surface':surface,'route':route}))
    for prefix in ((),('--desktop-local',)):
     p=self.run_cli(*prefix,'chat','capabilities','--root',self.root,'--origin',self.origin_file)
     self.assertEqual(p.returncode,0 if route=='ACTIVE_TURN' else 2,p.stderr)
     value=json.loads(p.stdout if p.returncode==0 else p.stderr);cap=value if p.returncode==0 else value['capability']
     self.assertEqual(cap['requested_route'],route);self.assertEqual(cap['host_invocation'],'NOT_VERIFIED_BY_CLI');self.assertFalse(cap['unattended']['available']);self.assertFalse(cap['unattended']['exact_target_verified']);self.assertIsNone(cap['unattended']['authorized_connection'])
     self.assertEqual(cap['release_permitted_by_return_capability'],route=='ACTIVE_TURN');self.assertEqual(cap['active_turn_protocol'],'LOCAL_CLI_STDOUT_ONLY')
     self.assertEqual(list(self.root.iterdir()),[])
 def test_unknown_route_surface_missing_and_wrong_project_are_not_capabilities(self):
  foreign=self.base/'Foreign';foreign.mkdir()
  for changes in ({'route':'DISCONNECTED_UNKNOWN'},{'surface':'CHAT'},{'project':C.persistent(foreign)},{'conversation_id':''}):
   self.origin_file.write_bytes(encode({**self.origin,**changes}))
   for prefix in ((),('--desktop-local',)):
    p=self.run_cli(*prefix,'chat','capabilities','--root',self.root,'--origin',self.origin_file)
    self.assertEqual(p.returncode,2);self.assertEqual(json.loads(p.stderr)['category'],'CHAT_INPUT_OR_HOLD');self.assertEqual(list(self.root.iterdir()),[])
  del self.origin['route'];self.origin_file.write_bytes(encode(self.origin));p=self.run_cli('chat','capabilities','--root',self.root,'--origin',self.origin_file);self.assertEqual(p.returncode,2)

def load_tests(loader,tests,pattern):
 suite=unittest.TestSuite()
 for cls in (ScopedSupervision,PublicCapabilities):
  for name in cls.__dict__:
   if name.startswith('test_'):suite.addTest(cls(name))
 return suite
