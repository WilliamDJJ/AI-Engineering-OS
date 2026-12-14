"""Synthetic installed-core contracts; no account, service or business effects."""
import copy
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
import uuid
from importlib.resources import files
from unittest.mock import patch
from bridge.mac_local.mock import MockWorkspace
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.domain import Domain,GateClosed
from bridge.mac_local.local import Rejected
from bridge.mac_local.fixtures import discussion
from bridge.mac_local.provider import CliTransport
from bridge.mac_local.runner import Runner
from bridge.mac_local.health import HEARTBEAT_LIMIT,DEPENDENCY_LIMIT
from bridge.mac_local.fault_control import Journal
from bridge.mac_local.protocol.rendering import canonical_json_bytes

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name).resolve();self.root=self.base/'workspace';MockWorkspace.create(self.root);self.w=MockWorkspace(self.root)
    def tearDown(self):self.w.close();self.tmp.cleanup()
    def publish(self):self.w.draft(discussion());self.w.approval('publish');return self.w.publish()
    def test_real_core_separate_decisions_and_idempotent_publication(self):
        self.w.draft(discussion())
        with self.assertRaises(FileNotFoundError):self.w.publish()
        self.w.approval('publish');receipt=self.w.publish();effects=copy.deepcopy(self.w.transport.read()['effects'])
        self.assertEqual(receipt['runs'],0);self.assertFalse(receipt['execution_authorized'])
        self.assertEqual(receipt,self.w.publish());self.assertEqual(effects,self.w.transport.read()['effects'])
        with self.assertRaises(FileNotFoundError):self.w.execute()
        self.w.approval('execute');self.w.execute();self.w.execute()
        self.assertEqual(self.w.transport.read()['effects']['execute'],1)
    def test_saved_publication_receipt_is_bound_once_across_reopen(self):
        def interrupt(point):
            if point == 'receipt:store':
                raise InterruptedError(point)

        self.w.draft(discussion())
        rid = self.w.current()
        self.w.approval('publish')
        self.w.workflow.checkpoint = interrupt
        with self.assertRaisesRegex(InterruptedError, 'receipt:store'):
            self.w.publish()
        row = self.w.domain.store.request(rid)
        self.assertEqual(row['phase'], 'LOCAL_COMMIT_INTENT')
        saved = self.w.domain.store.read_blob(row['receipt']['sha256'])
        events = "SELECT seq, data FROM events WHERE kind='COMMIT_RECEIPT' AND key=? ORDER BY seq"
        before = [tuple(x) for x in self.w.domain.store.db.execute(events, (rid,))]
        self.assertEqual(len(before), 1)
        self.w.close()
        self.w = MockWorkspace(self.root)
        for _ in range(2):
            self.assertEqual(canonical_json_bytes(self.w.publish()), saved)
            after = [tuple(x) for x in self.w.domain.store.db.execute(events, (rid,))]
            self.assertEqual(after, before)
        self.assertEqual(self.w.transport.read()['effects'], {'create': 1, 'assign': 1, 'execute': 0})

    def test_other_published_receipt_cannot_replace_an_existing_binding(self):
        first = self.publish()
        second = self.publish()
        store = self.w.domain.store
        first_id = first['request_id']
        original = store.request(first_id)['receipt']
        other = store.request(second['request_id'])['receipt']
        self.assertNotEqual(original, other)
        count = store.db.total_changes
        with self.assertRaisesRegex(Rejected, 'Publication receipt already bound'):
            store.commit_projection(first_id, 'receipt', other)
        self.assertEqual(store.db.total_changes, count)
        self.assertEqual(store.request(first_id)['receipt'], original)
        self.assertEqual(store.read_blob(original['sha256']), canonical_json_bytes(first))
        self.assertEqual(self.w.transport.read()['effects'], {'create': 2, 'assign': 2, 'execute': 0})

    def test_unknown_response_reconciles_original_effect(self):
        self.w.draft(discussion());self.w.approval('publish');self.w.transport.fault='create_lost'
        with self.assertRaises(TimeoutError):self.w.publish()
        rid=self.w.current();self.assertIsNotNone(self.w.domain.store.effect(rid+':create'))
        self.w.transport.fault=None;self.w.publish();self.assertEqual(self.w.transport.read()['effects']['create'],1)
    def test_contradictory_creator_is_held(self):
        self.w.draft(discussion());self.w.approval('publish');self.w.transport.fault='create_lost'
        with self.assertRaises(TimeoutError):self.w.publish()
        data=self.w.transport.read();next(iter(data['issues'].values()))['creator_id']=str(uuid.uuid4());self.w.transport.save(data);self.w.transport.fault=None
        with self.assertRaises(Rejected):self.w.publish()
        self.assertEqual(self.w.transport.read()['effects']['assign'],0)
    def test_reopen_preserves_rows_and_projection(self):
        receipt=self.publish();rid=self.w.current();row=self.w.domain.store.request(rid);self.w.close();self.w=MockWorkspace(self.root)
        self.assertEqual(row,self.w.domain.store.request(rid));self.assertEqual(receipt,self.w.publish());self.assertEqual(self.w.transport.calls,[])
    def test_single_writer(self):
        with self.assertRaises(BlockingIOError):MockWorkspace(self.root)
    def test_init_never_recovers_existing_or_missing_state(self):
        with self.assertRaises(Rejected):MockWorkspace.create(self.root)
        self.w.close();(self.root/'domain/state.sqlite3').rename(self.root/'old-db')
        with self.assertRaises((Rejected,OSError)):MockWorkspace(self.root)
        self.assertFalse((self.root/'domain/state.sqlite3').exists())
    def test_same_id_draft_reentry_rejects_changed_input(self):
        rid=str(uuid.uuid4());first=self.w.draft(discussion(),rid);self.assertEqual(first,self.w.draft(discussion(),rid))
        altered=discussion();altered['title']='Changed'
        with self.assertRaises(Rejected):self.w.draft(altered,rid)
    def test_draft_interrupted_reentry_retains_intent(self):
        from bridge.mac_local.local import Tree
        rid=str(uuid.uuid4());old=Tree.write
        def stop(tree,name,raw,**kw):
            if name.endswith('/spec.md'):raise OSError('isolated interruption')
            return old(tree,name,raw,**kw)
        with patch.object(Tree,'write',stop),self.assertRaises(OSError):self.w.draft(discussion(),rid)
        result=self.w.draft(discussion(),rid);self.assertEqual(result,self.w.draft(discussion(),rid))
    def test_same_bytes_replaced_database_rejected(self):
        self.w.close();p=self.root/'domain/state.sqlite3';raw=p.read_bytes();replacement=self.root/'replacement';replacement.write_bytes(raw);replacement.chmod(0o600);os.replace(replacement,p)
        # An open instance pins the actual DB object, independently of its content.
        with self.assertRaises(Rejected):MockWorkspace(self.root)
    def test_project_replacement_and_symlink_rejected(self):
        p=self.root/'project';p.rename(self.root/'original-project');shutil.copytree(self.root/'original-project',p)
        with self.assertRaises(Rejected):self.w.provider.project(self.w.project['key'])
        alias=self.base/'alias';alias.symlink_to(self.root)
        with self.assertRaises(Rejected):MockWorkspace(alias)
    def test_hardlink_and_corrupt_db_fail_closed(self):
        p=self.root/'domain/state.sqlite3';os.link(p,self.root/'linked')
        with self.assertRaises(Rejected):self.w.domain.check()
        (self.root/'linked').unlink();self.w.close()
        with p.open('r+b') as stream:stream.write(b'BROKEN_SQLITE_DB!')
        with self.assertRaises(sqlite3.DatabaseError):MockWorkspace(self.root)
    def test_stop_blocks_both_effect_entries(self):
        self.w.domain.stopping=True
        with self.assertRaises(Rejected):self.w.workflow.before_effect()
        with self.assertRaises(Rejected):self.w.provider._call(['issue','status',str(uuid.uuid4()),'todo'])
        self.assertEqual(self.w.transport.calls,[])
    def test_no_real_provider_even_with_forged_arguments(self):
        with self.assertRaises(GateClosed):CliTransport(self.w.domain,executable='/no/cli',cwd=self.root,server_url='https://invalid.example',executable_sha256='0'*64,auth_context='service')
    def test_full_mock_handoff_and_no_human_claim(self):
        result=self.w.demo();self.assertEqual(result['live_effects'],0);self.assertTrue(result['mock_authors_only']);self.assertFalse(result['human_done']);self.assertTrue(result['handoff']['sha256'])
    def test_package_data_and_limits(self):
        self.assertEqual((HEARTBEAT_LIMIT,DEPENDENCY_LIMIT),(20,45))
        self.assertIn('Backlog',files('bridge.mac_local').joinpath('data/templates/PROJECT.md').read_text())
        self.assertEqual(json.loads(files('bridge.mac_local').joinpath('data/examples/discussion.json').read_text()),discussion())
    def test_mock_configuration_cannot_become_native(self):
        value=self.w.deployment.value;value['profile']='unexpected'
        with self.assertRaises(Rejected):Deployment(canonical_json_bytes(value))
        with self.assertRaises(Rejected):Deployment.from_config({'schema_version':3})
    def test_missing_fixture_policy_never_grants_preapproval(self):
        from bridge.mac_local.admission import Admission
        # Exercise the same policy consumer used by authorization and replay.
        permit=object.__new__(Admission);permit.deployment=self.w.deployment
        self.assertFalse(permit.fixture_authority({'decision':{}}))
        self.assertFalse(permit.fixture_authority({'decision':{'source':'TEST_ONLY_FIXTURE_AUTHORITY'}}))

if __name__=='__main__':unittest.main()
