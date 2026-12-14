"""Local planning contracts; synthetic native APFS roots, zero provider calls."""
import copy
import json
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path

from bridge.mac_local.desktop import Plans
from bridge.mac_local.local import Rejected


@unittest.skipUnless(__import__('sys').platform == 'darwin', 'Native APFS planning identity requires macOS')
class DesktopPlansTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve() / 'Project 空格'
        self.root.mkdir(mode=0o700)
        self.plans = Plans(self.root)
        self.discussion = {'title': 'Synthetic plan', 'goal': 'Preserve a versioned specification',
                           'acceptance_criteria': ['Old approval is not inherited'],
                           'constraints': [], 'non_goals': [], 'decisions': [], 'open_questions': []}
        self.plan_id = str(uuid.uuid4())

    def create(self):
        return self.plans.create(self.discussion, self.plan_id)

    def test_status_is_read_only(self):
        self.assertEqual(self.plans.status()['plans'], [])
        self.assertFalse((self.root / '.ai').exists())

    def test_idempotent_creation(self):
        first = self.create()
        self.assertEqual(first, self.create())
        self.assertEqual(first['events'], 1)
        self.assertEqual(first['provider_effects'], 0)

    def test_same_id_content_conflict(self):
        self.create()
        changed = {**self.discussion, 'goal': 'Different original goal'}
        with self.assertRaises(Rejected):
            self.plans.create(changed, self.plan_id)
        self.assertEqual(self.plans.status(self.plan_id)['events'], 1)

    def test_approval_binds_exact_revision_and_stays_local(self):
        self.create()
        approved = self.plans.operate('approve', self.plan_id, 1)
        self.assertEqual(approved['state'], 'PLANNING_APPROVED')
        self.assertFalse(approved['publication_approved'])
        self.assertFalse(approved['execution_approved'])
        self.assertEqual(approved, self.plans.operate('approve', self.plan_id, 1))
        changed = self.plans.operate('change', self.plan_id, 1, {**self.discussion, 'goal': 'Changed scope'})
        self.assertEqual((changed['revision'], changed['state']), (2, 'DRAFT'))
        with self.assertRaises(Rejected):
            self.plans.operate('approve', self.plan_id, 1)

    def test_cancel_resume_requires_new_approval(self):
        self.create()
        self.plans.operate('approve', self.plan_id, 1)
        cancelled = self.plans.operate('cancel', self.plan_id, 1)
        self.assertEqual(cancelled, self.plans.operate('cancel', self.plan_id, 1))
        with self.assertRaises(Rejected):
            self.plans.operate('approve', self.plan_id, 1)
        resumed = self.plans.operate('resume', self.plan_id, 1)
        self.assertEqual(resumed['state'], 'DRAFT')
        self.assertEqual(resumed, self.plans.operate('resume', self.plan_id, 1))

    def test_reopen_preserves_history(self):
        self.create()
        self.plans.operate('approve', self.plan_id, 1)
        self.assertEqual(self.plans.status(self.plan_id), Plans(self.root).status(self.plan_id))

    def test_project_copy_cannot_adopt_approval(self):
        self.create()
        self.plans.operate('approve', self.plan_id, 1)
        other = self.root.parent / 'Other'
        shutil.copytree(self.root, other)
        with self.assertRaises(Rejected):
            Plans(other).status(self.plan_id)

    def test_unknown_interruption_artifact_is_retained(self):
        self.create()
        partial = self.root / '.ai/desktop-plans' / self.plan_id / '.interrupted.tmp'
        partial.write_bytes(b'synthetic unfinished event')
        with self.assertRaises(Rejected):
            self.plans.operate('approve', self.plan_id, 1)
        self.assertTrue(partial.exists())

    def test_hash_chain_tamper_rejected(self):
        self.create()
        self.plans.operate('approve', self.plan_id, 1)
        first = self.root / '.ai/desktop-plans' / self.plan_id / '00000001.json'
        value = json.loads(first.read_bytes()); value['discussion']['goal'] = 'tamper'
        first.write_text(json.dumps(value))
        with self.assertRaises(Rejected):
            self.plans.status(self.plan_id)

    def test_root_replacement_rejected(self):
        self.create()
        self.root.rename(self.root.parent / 'Preserved')
        self.root.mkdir(mode=0o700)
        with self.assertRaises(Rejected):
            self.plans.status(self.plan_id)

    def test_symlink_alias_rejected(self):
        alias = self.root.parent / 'Alias'; alias.symlink_to(self.root)
        with self.assertRaises(Rejected):
            Plans(alias)

    def test_lock_contention_and_escape_rejected(self):
        with self.plans.tree.lock('.ai/desktop-plans/.writer.lock'):
            with self.assertRaises(Rejected):
                self.create()
        with self.assertRaises(Rejected):
            self.plans.status('../escape')

    def test_failed_validation_has_no_plan(self):
        invalid = copy.deepcopy(self.discussion); invalid['acceptance_criteria'] = []
        with self.assertRaises(Rejected):
            self.plans.create(invalid, self.plan_id)
        self.assertEqual(self.plans.status()['plans'], [])

    def test_final_event_hash_is_checked_before_status_or_approval(self):
        self.create()
        path = self.root / '.ai/desktop-plans' / self.plan_id / '00000001.json'
        value = json.loads(path.read_bytes())
        value['discussion']['goal'] = 'Changed tail with old hash'
        path.write_text(json.dumps(value))
        for operation in (lambda: self.plans.status(self.plan_id),
                          lambda: self.plans.operate('approve', self.plan_id, 1)):
            with self.assertRaises(Rejected): operation()
        self.assertEqual(len(list(path.parent.iterdir())), 1)

    def test_exact_reviewed_hash_rejects_stale_sheet(self):
        first = self.create()
        with self.assertRaises(Rejected):
            self.plans.operate('approve', self.plan_id, 1, expected_sha256='0'*64)
        self.assertEqual(self.plans.status(self.plan_id)['state'], 'DRAFT')
        approved = self.plans.operate('approve', self.plan_id, 1,
                                      expected_sha256=first['spec_sha256'])
        self.assertEqual(approved['state'], 'PLANNING_APPROVED')

    def test_action_tail_content_binding_rejected(self):
        self.create(); self.plans.operate('cancel', self.plan_id, 1)
        path = self.root / '.ai/desktop-plans' / self.plan_id / '00000002.json'
        value = json.loads(path.read_bytes()); value['spec_sha256'] = '0'*64
        path.write_text(json.dumps(value))
        with self.assertRaises(Rejected): self.plans.operate('resume', self.plan_id, 1)
