"""New distinct response visibility and saved-response stop/reopen boundaries."""
import copy,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local.mock import MockWorkspace
from bridge.mac_local.fixtures import discussion
from bridge.mac_local.workflow import UnknownOutcome
from bridge.mac_local.local import Rejected

class WorkflowBoundaries(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve()/'w';MockWorkspace.create(self.root);self.w=MockWorkspace(self.root)
        self.rid=self.w.draft(discussion())['request_id'];self.w.approval('publish')
    def tearDown(self):self.w.close();self.tmp.cleanup()
    def test_unknown_then_eventually_not_found_never_dispatches_again(self):
        self.w.transport.fault='create_lost'
        with self.assertRaises(TimeoutError):self.w.publish()
        self.w.transport.fault=None;old=self.w.transport.call
        def invisible(args):
            if args[:2]==['issue','list']:return {'issues':[],'has_more':False},''
            return old(args)
        with patch.object(self.w.transport,'call',side_effect=invisible):
            for _ in range(2):
                with self.assertRaises(UnknownOutcome):self.w.publish()
        self.assertEqual(self.w.transport.read()['effects']['create'],1)
        self.assertEqual(self.w.transport.read()['effects']['assign'],0)
        self.assertNotEqual(self.w.domain.store.effect(self.rid+':create')['disposition'],'COMMITTED')
        self.w.close();self.w=MockWorkspace(self.root);receipt=self.w.publish();self.assertEqual(receipt['runs'],0)
        self.assertEqual(self.w.transport.read()['effects']['create'],1);self.assertEqual(self.w.transport.read()['effects']['assign'],1)
    def test_saved_response_survives_stop_and_reopen_without_duplicate_create(self):
        def cut(point):
            if point=='create:response':raise InterruptedError('saved response before commit')
        self.w.workflow.checkpoint=cut
        with self.assertRaises(InterruptedError):self.w.publish()
        saved=copy.deepcopy(self.w.domain.store.effect(self.rid+':create')['response']);self.assertIsNotNone(saved)
        self.w.domain.stopping=True
        with self.assertRaises(Rejected):self.w.workflow.before_effect()
        self.w.close();self.w=MockWorkspace(self.root);receipt=self.w.publish()
        self.assertEqual(receipt['issue_id'],saved['id']);self.assertEqual(self.w.transport.read()['effects']['create'],1)
        self.assertEqual(self.w.transport.read()['effects']['execute'],0)
