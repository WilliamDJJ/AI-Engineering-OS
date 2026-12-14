"""Consumed wire and handoff compatibility, including ordinary ineligible states."""
import copy
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.fixtures import comments
from bridge.mac_local.protocol.records import IssueRecord,CompleteCommentInventory
from bridge.mac_local.protocol.rendering import canonical_json_bytes,issue_marker,project_marker,render_issue_description,render_project_description
from bridge.mac_local.protocol.state_machine import Action,RequestState,assert_transition
from bridge.mac_local.protocol.handoff import select_eligible_handoff,HandoffConflictError

class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.d=Deployment.mock(Path(self.temp.name).resolve());b=self.d.binding
        self.issue=IssueRecord(b('human'),'MOCK-1','Synthetic',b('workspace'),b('daemon'),'in_review','started',b('squad'),'squad','Synthetic')
        self.inv=comments(self.issue,deployment=self.d)
    def tearDown(self):self.temp.cleanup()
    def select(self,**kw):
        return select_eligible_handoff(issue=kw.pop('issue',self.issue),inventory=kw.pop('inventory',self.inv),reviewer_agent_ids=(self.d.binding('reviewer'),),handoff_author_agent_ids=(self.d.binding('lead'),),**kw)
    def test_valid_replay_and_non_review_are_inert(self):
        result=self.select();self.assertEqual(result.content_utf8,self.inv.records[-1].content.encode())
        self.assertIsNone(self.select(previous=result.publication_identity))
        self.assertIsNone(self.select(issue=replace(self.issue,status='backlog')))
        self.assertIsNone(self.select(inventory=CompleteCommentInventory((),True,'complete fixture')))
    def test_same_comment_or_version_drift_rejects(self):
        prior=self.select().publication_identity
        handoff=replace(self.inv.records[-1],content=self.inv.records[-1].content+'changed\n')
        with self.assertRaises(HandoffConflictError):self.select(inventory=replace(self.inv,records=(self.inv.records[0],handoff)),previous=prior)
        duplicate=replace(self.inv.records[-1],id=self.d.binding('architect'))
        with self.assertRaises(HandoffConflictError):self.select(inventory=replace(self.inv,records=(*self.inv.records,duplicate)))
    def test_author_completeness_and_chronology(self):
        with self.assertRaises(HandoffConflictError):self.select(inventory=replace(self.inv,complete=False))
        review=replace(self.inv.records[0],author_id=self.d.binding('builder'))
        with self.assertRaises(HandoffConflictError):self.select(inventory=replace(self.inv,records=(review,self.inv.records[1])))
        review=replace(self.inv.records[0],created_at='2026-09-27T12:02:00Z')
        with self.assertRaises(HandoffConflictError):self.select(inventory=replace(self.inv,records=(review,self.inv.records[1])))
    def test_nanoseconds_preserve_order_without_rounding(self):
        r,h=self.inv.records
        r=replace(r,created_at='2026-09-27T12:01:00.000000001Z')
        h=replace(h,created_at='2026-09-27T12:01:00.000000003Z',content=h.content.replace('2026-09-27T12:01:00Z','2026-09-27T12:01:00.000000002Z'))
        self.assertIsNotNone(self.select(inventory=replace(self.inv,records=(r,h))))
        r=replace(r,created_at='2026-09-27T12:01:00.000000004Z')
        with self.assertRaises(HandoffConflictError):self.select(inventory=replace(self.inv,records=(r,h)))
    def test_byte_stable_canonical_json_and_wire_markers(self):
        self.assertEqual(canonical_json_bytes({'z':'中文','a':1}),'{"a":1,"z":"中文"}\n'.encode())
        marker=issue_marker(request_id=self.d.binding('human'),action='publish_to_planning',packet_sha256='a'*64,workspace_id=self.d.binding('workspace'),project_id=self.d.binding('daemon'))
        expected='<!-- AIEB-V1 ISSUE request_id='+self.d.binding('human')+' action=publish_to_planning packet_sha256='+'a'*64+' workspace_id='+self.d.binding('workspace')+' project_id='+self.d.binding('daemon')+' -->'
        self.assertEqual(marker,expected)
        payload=render_issue_description(marker=marker,planning_summary='Plan',acceptance_criteria=['A'],non_goals=[],spec_relative_path='.ai/specs/example.md',artifact_hashes={'packet':'b'*64})
        self.assertTrue(payload.startswith((marker+'\n\n## Planning Intake\n\n').encode()));self.assertTrue(payload.endswith(b'\n```'))
        project=project_marker(request_id=self.d.binding('human'),packet_sha256='a'*64,workspace_id=self.d.binding('workspace'),destination_key_sha256='c'*64)
        self.assertEqual(render_project_description(marker=project),(project+'\n\nAI Engineering Bridge v1 formal-project promotion. Persistent activation is not implied.\n').encode())
    def test_publication_only_advances_one_boundary(self):
        stages=list(RequestState)
        for a,b in zip(stages,stages[1:]):assert_transition(Action.PUBLISH_TO_PLANNING,a,b)
        for a,b in ((stages[0],stages[2]),(stages[-1],stages[0]),(stages[0],stages[0])):
            with self.assertRaises(ValueError):assert_transition(Action.PUBLISH_TO_PLANNING,a,b)

if __name__=='__main__':unittest.main()
