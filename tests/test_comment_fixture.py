"""Finite wire fixture against the actual installed native acquisition parser."""
import copy,json,tempfile,unittest,uuid
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import native_comments as N
from bridge.mac_local.admission import NativeEvidenceReader
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.domain import GateClosed
from comment_fixture import comment,response
class FiniteWire(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  dep=Deployment.mock(Path(self.tmp.name).resolve());self.reader=object.__new__(NativeEvidenceReader)
  self.reader.deployment=dep;self.reader.executable=Path('/inert/finite');self.reader.profile_args=[];self.reader.check=lambda:None
  self.rows=[]
  for i in range(4):
   root=comment({'id':str(uuid.uuid4()),'issue_id':dep.binding('coordination_issue'),'author_id':dep.binding('human'),'author_type':'member','content':'finite root','created_at':f'2026-10-09T01:00:0{i}Z'})
   self.rows.append(root)
   for j in range(3):self.rows.append(comment({**root,'id':str(uuid.uuid4()),'parent_id':root['id'],'content':f'finite reply {j}','source_task_id':str(uuid.uuid4()),'author_type':'agent','author_id':dep.binding('reviewer'),'created_at':f'2026-10-09T02:00:{i}{j}Z'}))
  self.calls=[]
  def read(args,limit):self.calls.append(args);return response(args,self.rows)
  self.reader._read=read
 def test_root_reply_pagination_and_exact_reply_lookup(self):
  with patch.object(N,'RECENT_THREADS',2),patch.object(N,'TAIL_INITIAL',1):
   value=self.reader.decision_inventory();self.assertEqual({r['id'] for r in value},{r['id'] for r in self.rows})
   reply=self.rows[2];self.assertEqual(self.reader.comment({'issue_id':reply['issue_id'],'comment_id':reply['id']}),reply)
  self.assertTrue(any('--before-id' in a for a in self.calls));self.assertTrue(any('--roots-only' in a for a in self.calls))
 def test_changed_discovery_and_missing_wire_metadata_are_rejected(self):
  original=self.reader._read
  def missing(args,limit):
   rc,out,err=original(args,limit);rows=json.loads(out);rows[0].pop('parent_id');return rc,json.dumps(rows).encode(),err
  self.reader._read=missing
  with self.assertRaisesRegex(GateClosed,'parent omitted'):self.reader.decision_inventory()
  def changed(args,limit):
   rc,out,err=original(args,limit);rows=json.loads(out)
   if '--recent' in args and '--summary' not in args:rows[0]['revision']+=1
   return rc,json.dumps(rows).encode(),err
  self.reader._read=changed
  with self.assertRaisesRegex(GateClosed,'discovery identity/revision changed'):self.reader.decision_inventory()
