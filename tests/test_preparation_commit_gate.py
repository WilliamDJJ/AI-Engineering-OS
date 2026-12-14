"""Restrictive commit checks on real journal/descriptor/flock boundaries.

This storage layer does not authenticate a native preparation command; the
private installed producer controls cover that separate connection.
"""
import copy,fcntl,os,unittest
from bridge.mac_local import maintenance_admission as M
from bridge.mac_local.local import Rejected
from test_maintenance_local import LocalJournal
class PreparationCommitGate(unittest.TestCase):
 setUp=LocalJournal.setUp
 prepare=LocalJournal.prepare
 def evidence(self):
  return {'rows':[{'id':self.id,'finite_storage_fixture':True}],'review_tasks':[self.id],'inventory_sha256':'b'*64,'inventory_count':1,
          'predecessor_review':{},'binding_sha256':M.digest(self.scope),'validated_at':0}
 def test_actual_lock_and_detached_value_refusal(self):
  r=self.prepare();calls=[]
  def check(value,objects):
   self.j.verify_locked_acquisition(value,objects);calls.append(1)
   with self.assertRaises(Rejected):self.j.verify_locked_acquisition(copy.deepcopy(value),objects)
   with self.assertRaises(Rejected):
    with self.j.locked():pass
   with M.Identity.opened(self.root/'fault-control.lock') as fd:
    with self.assertRaises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  got=self.j.commit(r,self.evidence(),boot='synthetic boot',precommit=check)
  self.assertEqual(got['state'],'ADMITTED');self.assertEqual(calls,[1])
  with self.assertRaises(Rejected):self.j.verify_locked_acquisition({}, {})
 def test_restrictive_rejection_leaves_original_pending(self):
  r=self.prepare();raw=(self.root/'fault-control.json').read_bytes()
  def reject(value,objects):
   self.j.verify_locked_acquisition(value,objects);raise Rejected('REGISTERED_PRECOMMIT_REFUSAL')
  with self.assertRaisesRegex(Rejected,'REGISTERED_PRECOMMIT_REFUSAL'):
   self.j.commit(r,self.evidence(),boot='synthetic boot',precommit=reject)
  self.assertEqual(raw,(self.root/'fault-control.json').read_bytes())
  self.assertFalse((self.root/M.RECEIPT).exists());self.assertIsNone(self.j._locked_acquisition)
 def test_validator_cannot_change_original_or_replace_lock(self):
  r=self.prepare()
  def replace(value,objects):
   p=self.root/'fault-control.lock';p.rename(self.root/'retained-lock');p.touch(mode=0o600)
  with self.assertRaises(Rejected):self.j.commit(r,self.evidence(),boot='synthetic boot',precommit=replace)
  self.assertFalse((self.root/M.RECEIPT).exists());self.assertIsNone(self.j._locked_acquisition)
 def test_cancel_precedes_validator_and_does_not_publish(self):
  r=self.prepare();self.j.cancel();calls=[]
  with self.assertRaises(Rejected):self.j.commit(r,self.evidence(),boot='synthetic boot',precommit=lambda *a:calls.append(1))
  self.assertEqual(calls,[]);self.assertFalse((self.root/M.RECEIPT).exists())
