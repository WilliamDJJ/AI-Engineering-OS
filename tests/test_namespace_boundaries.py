"""Remaining callback and cleanup boundaries with real owned descriptors."""
import os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import fs_identity as F,maintenance_recovery as R
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.health import budget
from bridge.mac_local.local import Rejected
class NamespaceBoundaries(unittest.TestCase):
 def test_each_callback_ancestor_alias_type_and_safe_mode(self):
  for at in (1,2,3):
   for action in ('ancestor','ancestor_symlink','case','nfc','fifo','safe_mode'):
    with self.subTest(callback=at,action=action),tempfile.TemporaryDirectory() as tmp:
     parent=Path(tmp).resolve()/'parent';parent.mkdir();root=parent/'native';root.mkdir();folder=root/'control';folder.mkdir(mode=0o700)
     a=folder/'a';a.write_bytes(b'a');(folder/'b').write_bytes(b'b');tree=OwnedTree(root);n=[0];poll=R.poll
     def change():
      n[0]+=1
      if n[0]==at:
       if action in ('ancestor','ancestor_symlink'):
        moved=parent.with_name('retained-parent');parent.rename(moved)
        if action=='ancestor_symlink':parent.symlink_to(moved,target_is_directory=True)
        else:
         parent.mkdir();(parent/'native').mkdir();(parent/'native/control').mkdir();(parent/'native/control/a').write_bytes(b'a');(parent/'native/control/b').write_bytes(b'b')
       elif action=='case':folder.rename(root/'CONTROL')
       elif action=='nfc':a.rename(folder/'e\u0301')
       elif action=='fifo':a.unlink();os.mkfifo(a)
       else:folder.chmod(0o500)
      poll()
     with patch.object(R,'poll',change),budget(seconds=15),self.assertRaises((Rejected,OSError)):R.command_inventory(tree)
     self.assertIsNone(F._NAMESPACE_ACTIVE.get())
     if action=='safe_mode':folder.chmod(0o700)
 def test_late_open_failure_attempts_every_acquired_close(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp).resolve()/'native';root.mkdir();(root/'control').mkdir();(root/'control/a').write_bytes(b'a');opened=[];closed=[];op=os.open;cl=os.close
   def opening(path,*a,**kw):
    if path=='a':raise PermissionError('FINITE_LATE_OPEN_PRIMARY')
    fd=op(path,*a,**kw);opened.append(fd);return fd
   def closing(fd):closed.append(fd);return cl(fd)
   with patch.object(F.os,'open',opening),patch.object(F.os,'close',closing),budget(seconds=15),self.assertRaisesRegex(PermissionError,'LATE_OPEN'):R.command_inventory(OwnedTree(root))
   self.assertEqual(sorted(opened),sorted(closed));self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_context_reset_failure_preserves_primary_and_closes_all(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp).resolve()/'native';root.mkdir();(root/'control').mkdir();(root/'control/a').write_bytes(b'a');actual=F._NAMESPACE_ACTIVE;closed=[];op=os.close
   class Fault:
    def get(self):return actual.get()
    def set(self,value):return actual.set(value)
    def reset(self,token):actual.reset(token);raise OSError('FINITE_RESET_SECONDARY')
   def closing(fd):closed.append(fd);return op(fd)
   with budget(seconds=15),patch.object(F,'_NAMESPACE_ACTIVE',Fault()),patch.object(F.os,'close',closing):
    a=R._namespace_acquisition(OwnedTree(root));owners=list(a.fds.values());primary=ValueError('PRIMARY');a.close(primary)
   self.assertTrue(a.closed);self.assertEqual(sorted(owners),sorted(closed));self.assertIn('RESET_SECONDARY',str(primary.__notes__));self.assertIsNone(actual.get())
