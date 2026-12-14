"""Actual held journal post-yield/release boundaries close the read first."""
import unittest
from unittest.mock import patch
import test_recovery_dispatch_reentry as fixture
from bridge.mac_local import maintenance_admission as M,maintenance_recovery as R,fs_identity as F,fault_control as FC
from bridge.mac_local.health import budget
class LockedNamespaceExit(unittest.TestCase):
 def test_actual_postyield_and_postrelease_cancellation(self):
  f=fixture.RecoveryDispatch('test_actual_pending_runner_dependency_success_without_core');f.setUp();self.addCleanup(f.doCleanups)
  for boundary in ('postyield','postrelease'):
   after=[False];seen=[];original=M.poll
   def cancel():
    held=FC._HELD_CONTROL.get() is not None
    if after[0] and ((boundary=='postyield' and held) or (boundary=='postrelease' and not held)):
     self.assertIsNone(F._NAMESPACE_ACTIVE.get());seen.append(boundary);raise InterruptedError(boundary)
    return original()
   with patch.object(M,'poll',cancel),budget(seconds=15,session=f.runner.health),self.assertRaisesRegex(InterruptedError,boundary):
    with f.m.locked():
     self.assertTrue(R.command_inventory(f.tree));self.assertIsNone(F._NAMESPACE_ACTIVE.get());after[0]=True
   self.assertEqual(seen,[boundary]);self.assertIsNone(FC._HELD_CONTROL.get())
  f.unchanged()
