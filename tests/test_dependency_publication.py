"""Real dependency publication precedes scheduling; failed writes never pass."""
import json,unittest
from unittest.mock import patch
import test_recovery_dispatch_reentry as fixture
from bridge.mac_local import maintenance_recovery as R
class DependencyPublication(unittest.TestCase):
 def fixture(self):
  f=fixture.RecoveryDispatch('test_actual_pending_runner_dependency_success_without_core');f.setUp();self.addCleanup(f.doCleanups);return f
 def test_success_is_durable_before_scheduling(self):
  f=self.fixture();original=R.pending_runtime;seen=[]
  def pending(domain):
   sample=json.loads(domain.tree.read('runner-status.json'));seen.append(sample)
   self.assertEqual(sample['health']['check']['state'],'SUCCESS')
   self.assertEqual(sample['health']['instance_id'],f.runner.health.instance)
   self.assertEqual(sample['pid'],f.runner.control_target()['pid'])
   return original(domain)
  with patch.object(R,'pending_runtime',pending):f.runner.evolved_tick()
  self.assertTrue(seen);f.unchanged()
 def test_failed_success_publication_holds_with_first_error(self):
  f=self.fixture();original=f.f.domain.tree.write;failed=[]
  def write(name,raw,**kw):
   if name=='runner-status.json' and json.loads(raw)['health']['check']['state']=='SUCCESS' and not failed:
    failed.append(True);raise OSError('EARLY_SUCCESS_PUBLICATION_PRIMARY')
   return original(name,raw,**kw)
  with patch.object(f.f.domain.tree,'write',write),patch.object(R,'pending_runtime',side_effect=AssertionError('Scheduling after failed publication')):f.runner.evolved_tick()
  self.assertNotEqual(f.runner.health.check['state'],'SUCCESS')
  self.assertTrue(failed);self.assertEqual(f.runner.schedule_reason,'DEPENDENCY_HELD')
  self.assertEqual(f.runner.health.diagnostics['first_failure']['operation'],'STATUS_WRITE');f.unchanged()
