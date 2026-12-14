"""Maintenance preparation requires an actually stopped synthetic predecessor."""
import unittest
from unittest.mock import patch
from bridge.mac_local import evolution as E
from bridge.mac_local.local import Rejected
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

class ReviewTransition(unittest.TestCase):
    def test_corrected_inventory_does_not_bypass_stopped_predecessor(self):
        from test_installed_evolution import InstalledEvolution
        from test_review_inventory import ReviewInventory
        from native_fixture import Fixture
        f=Fixture(enroll=False);self.addCleanup(f.close)
        evolution=InstalledEvolution();evolution.f=f;evolution.revision_four()
        inventory=ReviewInventory();inventory.setUp();self.addCleanup(inventory.doCleanups)
        inventory.reader.deployment=f.deployment
        inventory.row.update(agent_id=f.deployment.binding('reviewer'),issue_id=f.deployment.binding('coordination_issue'),runtime_id=f.deployment.binding('runtime'))
        _,raw=inventory.inventory();reads=[];comment=f.reader.comment
        def observe(ref):
            inventory.verify(raw);reads.append(ref['comment_id']);return comment(ref)
        before=E.snapshot(f.layout.domain_root,deployment=f.deployment);old_config=f.path.read_bytes()
        f.boundary.running=True
        with patch.object(f.reader,'comment',side_effect=observe):
            with self.assertRaisesRegex(Rejected,'stopped'):evolution.advance(4,True)
            self.assertTrue(reads)
            self.assertEqual(E.read(f.config['predecessor']['path']),__import__('json').loads(old_config))
            self.assertEqual(E.snapshot(f.layout.domain_root,deployment=f.deployment)['tables'],before['tables'])
            f.boundary.running=False  # External platform absence, not a product stop.
            plan=E.prepare(f.config,f.reader,boundary=f.boundary,deployment=f.deployment)
        self.assertEqual(plan['before_revision'],4);self.assertEqual(plan['after_revision'],5)
        self.assertEqual(plan['before']['tables'],before['tables'])
        self.assertNotIn('bootout',f.boundary.calls)
        self.assertEqual(E.snapshot(f.layout.domain_root,deployment=f.deployment)['tables'],before['tables'])

if __name__=='__main__':unittest.main()
