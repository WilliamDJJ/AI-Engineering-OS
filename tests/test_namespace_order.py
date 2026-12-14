"""Real source/APFS traversal order, with a passive per-entry poll recorder.

These controls do not claim installed Runner or complete-history acceptance.
The recorder calls the real poll; filesystem readers and identities are real.
"""
import hashlib, json, sys, tempfile, unittest, uuid
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import fs_identity as F, maintenance_recovery as R
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.health import budget

class NamespaceOrder(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()/'native';self.root.mkdir(mode=0o700)
        self.tree=OwnedTree(self.root)

    def populate(self, folders=F._NamespaceRead.FOLDERS, wide=False):
        for folder in folders:
            base=self.root/folder;base.mkdir(mode=0o700)
            for rel in ('z', 'aa/leaf', 'a', 'aa/nested/leaf', 'ab/leaf'):
                p=base/rel;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                p.write_bytes((folder+'/'+rel).encode())
            if wide:
                for i in range(20):
                    p=base/('d%02d'%i);p.mkdir(mode=0o700);(p/'value').write_bytes(b'v')

    def observed(self, action):
        entries=[];calls=[];poll=R.poll
        def record():
            frame=sys._getframe(1);calls.append(frame.f_code.co_name)
            if frame.f_code in (R._command_inventory_original.__code__,F._NamespaceRead.collect.__code__):
                entries.append(str(frame.f_locals['path'].relative_to(self.root)))
            return poll()
        with patch.object(R,'poll',record),budget(seconds=15):value=action()
        self.assertIsNone(F._NAMESPACE_ACTIVE.get())
        return value,entries,calls

    def compare(self):
        baseline,old,bc=self.observed(lambda:R._command_inventory_original(self.tree))
        current,new,cc=self.observed(lambda:R.command_inventory(self.tree))
        self.assertEqual(new,old)
        self.assertEqual(current,baseline)
        self.assertEqual(cc.count('finish'),1)
        print(json.dumps({'case':self.id(),'original_entries':old,'current_entries':new,'current_callback_callers':cc}))
        return old

    def test_all_four_namespaces_and_recursive_directory_leaf_order(self):
        self.populate();order=self.compare()
        self.assertEqual([p for p in order if p.endswith('/a')], [f+'/a' for f in F._NamespaceRead.FOLDERS])
        self.assertLess(order.index('submissions/aa'),order.index('submissions/aa/leaf'))

    def test_absent_and_empty_namespaces(self):
        self.assertEqual(self.compare(),[])
        for f in ('control','evolution'):(self.root/f).mkdir(mode=0o700)
        self.assertEqual(self.compare(),[])
        (self.root/'control/value').write_bytes(b'x')
        self.assertEqual(self.compare(),['control/value'])

    def test_four_namespace_eviction_and_reopen_preserve_order(self):
        self.populate(wide=True);metrics=[];close=F._NamespaceRead.close
        def collect(owner,*args):
            try:return close(owner,*args)
            finally:metrics.append(dict(owner.metrics))
        with patch.object(F._NamespaceRead,'close',collect):self.compare()
        self.assertGreater(metrics[-1]['evictions'],0);self.assertGreater(metrics[-1]['reopens'],0)
        self.assertLessEqual(metrics[-1]['max_directory_fds'],64)

    def test_two_actual_ingress_traversals_match_original(self):
        self.populate();data,expected,_=self.observed(lambda:R._command_inventory_original(self.tree))
        annex={'root':str(self.root),'operation_id':str(uuid.uuid4()),'domain_id':str(uuid.uuid4()),'generation':1}
        ledger={**annex,'schema':1,'routes':list(R.ORDINARY_ROUTES),'authorized_legacy_callers':[],
                'coordinator_commands':[],'domain_commands':data,
                'exclusion_protocol':'SOLE_COORDINATOR_ACCOUNTED_COMMANDS_AND_MEMBER_DIRECT_LEGACY_SUSPENSION'}
        p=self.root.parent/'ingress.json';p.write_bytes(R.canonical_json_bytes(ledger))
        annex.update(ingress={'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()},objects={str(p):F.persistent(p)})
        old,oldseq,_=self.observed(lambda:R.check_ingress(annex,inventory=R._command_inventory_original))
        new,newseq,_=self.observed(lambda:R.check_ingress(annex))
        self.assertEqual(oldseq,expected*2);self.assertEqual(newseq,oldseq);self.assertEqual(new,old)

    def test_cancellation_at_namespace_transition_retains_primary(self):
        self.populate();primary=InterruptedError('NAMESPACE_TRANSITION');seen=[];poll=R.poll
        def cancel():
            frame=sys._getframe(1)
            if frame.f_code is F._NamespaceRead.collect.__code__:
                p=str(frame.f_locals['path'].relative_to(self.root));seen.append(p)
                if p=='control/a':raise primary
            return poll()
        with patch.object(R,'poll',cancel),budget(seconds=15),self.assertRaises(InterruptedError) as got:R.command_inventory(self.tree)
        self.assertIs(got.exception,primary);self.assertIsNone(F._NAMESPACE_ACTIVE.get())
        self.assertTrue(all(p.startswith('submissions/') for p in seen[:-1]))

    def test_mutation_in_later_namespace_prevents_return(self):
        self.populate();poll=R.poll;changed=[]
        def change():
            frame=sys._getframe(1)
            if frame.f_code is F._NamespaceRead.collect.__code__ and str(frame.f_locals['path'].relative_to(self.root))=='control/a':
                (self.root/'submissions/a').write_bytes(b'changed');changed.append(True)
            return poll()
        from bridge.mac_local.local import Rejected
        with patch.object(R,'poll',change),budget(seconds=15),self.assertRaises(Rejected):R.command_inventory(self.tree)
        self.assertEqual(changed,[True]);self.assertIsNone(F._NAMESPACE_ACTIVE.get())

if __name__=='__main__':unittest.main()
