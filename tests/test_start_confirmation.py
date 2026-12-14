"""F3 real immediate/reconcile entries; isolated authority, process and platform."""
import json,sys,unittest
from unittest.mock import patch
from native_fixture import Fixture
from bridge.mac_local import lifecycle as L,evolution as E,platform_service as P,fs_identity as F
from bridge.mac_local.local import Rejected
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

@unittest.skipUnless(sys.platform=='darwin','APFS fixture; Linux boundaries covered separately')
class StartConfirmation(unittest.TestCase):
    def setUp(self):
        self.f=Fixture();self.f.apply();self.f.service('install',milestones=self.f.milestone_refs)
        self.args=self.f.boundary.entry['arguments'];self.process='synthetic-start-A '+' '.join(self.args)
        self.before=E.snapshot(self.f.layout.domain_root,self.f.config['identity_contract'],deployment=self.f.deployment)
    def tearDown(self):self.f.close()
    def command(self,verb):
        f=self.f
        return L.service_command(f.path,verb,reader=f.reader,layout=f.layout,boundary=f.boundary,deployment=f.deployment)
    def pending(self):
        self.f.boundary.uncertain=True
        with self.assertRaisesRegex(Rejected,'uncertain'):self.command('start')
    def retained(self):
        self.assertFalse((self.f.layout.domain_root/'control/00000001-result.json').exists())
        self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)
        self.assertEqual(E.snapshot(self.f.layout.domain_root,self.f.config['identity_contract'],deployment=self.f.deployment)['tables'],self.before['tables'])
    def test_original_foreign_entry_reproduction(self):
        self.pending();self.f.boundary.entry.update(program='/foreign/executable',arguments=['foreign'],plist_path='/foreign/entry.plist')
        with self.assertRaises(Rejected):self.command('reconcile')
        self.retained()
    def test_each_foreign_field_immediate_then_same_intent_valid_reconcile(self):
        for key,value in [('program','/foreign'),('arguments',['foreign']),('plist_path','/foreign')]:
            with self.subTest(key=key):
                # Each iteration has an independent isolated start intent.
                if (self.f.layout.domain_root/'control/00000001-intent.json').exists():self.f.close();self.setUp()
                original=dict(self.f.boundary.entry);self.f.boundary.entry[key]=value
                with patch.object(L,'process_identity',return_value=self.process),self.assertRaises(Rejected):self.command('start')
                self.retained();self.f.boundary.entry=original
                with patch.object(L,'process_identity',return_value=self.process):r=self.command('reconcile')
                self.assertTrue(r['confirmed']);self.assertEqual(r['sequence'],1);self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)
    def test_malformed_pid_absence_and_wrong_process_do_not_resolve(self):
        self.pending();original=self.f.boundary.call
        for pid in (None,True,0,-1,'321'):
            with self.subTest(pid=pid):
                def malformed(op,target):
                    v=original(op,target)
                    if op=='print':v['pid']=pid
                    return v
                with patch.object(self.f.boundary,'call',side_effect=malformed),self.assertRaises(Rejected):self.command('reconcile')
        with patch.object(L,'process_identity',return_value='foreign process'),self.assertRaises(Rejected):self.command('reconcile')
        self.f.boundary.running=False
        with self.assertRaises(Rejected):self.command('reconcile')
        self.retained()
    def test_process_reuse_during_confirmation_rejected(self):
        self.pending()
        with patch.object(L,'process_identity',side_effect=[self.process,'synthetic-start-B '+' '.join(self.args)]),self.assertRaisesRegex(Rejected,'incarnation'):self.command('reconcile')
        self.retained()
    def test_saved_observation_survives_result_write_failure_and_rejects_retarget(self):
        self.pending();write=OwnedTree.write
        def fail(tree,name,*a,**kw):
            if name.endswith('-result.json'):raise OSError('isolated result interruption')
            return write(tree,name,*a,**kw)
        with patch.object(L,'process_identity',return_value=self.process),patch.object(OwnedTree,'write',fail),self.assertRaises(OSError):self.command('reconcile')
        self.retained()
        with patch.object(L,'process_identity',return_value='synthetic-start-B '+' '.join(self.args)),self.assertRaisesRegex(Rejected,'retarget'):self.command('reconcile')
        with patch.object(L,'process_identity',return_value=self.process):self.assertTrue(self.command('reconcile')['confirmed'])
        self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)
    def test_generation_status_mismatch_rejected(self):
        self.pending();f=self.f
        sample={'domain':{'domain_id':f.config['domain_id'],'generation':99},'revision':f.config['revision'],'source_sha256':f.config['source_sha256'],'pid':321,'process_identity':self.process,'boot_identity':P.boot_identity(),'lock_identity':F.runtime(f.layout.domain_root/'runner.lock'),'health':{'instance_id':'00000000-0000-4000-8000-000000000001'}}
        (f.layout.domain_root/'runner-status.json').write_bytes(encode(sample))
        with patch.object(L,'process_identity',return_value=self.process),self.assertRaisesRegex(Rejected,'generation'):self.command('reconcile')
        self.retained()
    def test_valid_immediate_and_interrupted_restart_without_duplicate_mutation(self):
        with patch.object(L,'process_identity',return_value=self.process):
            self.assertTrue(self.command('start')['confirmed'])
            manager=L.controller(self.f.path,reader=self.f.reader,layout=self.f.layout,boundary=self.f.boundary,deployment=self.f.deployment)
            self.f.boundary.uncertain=True
            with self.assertRaises(Rejected):manager.operation('kickstart')
            with self.assertRaises(Rejected):manager.operation('kickstart')
            self.assertTrue(self.command('reconcile')['confirmed'])
        self.assertEqual(self.f.boundary.calls.count('kickstart'),1)

    def test_expired_confirmation_never_publishes_success(self):
        self.pending()
        from types import SimpleNamespace
        from unittest.mock import Mock
        with patch.object(L,'process_identity',return_value=self.process),patch.object(L,'time',SimpleNamespace(monotonic=Mock(side_effect=[0,1,16]))),self.assertRaisesRegex(Rejected,'expired'):self.command('reconcile')
        self.retained()

    def sample(self,**change):
        f=self.f
        value={'domain':{'domain_id':f.config['domain_id'],'generation':f.config['generation']},'revision':f.config['revision'],'source_sha256':f.config['source_sha256'],'pid':321,'process_identity':self.process,
               'boot_identity':change['boot_identity'] if 'boot_identity' in change else P.boot_identity(),
               'lock_identity':F.runtime(f.layout.domain_root/'runner.lock'),'health':{'instance_id':'00000000-0000-4000-8000-000000000001'}}
        value.update(change);return value
    def status(self,value):
        OwnedTree(self.f.layout.domain_root).write('runner-status.json',encode(value),replace=True)
    def test_first_valid_status_arrives_during_original_proof_publication(self):
        write=OwnedTree.write
        def arrive(tree,name,*a,**kw):
            out=write(tree,name,*a,**kw)
            if name.endswith('-start-observation.json'):self.status(self.sample())
            return out
        with patch.object(L,'process_identity',return_value=self.process),patch.object(OwnedTree,'write',arrive):
            self.assertTrue(self.command('start')['confirmed'])
        proof=E.read(self.f.layout.domain_root/'control/00000001-start-observation.json');self.assertIsNone(proof['runner'])
        self.assertIsNotNone(E.read(self.f.layout.domain_root/'control/00000001-runner-observation.json'))
        self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)
    def test_stale_previous_process_status_becomes_current_without_retarget(self):
        self.status(self.sample(pid=222,process_identity='previous-process'))
        write=OwnedTree.write
        def arrive(tree,name,*a,**kw):
            out=write(tree,name,*a,**kw)
            if name.endswith('-start-observation.json'):self.status(self.sample())
            return out
        with patch.object(L,'process_identity',return_value=self.process),patch.object(OwnedTree,'write',arrive):self.assertTrue(self.command('start')['confirmed'])
        self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)
    def test_result_interruption_first_status_arrival_reconciles_original_null_proof(self):
        write=OwnedTree.write
        def interrupt(tree,name,*a,**kw):
            if name.endswith('-result.json'):
                self.status(self.sample());raise OSError('result interruption with first status')
            return write(tree,name,*a,**kw)
        with patch.object(L,'process_identity',return_value=self.process),patch.object(OwnedTree,'write',interrupt),self.assertRaises(OSError):self.command('start')
        p=self.f.layout.domain_root/'control/00000001-start-observation.json';old=p.read_bytes();self.assertIsNone(E.read(p)['runner'])
        with patch.object(L,'process_identity',return_value=self.process):self.assertTrue(self.command('reconcile')['confirmed'])
        self.assertEqual(p.read_bytes(),old);self.assertEqual(self.f.boundary.calls.count('bootstrap'),1)
    def test_witnessed_instance_is_immutable_across_failed_result_reentry(self):
        self.status(self.sample());write=OwnedTree.write
        def interrupt(tree,name,*a,**kw):
            if name.endswith('-result.json'):raise OSError('result interruption')
            return write(tree,name,*a,**kw)
        with patch.object(L,'process_identity',return_value=self.process),patch.object(OwnedTree,'write',interrupt),self.assertRaises(OSError):self.command('start')
        for delta in ({'health':{'instance_id':'00000000-0000-4000-8000-000000000002'}},{'domain':{'domain_id':self.f.config['domain_id'],'generation':99}},{'pid':222,'process_identity':'previous-process'}):
            self.status(self.sample(**delta))
            with patch.object(L,'process_identity',return_value=self.process),self.assertRaises(Rejected):self.command('reconcile')
            self.retained()
        self.status(self.sample())
        with patch.object(L,'process_identity',return_value=self.process):self.assertTrue(self.command('reconcile')['confirmed'])
