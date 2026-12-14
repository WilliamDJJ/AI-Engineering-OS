"""Actual ordinary-stop entry; fake platform clock/status, never native bootout."""
import copy,json,sys,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from native_fixture import Fixture,Boundary
from bridge.mac_local import lifecycle as L,evolution as E
from bridge.mac_local.local import Rejected
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

class Clock:
    def __init__(self):self.at=0
    def monotonic(self):return self.at
    def sleep(self,n):self.at+=n

class Delayed(Boundary):
    def __init__(self,base,delay=0,code=0,error=None):
        super().__init__();self.entry=base.entry;self.running=True;self.delay=delay;self.code=code;self.error=error;self.clock=Clock();self.called_at=None
    def call(self,verb,target):
        self.calls.append(verb)
        if verb=='bootout':
            self.called_at=self.clock.at
            if self.error:raise self.error
            return {'returncode':self.code,'stdout':'bounded system output','stderr':'synthetic native error' if self.code else ''}
        if verb=='print':
            absent=self.called_at is not None and self.clock.at-self.called_at>=self.delay
            return {'returncode':113 if absent else 0,'absent':absent,'pid':None,**({} if absent else self.entry),'stdout':'changing counter '+str(len(self.calls)),'stderr':''}
        raise AssertionError('Unexpected mutation '+verb)

@unittest.skipUnless(sys.platform=='darwin','Real APFS isolated consumers')
class StopConfirmation(unittest.TestCase):
    def setUp(self):
        self.f=Fixture();self.f.apply();self.f.service('install',milestones=self.f.milestone_refs)
        self.before=E.snapshot(self.f.layout.domain_root,self.f.config['identity_contract'],deployment=self.f.deployment)
    def tearDown(self):self.f.close()
    def use(self,**kw):self.f.boundary=Delayed(self.f.boundary,**kw);return self.f.boundary
    def command(self,verb):
        with patch.object(L,'time',self.f.boundary.clock):return self.f.service(verb)
    def unchanged(self):
        after=E.snapshot(self.f.layout.domain_root,self.f.config['identity_contract'],deployment=self.f.deployment)
        self.assertEqual(after['tables'],self.before['tables'])
        self.assertEqual(after['db_identity'],self.before['db_identity'])
    def test_delayed_confirmation_one_bootout_and_exact_record(self):
        b=self.use(delay=1.25);result=self.command('stop')
        self.assertTrue(result['confirmed']);self.assertGreaterEqual(len(result['observations']),6)
        self.assertEqual(b.clock.at,1.25);self.assertEqual(b.calls.count('bootout'),1)
        self.assertEqual(result['effect']['stdout'],'bounded system output');self.assertFalse(result['application_transaction_performed'])
        self.assertTrue(self.command('stop')['already_absent']);self.assertEqual(b.calls.count('bootout'),1);self.unchanged()
    def test_timeout_preserves_intent_then_same_intent_reconcile_no_repeat(self):
        b=self.use(delay=30)
        with self.assertRaisesRegex(Rejected,'deadline'):self.command('stop')
        tree=self.f.layout.domain_root;intent=E.read(tree/'control/00000001-intent.json');failure=(tree/'control/00000001-failure.json').read_bytes()
        self.assertEqual(b.clock.at,15);self.assertEqual(b.calls.count('bootout'),1)
        with self.assertRaisesRegex(Rejected,'Unresolved'):self.command('stop')
        with self.assertRaises(Rejected):self.command('reconcile')
        b.clock.at=30;result=self.command('reconcile');self.assertEqual(result['sequence'],intent['sequence']);self.assertTrue(result['reconciled'])
        self.assertEqual(b.calls.count('bootout'),1);self.assertEqual(failure,(tree/'control/00000001-failure.json').read_bytes());self.unchanged()
    def test_nonzero_is_not_success_even_if_absence_then_explicit_reconcile(self):
        b=self.use(code=5)
        with self.assertRaisesRegex(Rejected,'command failed'):self.command('stop')
        tree=self.f.layout.domain_root;raw=(tree/'control/00000001-failure.json').read_bytes();self.assertIn(b'synthetic native error',raw)
        result=self.command('reconcile');self.assertEqual(result['effect']['returncode'],5);self.assertTrue(result['reconciled']);self.assertEqual(b.calls.count('bootout'),1);self.unchanged()
    def test_subprocess_timeout_retains_partial_output_without_retry(self):
        b=self.use(delay=30,error=subprocess.TimeoutExpired(['synthetic-bootout'],15,output=b'partial output',stderr=b'partial error'))
        with self.assertRaises(subprocess.TimeoutExpired):self.command('stop')
        failure=E.read(self.f.layout.domain_root/'control/00000001-failure.json');self.assertEqual(failure['error']['stderr'],'partial error');self.assertFalse(failure['confirmed'])
        with self.assertRaises(Rejected):self.command('stop')
        b.clock.at=31;self.command('reconcile');self.assertEqual(b.calls.count('bootout'),1);self.unchanged()
    def test_owned_label_root_config_and_loaded_entry_denied_without_bootout(self):
        b=self.use();owner=self.f.layout.domain_root/'service-owner.json';raw=owner.read_bytes()
        for delta in ({'label':'foreign'},{'root_identity':[0,0]},{'config_sha256':'0'*64}):
            owner.write_bytes(encode({**json.loads(raw),**delta}))
            with self.assertRaises(Rejected):self.command('stop')
        owner.write_bytes(raw)
        for key,value in (('plist_path','/foreign'),('program','/foreign'),('arguments',['foreign'])):
            old=b.entry.copy();b.entry[key]=value
            # Fixture normally supplies correct synthetic entry; call real service directly.
            with patch.object(L,'time',b.clock),self.assertRaises(Rejected):L.service_command(self.f.path,'stop',reader=self.f.reader,layout=self.f.layout,boundary=b,deployment=self.f.deployment)
            b.entry=old
        self.assertEqual(b.calls.count('bootout'),0);self.unchanged()
    def test_pid_reuse_between_intent_and_effect_denied(self):
        b=self.use();original=b.call
        def pid(verb,target):
            value=original(verb,target)
            if verb=='print':value['pid']=123456
            return value
        b.call=pid;args=b.entry['arguments']
        with patch.object(L,'process_identity',side_effect=['start-A '+' '.join(args),'start-B '+' '.join(args)]),self.assertRaisesRegex(Rejected,'changed before'):self.command('stop')
        self.assertEqual(b.calls.count('bootout'),0);self.unchanged()
    def test_failure_record_write_failure_still_holds_original_intent(self):
        b=self.use(code=5);from bridge.mac_local.domain import OwnedTree
        old=OwnedTree.write
        def fail(tree,name,raw,**kw):
            if name.endswith('-failure.json'):raise OSError('isolated disk failure')
            return old(tree,name,raw,**kw)
        with patch.object(OwnedTree,'write',fail),self.assertRaises(OSError):self.command('stop')
        with self.assertRaises(Rejected):self.command('stop')
        self.assertEqual(self.command('reconcile')['effect']['returncode'],5);self.assertEqual(b.calls.count('bootout'),1);self.unchanged()
    def test_foreign_pending_intent_reconciliation_rejects(self):
        b=self.use(code=5)
        with self.assertRaises(Rejected):self.command('stop')
        p=self.f.layout.domain_root/'control/00000001-intent.json';raw=p.read_bytes();p.write_bytes(encode({**json.loads(raw),'label':'foreign'}))
        with self.assertRaisesRegex(Rejected,'binding'):self.command('reconcile')
        p.write_bytes(raw);self.assertEqual(b.calls.count('bootout'),1)
    def test_native_boundary_preserves_stderr_and_bounded_timeout(self):
        b=L.NativeLaunchctl()
        with patch.object(L,'coordinator_mutation'),patch.object(L.subprocess,'run',return_value=SimpleNamespace(returncode=5,stdout=b'out',stderr=b'error')) as call:
            result=b.call('bootout','synthetic',timeout=2)
            self.assertEqual(result,{'returncode':5,'stdout':'out','stderr':'error'});self.assertEqual(call.call_args.kwargs['timeout'],2)

    def test_absent_platform_with_retained_writer_does_not_commit_or_restart(self):
        b=self.use();probe=E.writer_probe
        from contextlib import contextmanager
        @contextmanager
        def busy(root):raise BlockingIOError('synthetic retained child writer');yield
        with patch.object(E,'writer_probe',busy),self.assertRaises(Rejected):self.command('stop')
        result=self.f.layout.domain_root/'control/00000001-result.json';self.assertFalse(result.exists())
        with patch.object(E,'writer_probe',busy):
            for verb in ('reconcile','start'):
                with self.subTest(verb=verb),self.assertRaises(Rejected):self.command(verb)
        self.assertFalse(result.exists());self.assertEqual(b.calls.count('bootout'),1);self.assertNotIn('bootstrap',b.calls)
        self.assertTrue(self.command('reconcile')['confirmed']);self.assertEqual(b.calls.count('bootout'),1);self.unchanged()
    def test_mainpid_zero_remaining_child_delays_confirmation(self):
        b=self.use(delay=30)
        # MainPID=None remains loaded until fake cgroup child empties; exact
        # SystemdUser property/cgroup production adapter is covered separately.
        with self.assertRaises(Rejected):self.command('stop')
        self.assertFalse((self.f.layout.domain_root/'control/00000001-result.json').exists())
        b.clock.at=30;self.assertTrue(self.command('reconcile')['confirmed']);self.assertEqual(b.calls.count('bootout'),1)
        self.unchanged()
