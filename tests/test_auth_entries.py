"""Default reader wiring with synthetic config; no member credential access."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch,Mock
from bridge.mac_local.admission import configured_reader,load_admission,NativeEvidenceReader
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.local import Rejected
from bridge.mac_local.scope import evidence_profile,service_profile_args
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

class Authentication(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve()
        v=Deployment.mock(self.root).value;v.update(mode='NATIVE_MAC',profile='explicit-approved',endpoint='https://synthetic.invalid')
        self.dep=Deployment(encode(v));self.c={'service':{'cli':str(self.root/'multica'),'cli_sha256':'a'*64,'cwd':str(self.root),'profile':'explicit-approved'}}
    def tearDown(self):self.tmp.cleanup()
    def test_context_selection_and_no_fallback(self):
        with patch('bridge.mac_local.scope.task_context',return_value=False):
            self.assertEqual(evidence_profile(self.c['service'],deployment=self.dep),'explicit-approved')
            for v in (None,'','foreign'):
                with self.assertRaises(Rejected):evidence_profile({**self.c['service'],'profile':v},deployment=self.dep)
        with patch('bridge.mac_local.scope.task_context',return_value=True):
            self.assertIsNone(evidence_profile(self.c['service'],deployment=self.dep))
    def test_task_profile_remains_denied_and_explicit_reader_task_path(self):
        with patch.dict('os.environ',{'MULTICA_TASK_ID':'synthetic-task'}):
            with self.assertRaises(Rejected):service_profile_args('explicit-approved',deployment=self.dep)
            self.assertEqual(service_profile_args(None,deployment=self.dep),[])
    def test_actual_default_admission_selects_configured_reader(self):
        p=self.root/'c.json';p.write_bytes(encode(self.c))
        with patch('bridge.mac_local.admission.Deployment.from_config',return_value=self.dep),patch('bridge.mac_local.admission.NativeEvidenceReader') as constructor,patch('bridge.mac_local.admission.Admission') as admission,patch('bridge.mac_local.scope.task_context',return_value=False):
            load_admission(p)
            self.assertEqual(constructor.call_args.kwargs['profile'],'explicit-approved')
            self.assertIs(admission.call_args.args[1],constructor.return_value)
    def test_actual_evolution_prepare_default_reader(self):
        from bridge.mac_local.__main__ import parser,run
        self.c['evolution_plan']=str(self.root/'plan.json')
        p=self.root/'c.json';p.write_bytes(encode(self.c))
        class ReaderSelected(Exception):pass
        # This wiring control ends at prepare, before the real publication
        # contract. An incomplete pretend plan must never enter that contract.
        with patch('bridge.mac_local.deployment.Deployment.from_config',return_value=self.dep),patch('bridge.mac_local.installation.isolated_entry'),patch('bridge.mac_local.admission.NativeEvidenceReader') as constructor,patch('bridge.mac_local.scope.task_context',return_value=False),patch('bridge.mac_local.evolution.prepare',side_effect=ReaderSelected) as prepare:
            with self.assertRaises(ReaderSelected):
                run(parser().parse_args(['evolution','prepare','--config',str(p),'--output-relative','plan.json']))
            self.assertEqual(constructor.call_args.kwargs['profile'],'explicit-approved')
            self.assertIs(prepare.call_args.args[1],constructor.return_value)
            self.assertFalse((self.root/'plan.json').exists())
    def test_containment_default_reader_before_business_read(self):
        from bridge.mac_local.lifecycle import safe_containment
        c={**self.c,'root':str(self.root/'domain')};p=self.root/'c.json';p.write_bytes(encode(c));(self.root/'domain').mkdir()
        boundary=Mock(production=True)
        with patch('bridge.mac_local.lifecycle.Deployment.from_config',return_value=self.dep),patch('bridge.mac_local.evolution.configuration_path',return_value=p),patch('bridge.mac_local.admission.NativeEvidenceReader') as constructor,patch('bridge.mac_local.scope.task_context',return_value=False),patch('bridge.mac_local.evolution.historical',side_effect=Rejected('stop after actual default selection')):
            constructor.return_value.production=True
            with self.assertRaisesRegex(Rejected,'stop after actual'):safe_containment(p,boundary=boundary)
            self.assertEqual(constructor.call_args.kwargs['profile'],'explicit-approved');boundary.call.assert_not_called()

    def test_real_lifecycle_entry_task_denial_precedes_reads_and_platform(self):
        from bridge.mac_local.lifecycle import service_command,NativeLaunchctl
        with patch.dict('os.environ',{'MULTICA_TASK_ID':'synthetic-task'}),patch('bridge.mac_local.lifecycle.subprocess.run') as platform:
            for verb in ('install','start','stop','rollback','reconcile','observe','fault-stop'):
                with self.assertRaisesRegex(Rejected,'Task evidence reads'):service_command(self.root/'missing.json',verb)
            for verb in ('bootstrap','bootout','kickstart'):
                with self.assertRaises(Rejected):NativeLaunchctl().call(verb,'synthetic-label')
            platform.assert_not_called()
