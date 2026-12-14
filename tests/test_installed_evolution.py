"""Actual installed closure -> revision4 -> schema4 revision5; mock evidence only."""
import copy
import json
from pathlib import Path
import plistlib
import sys
import unittest
from unittest.mock import patch
from native_fixture import Fixture
from bridge.mac_local import evolution as E,identity_upgrade as U
from bridge.mac_local.admission import digest
from bridge.mac_local.domain import source_identity,candidate_source_identity
from bridge.mac_local.installation import record,argv,verify
from bridge.mac_local.local import Rejected
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha

@unittest.skipUnless(sys.platform=='darwin' and sys.prefix!=sys.base_prefix,'Requires an actual copied installed macOS environment')
class InstalledEvolution(unittest.TestCase):
    def setUp(self):self.f=Fixture(enroll=False)
    def tearDown(self):self.f.close()
    def advance(self,schema=3,installed=False):
        f=self.f;old=copy.deepcopy(f.config);oldpath=f.path;revision=old['revision']+1
        folder=f.base/'configs'/('revision-'+str(revision));folder.mkdir();f.path=folder/('config-v'+str(revision)+'.json')
        c=copy.deepcopy(old);c.update(schema_version=schema,revision=revision,review=None,config_path=str(f.path),evolution_plan=str(folder/'evolution-plan.json'),predecessor={'path':str(oldpath),'file_sha256':sha(oldpath.read_bytes()),'config_sha256':digest(old),'runtime_source_sha256':old['source_sha256'],'candidate_source_sha256':old['candidate_source_sha256'],'review':old['review']})
        if installed:
            dep=f.base/'deployment.json';dep.write_bytes(f.deployment.encoded);c['deployment']={'path':str(dep),'sha256':sha(dep.read_bytes())}
            # This is synthetic review input, not a native acceptance marker.
            release=f.base/'fixture-release.json';release.write_bytes(encode({'scope':'ISOLATED_TEST','installed_source':source_identity()}))
            c['installation']=record(wheel_sha256='f'*64,release_manifest=release)
            c['service'].update(interpreter=c['installation']['interpreter'],interpreter_sha256=c['installation']['files'][c['installation']['interpreter']],program='bridge.mac_local.runner')
            c['service_transition']={'kind':'INSTALLED_RUNTIME'}
            before=E.snapshot(c['root'],deployment=f.deployment)
            c['identity_contract']=U.build(c,before,before,system_root=f.base,deployment=f.deployment)
            c['identity_contract']['baseline_sha256']=digest(E.snapshot(c['root'],c['identity_contract'],deployment=f.deployment))
        f.config=c;f.plan=E.prepare(c,f.reader,boundary=f.boundary,deployment=f.deployment)
        Path(c['evolution_plan']).write_bytes(encode(f.plan))
        marker='AIEB-INSTALL-EVOLUTION-V1' if schema==4 else 'AIEB-M4-EVOLUTION-V1'
        c['review']=f.reader.add(marker,E.review_binding(c,f.plan,deployment=f.deployment));f.path.write_bytes(encode(c))
    def revision_four(self):
        f=self.f;f.apply()
        for _ in range(3):self.advance();f.apply()
        f.service('install',milestones=f.milestone_refs)
        self.assertEqual(f.config['revision'],4)
    def test_installed_successor_every_write_boundary_replay_and_ancestor(self):
        f=self.f;self.revision_four();before=E.snapshot(f.layout.domain_root,deployment=f.deployment)
        self.advance(4,True)
        self.assertEqual(f.config['revision'],5);self.assertEqual(verify(f.config)['source_sha256'],source_identity())
        for point in ('intent','identity-backup-copy','identity-backup-receipt','identity-enrollment','blobs','transaction','commit','owner-intent','owner-plist','owner-projection'):
            def stop(at):
                if at==point:raise InterruptedError(point)
            # The same accepted operation progresses through successive boundaries.
            with self.assertRaises(InterruptedError,msg=point):f.apply(checkpoint=stop)
            with self.assertRaises(Rejected,msg='Admission must remain closed at '+point):f.reopen()
        from bridge.mac_local.domain import OwnedTree
        original=OwnedTree.write
        def interrupted_result(tree,relative,raw,**kw):
            if relative=='evolution/'+f.plan['operation_id']+'/result.json':raise InterruptedError('result write')
            return original(tree,relative,raw,**kw)
        with patch.object(OwnedTree,'write',interrupted_result),self.assertRaises(InterruptedError):f.apply()
        with self.assertRaises(Rejected):f.reopen()
        result=f.apply();self.assertTrue(result['preserved']);self.assertEqual(result,f.apply())
        E.check_preserved(before,f.layout.domain_root,deployment=f.deployment)
        owner=E.read(f.layout.domain_root/'service-owner.json');plist=plistlib.loads(Path(owner['plist']).read_bytes())
        self.assertEqual(plist['ProgramArguments'],argv(f.config));self.assertIn('-I',plist['ProgramArguments'])
        f.reopen();before_effects=f.fake.read()['effects'].copy()
        for r in f.domain.store.db.execute('SELECT id FROM requests').fetchall():
            row=f.domain.store.request(r['id']);self.assertEqual(row['receipt'],f.domain.store.request(r['id'])['receipt']);f.workflow.publish(r['id'])
        self.assertEqual(before_effects,f.fake.read()['effects'])
        configs,plans=E.chain(f.layout.domain_root,f.config,f.domain.store.db);ancestor=next(c for c in configs.values() if c.get('revision',0)==4)
        with self.assertRaises(Rejected):f.domain.admission.ancestor(digest(ancestor),'projects','new-record',{})
    def test_revision_five_to_six_new_environment_preserves_enrollment(self):
        import shutil,subprocess,hashlib
        f=self.f;self.revision_four();self.advance(4,True);f.apply()
        old_config=f.path.read_bytes();identity=(f.layout.domain_root/'identity-v1.json').read_bytes()
        before=E.snapshot(f.layout.domain_root,f.config['identity_contract'],deployment=f.deployment)
        (f.base/'evidence-rows.json').write_bytes(encode(f.reader.rows))
        target=f.base/'successor-venv';shutil.copytree(sys.prefix,target,symlinks=True)
        helper=Path(__file__).with_name('upgrade_probe.py');cli=target/'bin/ai-engineering-os'
        cp=subprocess.run([str(cli),'run-script','--path',str(helper),'--sha256',hashlib.sha256(helper.read_bytes()).hexdigest(),str(f.base),str(f.path)],capture_output=True,text=True,timeout=60)
        self.assertEqual(cp.returncode,0,cp.stderr);value=json.loads(cp.stdout);self.assertEqual(value['revision'],6);self.assertFalse(value['new_backup'])
        self.assertEqual(old_config,f.path.read_bytes());self.assertEqual(identity,(f.layout.domain_root/'identity-v1.json').read_bytes())
        after=E.snapshot(f.layout.domain_root,f.config['identity_contract'],deployment=f.deployment)
        for table in ('projects','requests','effects'):self.assertEqual(before['tables'][table],after['tables'][table])
        self.assertEqual(before['tables']['admission_revisions'],after['tables']['admission_revisions'][:-1])
        self.assertEqual(before['db_identity'],after['db_identity']);self.assertEqual(before['lock_identity'],after['lock_identity'])

    def test_installed_cli_stop_timeout_reconciles_original_intent(self):
        from bridge.mac_local import lifecycle as L
        from bridge.mac_local.__main__ import run,parser
        from bridge.mac_local.admission import load_admission
        from test_stop_confirmation import Delayed
        f=self.f;self.revision_four();self.advance(4,True);f.apply();f.service('status')
        f.boundary=Delayed(f.boundary,delay=30)
        def load(path,**kw):return load_admission(path,reader=f.reader,layout=f.layout,deployment=f.deployment)
        before=E.snapshot(f.layout.domain_root,f.config['identity_contract'],deployment=f.deployment)
        stop=parser().parse_args(['service','stop','--config',str(f.path)])
        reconcile=parser().parse_args(['service','reconcile','--config',str(f.path)])
        # The actual installed parser/source/admission/ownership remain connected;
        # only remote author inventory, platform transport and clock are synthetic.
        class SyntheticBoundary:
            def __new__(cls):return f.boundary
        with patch.object(L,'load_admission',side_effect=load),patch.object(L,'NativeLaunchctl',SyntheticBoundary),patch.object(L,'time',f.boundary.clock):
            with self.assertRaisesRegex(Rejected,'deadline'):run(stop)
            with self.assertRaises(Rejected):run(stop)
            f.boundary.clock.at=30;result=run(reconcile)
        self.assertTrue(result['reconciled']);self.assertEqual(result['sequence'],1);self.assertEqual(f.boundary.calls.count('bootout'),1)
        after=E.snapshot(f.layout.domain_root,f.config['identity_contract'],deployment=f.deployment)
        self.assertEqual(before['tables'],after['tables'])

    def test_installed_tamper_stale_review_and_real_cli_draft(self):
        f=self.f;self.revision_four();self.advance(4,True)
        changed=copy.deepcopy(f.config);changed['installation']['wheel_sha256']='0'*64
        with self.assertRaises(Rejected):E.historical(changed,f.reader,deployment=f.deployment)
        changed=copy.deepcopy(f.config);changed['service']['cwd']=str(f.base)
        with self.assertRaises(Rejected):E.validate_successor(changed,deployment=f.deployment)
        f.apply();item=f.config['canary_requests'][0];root=Path(f.config['lanes'][0]['root']);rel='.ai/frontend/m4-canary-create-discussion.json'
        from bridge.mac_local.domain import OwnedTree
        from bridge.mac_local.fixtures import discussion
        OwnedTree(root).write(rel,encode(discussion()))
        from bridge.mac_local.__main__ import run,parser
        from bridge.mac_local.admission import load_admission
        args=parser().parse_args(['canary-draft','--config',str(f.path),'--request-id',item['request_id'],'--input-relative',rel])
        def load(path,**kw):return load_admission(path,reader=f.reader,layout=f.layout,deployment=f.deployment)
        # Installed -I/-B environment and installation verify remain real; only
        # native evidence reads are replaced by the isolated author inventory.
        with patch('bridge.mac_local.admission.load_admission',side_effect=load):
            first=run(args);self.assertEqual(first,run(args));self.assertFalse(first['execution_approved'])
        for name in ('deployment','installation'):
            bad=copy.deepcopy(f.config)
            if name=='deployment':bad[name]['sha256']='0'*64
            else:bad[name]['package_manifest_sha256']='0'*64
            with self.assertRaises(Rejected):f.permit().__class__(bad,f.reader,layout=f.layout,deployment=f.deployment)

if __name__=='__main__':unittest.main()
