"""Actual source Admission/Evolution/Domain/Runner with inert native metadata only."""
import copy,hashlib,json,os,sys,time,unittest
from pathlib import Path
from metadata_fixture import schema_only_binding
from types import SimpleNamespace
from unittest.mock import patch
import native_fixture
from bridge.mac_local import isolated_runner as X,evolution as E,installation as I,fs_identity as F,lifecycle as L,health as H
from bridge.mac_local.domain import source_identity,candidate_source_identity
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

ROOT=Path(os.environ['ISOLATED_TEST_ROOT']) if 'ISOLATED_TEST_ROOT' in os.environ else None;FACTS=[]
@unittest.skipUnless(ROOT is not None,"Requires prospectively registered ISOLATED_TEST_ROOT")
class ConnectionTests(unittest.TestCase):
    def setUp(self):
        self.base=ROOT/self._testMethodName;self.base.mkdir(mode=0o700)
        class Retained:
            name=str(self.base)
            def cleanup(self):pass
        scope=H.deadline_scope(seconds=15,category='SOURCE_CONNECTED_FIXTURE');scope.__enter__();self.addCleanup(lambda:scope.__exit__(None,None,None))
        self.f=native_fixture.Fixture.__new__(native_fixture.Fixture)
        self.addCleanup(lambda:self.f.close() if hasattr(self.f,'tmp') else None)
        with patch.object(native_fixture.tempfile,'TemporaryDirectory',return_value=Retained()):native_fixture.Fixture.__init__(self.f)
        self.f.apply();self.f.service('install',milestones=self.f.milestone_refs);f=self.f
        old=copy.deepcopy(f.config);previous=f.path;folder=f.base/'configs/revision-2';folder.mkdir(mode=0o700)
        f.path=folder/'config-v2.json';c=copy.deepcopy(old)
        c.update(schema_version=4,revision=2,review=None,config_path=str(f.path),evolution_plan=str(folder/'evolution-plan.json'),predecessor={'path':str(previous),'file_sha256':hashlib.sha256(previous.read_bytes()).hexdigest(),'config_sha256':E.digest(old),'runtime_source_sha256':old['source_sha256'],'candidate_source_sha256':old['candidate_source_sha256'],'review':old['review']})
        entry=f.base/'test-entry';entry.mkdir(mode=0o700)
        for n in ('runtime.prestart','ai-engineering-os'):(entry/n).write_text('INERT_NATIVE_METADATA_NOT_EXECUTABLE\n');(entry/n).chmod(0o600)
        native={k:str(entry/n) for k,n in [('descriptor','runtime.prestart'),('launcher','ai-engineering-os')]}
        native.update({k+'_sha256':hashlib.sha256(Path(native[k]).read_bytes()).hexdigest() for k in ('descriptor','launcher')});native['objects']={native[k]:F.persistent(Path(native[k])) for k in ('descriptor','launcher')}
        c['installation']={'native_prestart':native,'objects':native['objects'],'interpreter':sys.executable,'package_root':str(Path(__file__).parents[1]/'bridge'),'venv':sys.prefix,'package_manifest_sha256':'a'*64,'release_manifest':{'path':str(f.base/'inert-release'),'sha256':'b'*64},'wheel_sha256':'c'*64}
        c['service'].update(program='bridge.mac_local.runner');c['service_transition']={'kind':'INSTALLED_RUNTIME'}
        dep=f.base/'deployment.json';dep.write_bytes(f.deployment.encoded);dep.chmod(0o600);c['deployment']={'path':str(dep),'sha256':hashlib.sha256(dep.read_bytes()).hexdigest()}
        for n in ('runner-evidence','runner-control'):(f.base/n).mkdir(mode=0o700)
        obj=lambda p:{'path':str(p),'object':F.persistent(p)}
        ref=lambda p:{**obj(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
        start=time.monotonic();end=start+15;ip=folder/'isolated.json'
        value={'schema':2,'kind':X.KIND,'supervision':schema_only_binding(),'config':{'path':str(f.path),'core_sha256':X.core(c)},'fixture':obj(f.base),'root':obj(f.base/'domain'),'genesis':ref(f.base/'domain/domain.json'),'deployment':ref(dep),'evidence':obj(f.base/'runner-evidence'),'control':obj(f.base/'runner-control'),'source_sha256':c['source_sha256'],'native':{k:ref(Path(native[k])) for k in ('descriptor','launcher')},'transport':{'kind':'FINITE_FAKE_READS_V1','root':obj(f.base/'private-service'),'max_calls':128},'timing':{'started':start,'local_end':end,'outer_end':start+35}}
        ip.write_bytes(encode(value));ip.chmod(0o600);ih=hashlib.sha256(ip.read_bytes()).hexdigest();c['isolated_runner']={'path':str(ip),'sha256':ih};f.config=c
        self.install_patch=patch.object(I,'verify',side_effect=lambda config,**kw:config['installation']);self.install_patch.start();self.addCleanup(self.install_patch.stop)
        self.entry_patch=patch.object(I,'require_entry');self.entry_patch.start();self.addCleanup(self.entry_patch.stop)
        proof={'descriptor':native['descriptor'],'sha256':native['descriptor_sha256'],'started':start,'deadline':start+35,'first_budget_consumed':True}
        self.proof_patch=patch.object(sys,'_aieb_native_prestart',proof,create=True);self.proof_patch.start();self.addCleanup(self.proof_patch.stop)
        f.plan=E.prepare(c,f.reader,boundary=f.boundary,deployment=f.deployment);Path(c['evolution_plan']).write_bytes(encode(f.plan))
        c['review']=f.reader.add('AIEB-INSTALL-EVOLUTION-V1',E.review_binding(c,f.plan,deployment=f.deployment));f.path.write_bytes(encode(c));f.path.chmod(0o600)
        for cid,row in f.reader.rows.items():p=f.base/'runner-evidence'/(cid+'.json');p.write_bytes(encode(row));p.chmod(0o600)
        self.ctx=X.load(f.path,ip,ih)
        E.apply(c,f.plan,self.ctx.reader,test=True,boundary=f.boundary,deployment=f.deployment)
        self.addCleanup(lambda:FACTS.append({'case':self._testMethodName,'base':str(self.base),'native_metadata':'INERT_ADAPTER','real_components':['Admission','Evolution','Domain','SQLite','Runner','Session'],'fixture_retained':True,'calls':len(f.fake.calls),'effects':f.fake.read()['effects']}))
    def check_actual_open_runtime_and_callbacks(self):
        d,r=L.open_runtime(self.f.path,isolated=self.ctx)
        try:
            self.assertIs(r.domain,d);self.assertIs(d.recovery_session,r.health);self.assertEqual(d.control_poll,r.poll_control);self.assertEqual(d.mode,'TEST_ONLY');self.assertIsInstance(r.workflow.provider.transport,X.ReadTransport)
        finally:d.close()
    def check_second_writer_refused_then_first_release(self):
        d,r=L.open_runtime(self.f.path,isolated=self.ctx)
        try:
            with self.assertRaises((BlockingIOError,ValueError)):L.open_runtime(self.f.path,isolated=self.ctx)
        finally:d.close()
        d,r=L.open_runtime(self.f.path,isolated=self.ctx);d.close()
    def check_actual_admission_rejects_foreign_reader(self):
        with self.assertRaisesRegex(ValueError,'bound isolated'):L.open_runtime(self.f.path,reader=self.f.reader,layout=self.f.layout,deployment=self.f.deployment,transport_factory=native_fixture.NativeCLI)
    def check_transport_constructor_failure_closes_writer(self):
        first=OSError('TRANSPORT_ACQUIRE')
        with patch.object(X,'ReadTransport',side_effect=first):
            try:L.open_runtime(self.f.path,isolated=self.ctx)
            except OSError as e:self.assertIs(e,first)
            else:self.fail('missing error')
        d,r=L.open_runtime(self.f.path,isolated=self.ctx);d.close()
    def check_context_before_open_rechecks_replaced_genesis(self):
        p=self.base/'domain/domain.json';raw=p.read_bytes();p.rename(p.with_suffix('.retained'));p.write_bytes(raw);p.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'object'):L.open_runtime(self.f.path,isolated=self.ctx)

    def check_actual_transport_and_close_error_identity(self):
        from bridge.mac_local.domain import Domain
        first=OSError('TRANSPORT_PRIMARY');later=OSError('REAL_CLOSE_THEN_FAULT');actual=Domain.close;events=[]
        def close(domain):
            actual(domain);events.append(domain.closed);raise later
        with patch.object(X,'ReadTransport',side_effect=first),patch.object(Domain,'close',close):
            try:L.open_runtime(self.f.path,isolated=self.ctx)
            except OSError as error:self.assertIs(error,first)
            else:self.fail('primary missing')
        self.assertEqual(events,[True]);self.assertEqual(first.runtime_close_errors,[later])

    def test_connected_admission_ownership_and_failure_paths(self):
        self.check_actual_open_runtime_and_callbacks()
        self.check_second_writer_refused_then_first_release()
        self.check_actual_admission_rejects_foreign_reader()
        self.check_transport_constructor_failure_closes_writer()
        self.check_actual_transport_and_close_error_identity()
        self.check_context_before_open_rechecks_replaced_genesis()

if __name__=='__main__':unittest.main()
