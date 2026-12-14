"""Source/APFS controls. Native provenance is explicitly substituted, never claimed."""
import copy,hashlib,json,os,sys,time,unittest,contextlib
from pathlib import Path
from metadata_fixture import schema_only_binding
from types import SimpleNamespace
from unittest.mock import patch
from bridge.mac_local import isolated_runner as X, installation as I, fs_identity as F, health as H
from bridge.mac_local.domain import source_identity, OwnedTree
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode
from bridge.mac_local.local import Rejected

ROOT=Path(os.environ['ISOLATED_TEST_ROOT']) if 'ISOLATED_TEST_ROOT' in os.environ else None
FACTS=[]
@unittest.skipUnless(ROOT is not None,"Requires prospectively registered ISOLATED_TEST_ROOT")
class InputTests(unittest.TestCase):
    def setUp(self):
        self.base=ROOT/self._testMethodName;self.base.mkdir(mode=0o700)
        for n in ('domain','configs','evidence','control','private-service','entry'):(self.base/n).mkdir(mode=0o700)
        self.start=time.monotonic();self.end=min(self.start+15,H.CURRENT.get().deadline if H.CURRENT.get() is not None else self.start+15)
        dep=Deployment.mock(self.base);self.dep=dep
        for n,raw in [('deployment.json',dep.encoded),('domain/domain.json',encode({'mode':'TEST_ONLY','domain_id':'00000000-0000-4000-8000-000000000001','generation':1})),('entry/runtime.prestart',b'INERT native metadata adapter\n'),('entry/ai-engineering-os',b'INERT not executable\n'),('private-service/remote.json',encode({'projects':{},'issues':{},'resources':{},'comments':{},'effects':{}}))]:
            p=self.base/n;p.write_bytes(raw);p.chmod(0o600)
        self.config_path=self.base/'configs/config.json';self.input_path=self.base/'configs/isolated.json'
        obj=lambda p:{'path':str(p),'object':F.persistent(p)}
        ref=lambda p:{**obj(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
        native={k:str(self.base/'entry'/n) for k,n in [('descriptor','runtime.prestart'),('launcher','ai-engineering-os')]}
        native.update({k+'_sha256':ref(Path(native[k]))['sha256'] for k in ('descriptor','launcher')});native['objects']={native[k]:obj(Path(native[k]))['object'] for k in ('descriptor','launcher')}
        self.config={'schema_version':4,'domain_id':'00000000-0000-4000-8000-000000000001','generation':1,'root':str(self.base/'domain'),'config_path':str(self.config_path),'source_sha256':source_identity(),'service':{'program':'bridge.mac_local.runner','interpreter':sys.executable,'cwd':str(self.base/'private-service')},'deployment':{'path':str(self.base/'deployment.json'),'sha256':ref(self.base/'deployment.json')['sha256']},'installation':{'package_root':str(Path(__file__).parents[1]/'bridge'),'native_prestart':native}}
        self.value={'schema':2,'kind':X.KIND,'supervision':schema_only_binding(),'config':{'path':str(self.config_path),'core_sha256':X.core(self.config)},'fixture':obj(self.base),'root':obj(self.base/'domain'),'genesis':ref(self.base/'domain/domain.json'),'deployment':ref(self.base/'deployment.json'),'evidence':obj(self.base/'evidence'),'control':obj(self.base/'control'),'source_sha256':self.config['source_sha256'],'native':{k:ref(Path(native[k])) for k in ('descriptor','launcher')},'transport':{'kind':'FINITE_FAKE_READS_V1','root':obj(self.base/'private-service'),'max_calls':16},'timing':{'started':self.start,'local_end':self.end,'outer_end':self.start+35}}
        self.proof={'descriptor':native['descriptor'],'sha256':native['descriptor_sha256'],'started':self.start,'deadline':self.start+35,'first_budget_consumed':True}
        self.write()
        self.addCleanup(lambda:FACTS.append({'case':self._testMethodName,'fixture':str(self.base),'end':self.end,'retained':True}))
    def write(self):
        self.value['config']['core_sha256']=X.core(self.config)
        self.input_path.write_bytes(encode(self.value));self.hash=hashlib.sha256(self.input_path.read_bytes()).hexdigest()
        self.config['isolated_runner']={'path':str(self.input_path),'sha256':self.hash};self.config_path.write_bytes(encode(self.config))
        self.input_path.chmod(0o600);self.config_path.chmod(0o600)
    def load(self):
        with patch.object(I,'require_entry'),patch.object(sys,'_aieb_native_prestart',self.proof,create=True):
            return X.load(self.config_path,self.input_path,self.hash)
    def test_valid_actual_apfs_input(self):
        ctx=self.load();self.assertTrue(ctx.layout.test);self.assertEqual(ctx.local_end,self.end);self.assertEqual(ctx.config,self.config)
    def test_default_argv_unchanged(self):
        c=copy.deepcopy(self.config);c.pop('isolated_runner');self.assertEqual(I.argv(c)[1:],['runner','--config',str(self.config_path)]);self.assertEqual(I.process_argv(c)[-3:],['runner','--config',str(self.config_path)])
    def test_exact_argv_propagation(self):
        tail=['runner','--config',str(self.config_path),'--isolated-input',str(self.input_path),'--isolated-sha256',self.hash]
        self.assertEqual(I.argv(self.config)[1:],tail);self.assertEqual(I.process_argv(self.config)[-7:],tail)
    def test_null_reference_refused(self):
        self.config['isolated_runner']=None
        with self.assertRaises((Rejected,TypeError)):I.argv(self.config)
    def test_wrong_config_hash(self):
        self.config['generation']=2;self.config_path.write_bytes(encode(self.config))
        with self.assertRaisesRegex(Rejected,'core'):self.load()
    def test_wrong_input_digest(self):
        self.hash='0'*64
        with self.assertRaisesRegex(Rejected,'reference'):self.load()
    def test_wrong_source(self):
        self.value['source_sha256']='0'*64;self.write()
        with self.assertRaisesRegex(Rejected,'source'):self.load()
    def test_wrong_root_object(self):
        self.value['root']['object']=self.value['control']['object'];self.write()
        with self.assertRaisesRegex(Rejected,'replaced'):self.load()
    def test_replaced_file_same_bytes(self):
        p=self.base/'domain/domain.json';raw=p.read_bytes();p.rename(p.with_suffix('.retained'));p.write_bytes(raw);p.chmod(0o600)
        with self.assertRaisesRegex(Rejected,'object'):self.load()
    def test_symlink_input(self):
        self.input_path.rename(self.input_path.with_suffix('.retained'));self.input_path.symlink_to(self.input_path.with_suffix('.retained'))
        with self.assertRaises((Rejected,ValueError,OSError)):self.load()
    def test_hardlink_input(self):
        os.link(self.input_path,self.base/'input-alias')
        with self.assertRaises((Rejected,ValueError,OSError)):self.load()
    def test_production_genesis_before_writable(self):
        p=self.base/'domain/domain.json';p.write_bytes(encode({'mode':'LIVE_REVIEWED','domain_id':self.config['domain_id'],'generation':1}));self.value['genesis']['sha256']=hashlib.sha256(p.read_bytes()).hexdigest();self.write()
        with self.assertRaisesRegex(Rejected,'Production'):self.load()
        self.assertFalse((self.base/'domain/state.sqlite3').exists())
    def test_evolution_production_refusal(self):
        p=self.base/'domain/domain.json';p.write_bytes(encode({'mode':'LIVE_REVIEWED','domain_id':self.config['domain_id'],'generation':1}));self.value['genesis']['sha256']=hashlib.sha256(p.read_bytes()).hexdigest();self.write()
        with self.assertRaisesRegex(Rejected,'Production'):X.validate_boundary(self.config,self.dep)
    def test_foreign_transport_selector(self):
        self.value['transport']['kind']='python:callable';self.write()
        with self.assertRaisesRegex(Rejected,'transport'):self.load()
    def test_extra_executable_field(self):
        self.value['adapter']='arbitrary.py';self.write()
        with self.assertRaises(Rejected):self.load()
    def test_wrong_native_object(self):
        self.value['native']['launcher']['object']=self.value['root']['object'];self.write()
        with self.assertRaisesRegex(Rejected,'native binding'):self.load()
    def test_foreign_native_origin(self):
        self.proof['sha256']='0'*64
        with self.assertRaisesRegex(Rejected,'native origin'):self.load()
    def test_expired_end(self):
        self.value['timing']['started']=self.start-30;self.value['timing']['local_end']=self.start-20;self.value['timing']['outer_end']=self.start-1;self.write()
        with self.assertRaisesRegex(Rejected,'timing'):self.load()
    def test_shorter_native_end(self):
        self.proof['deadline']=self.start+5;self.assertEqual(self.load().local_end,self.start+5)
    def test_shorter_active_end(self):
        with H.deadline_scope(seconds=5,category="TEST_SHORTER") as active:self.assertEqual(self.load().local_end,active.deadline)
    def test_nonfinite_end(self):
        self.value['timing']['local_end']=True;self.write()
        with self.assertRaisesRegex(Rejected,'finite timing'):self.load()
    def test_actual_evidence_reader(self):
        ctx=self.load();cid='00000000-0000-4000-8000-000000000002';iid=self.config['domain_id'];row={'id':cid,'issue_id':iid,'content':'fixture only'}
        p=self.base/'evidence'/(cid+'.json');p.write_bytes(encode(row));p.chmod(0o600)
        ref={'comment_id':cid,'issue_id':iid,'sha256':hashlib.sha256(row['content'].encode()).hexdigest()}
        self.assertEqual(ctx.reader.comment(ref),row);p.write_bytes(encode({**row,'content':'tampered'}))
        with self.assertRaisesRegex(Rejected,'content'):ctx.reader.comment(ref)
    def test_read_close_primary_order(self):
        first=OSError('PRIMARY_READ');later=OSError('SECONDARY_CLOSE');read=os.read;close=os.close;events=[];target=self.input_path
        def reading(fd,n):
            value=read(fd,n)
            if os.fstat(fd).st_ino==target.stat().st_ino:events.append('read');raise first
            return value
        def closing(fd):
            matches=os.fstat(fd).st_ino==target.stat().st_ino;close(fd)
            if matches:events.append('close');raise later
        with patch.object(os,'read',reading),patch.object(os,'close',closing):
            try:X.read_file(target)
            except BaseException as e:self.assertIs(e,first)
            else:self.fail('read fault missing')
        self.assertEqual(events,['read','close']);self.assertTrue(any(e is later for e in first.opened_close_errors))
    def test_open_runtime_rejects_mixed_context_before_open(self):
        from bridge.mac_local.lifecycle import open_runtime
        ctx=self.load()
        with self.assertRaisesRegex(Rejected,'mix'):open_runtime(self.config_path,isolated=ctx,reader=ctx.reader)
        self.assertFalse((self.base/'domain/state.sqlite3').exists())
    def test_read_transport_mutation_and_cap(self):
        ctx=self.load();fake=SimpleNamespace(calls=[],call=lambda a:({},''));domain=SimpleNamespace(mode='TEST_ONLY',admission=SimpleNamespace(test=True))
        with patch('bridge.mac_local.testing.FakeCLI',return_value=fake):t=X.ReadTransport(domain,self.base/'private-service',ctx)
        with self.assertRaisesRegex(Rejected,'mutation'):t.call(['issue','create'])
        for _ in range(16):t.call(['issue','list'])
        with self.assertRaisesRegex(Rejected,'bound'):t.call(['issue','list'])
    def test_partial_owner_close_preserves_primary(self):
        first=OSError('BODY');later=OSError('CLOSE');events=[];ctx=self.load()
        domain=SimpleNamespace(close=lambda:events.append('close'))
        def body(r):raise first
        def close():events.append('close');raise later
        domain.close=close;ctx.run=body
        with patch.object(X,'load',return_value=ctx),patch('bridge.mac_local.lifecycle.open_runtime',return_value=(domain,object())),patch('bridge.mac_local.metadata_gate.Gate',return_value=contextlib.nullcontext()):
            try:X.run(self.config_path,self.input_path,self.hash)
            except BaseException as e:self.assertIs(e,first)
            else:self.fail('primary missing')
        self.assertEqual(events,['close']);self.assertEqual(first.isolated_close_errors,[later])

if __name__=='__main__':unittest.main()
