"""Synthetic ports of the accepted F1/F2 entry controls; old evidence unchanged."""
import contextlib,copy,io,json,os,plistlib,shutil,sqlite3,sys,time,unittest,uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from contextlib import contextmanager
from native_fixture import Fixture
from bridge.mac_local import evolution as E,fs_identity as I,identity_upgrade as U,lifecycle as L
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.fixtures import discussion
from bridge.mac_local.local import Rejected
from bridge.mac_local.operations import canary_draft
from bridge.mac_local.store import Store
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha

@contextmanager
def legacy_producers():
    with patch.object(Deployment,'identity',lambda self,path:I.runtime(path)):
        yield

@unittest.skipUnless(sys.platform=='darwin','Native APFS consumers require macOS')
class EntryTests(unittest.TestCase):
    def setUp(self):self.f=Fixture()
    def tearDown(self):self.f.close()
    def owned(self):
        f=self.f;f.apply();f.service('install',milestones=f.milestone_refs)
        args=[f.config['service']['interpreter'],f.config['service']['program'],'--config',str(f.path)]
        old=f.boundary.call
        def exact(verb,target):
            value=old(verb,target)
            if verb=='print' and not value['absent']:
                value.update(pid=None,plist_path=str(Path(f.config['service']['launchagents'])/(target+'.plist')),program=args[0],arguments=args)
            return value
        f.boundary.call=exact;f.boundary.running=True
        return args
    def corrupt(self):
        p=self.f.layout.domain_root/'state.sqlite3';before=I.persistent(p)
        with p.open('r+b') as out:out.write(b'BROKEN_SQLITE_DB!')
        self.assertEqual(before,I.persistent(p));return p.read_bytes()
    def test_original_containment_corruption_failed_start_and_no_db_write(self):
        f=self.f;self.owned();self.assertTrue(f.service('diagnose')['business_identity_valid'])
        effects=copy.deepcopy(f.fake.read());corrupt=self.corrupt();start=time.monotonic()
        for _ in range(3):
            result=f.service('diagnose');self.assertFalse(result['business_identity_valid']);self.assertFalse(result['business_permit'])
            self.assertIn('DatabaseError: file is not a database',result['business_error'])
        with self.assertRaises(sqlite3.DatabaseError):f.reopen()
        with self.assertRaises(sqlite3.DatabaseError):f.service('start')
        result=f.service('safe-stop');self.assertEqual(result['kind'],'SYSTEM_CONTAINMENT')
        self.assertFalse(result['application_control_success']);self.assertFalse(result['business_admitted'])
        self.assertEqual(f.boundary.calls.count('bootout'),1);self.assertFalse(f.boundary.running)
        self.assertEqual(f.service('safe-stop'),result);self.assertEqual(f.boundary.calls.count('bootout'),1)
        self.assertEqual(corrupt,(f.layout.domain_root/'state.sqlite3').read_bytes());self.assertEqual(effects,f.fake.read())
        self.assertLess(time.monotonic()-start,15)
    def test_healthy_owned_live_pid_and_absent_positive(self):
        f=self.f;args=self.owned();old=f.boundary.call
        def pid(verb,target):
            v=old(verb,target)
            if verb=='print' and not v['absent']:v['pid']=123456
            return v
        f.boundary.call=pid
        with patch.object(L,'process_identity',return_value='start-A '+' '.join(args)):
            self.assertTrue(f.service('diagnose')['business_identity_valid'])
            self.assertFalse(f.service('safe-stop')['application_control_success'])
        self.assertEqual(f.boundary.calls.count('bootout'),1)
    def test_loaded_entry_ownership_denials_precede_business_fallback(self):
        f=self.f;self.owned();self.corrupt();old=f.boundary.call
        cases=[{'returncode':5,'absent':False},{'plist_path':'/foreign/job.plist'},{'program':'/foreign/python'}, {'arguments':['foreign']}, {'pid':123456}]
        for delta in cases:
            with self.subTest(delta=delta):
                def changed(verb,target):
                    v=old(verb,target)
                    if verb=='print' and not v['absent']:v.update(delta)
                    return v
                with patch.object(f.boundary,'call',side_effect=changed),patch.object(L,'process_identity',return_value='foreign process'),self.assertRaises(Rejected):f.service('safe-stop')
                self.assertEqual(f.boundary.calls.count('bootout'),0)
        owner=f.layout.domain_root/'service-owner.json';raw=owner.read_bytes()
        for delta in ({'label':'foreign-label'},{'config_sha256':'0'*64},{'root_identity':[0,0]},{'plist_sha256':'0'*64}):
            owner.write_bytes(encode({**json.loads(raw),**delta}))
            with self.subTest(owner=delta),self.assertRaises(Rejected):f.service('safe-stop')
            self.assertEqual(f.boundary.calls.count('bootout'),0)
        owner.write_bytes(raw)
        for name in ('source_identity','candidate_source_identity'):
            with patch('bridge.mac_local.domain.'+name,return_value='0'*64),self.assertRaises(Rejected):f.service('safe-stop')
        cfg=f.path.read_bytes();bad=json.loads(cfg);bad['root']=str(f.base)
        f.path.write_bytes(encode(bad))
        with self.assertRaises(Rejected):f.service('safe-stop')
        f.path.write_bytes(cfg)
        p=Path(json.loads(raw)['plist']);original=p.read_bytes();v=plistlib.loads(original);v['Label']='foreign'
        badraw=plistlib.dumps(v);p.write_bytes(badraw);owner.write_bytes(encode({**json.loads(raw),'plist_sha256':sha(badraw)}))
        with self.assertRaises(Rejected):f.service('safe-stop')
        p.write_bytes(original);owner.write_bytes(raw)
        self.assertEqual(f.boundary.calls.count('bootout'),0)
    def test_pid_reuse_denied_before_platform_call(self):
        f=self.f;args=self.owned();old=f.boundary.call
        def pid(verb,target):
            v=old(verb,target)
            if verb=='print' and not v['absent']:v['pid']=123456
            return v
        f.boundary.call=pid
        with patch.object(L,'process_identity',side_effect=['start-A '+' '.join(args),'start-B '+' '.join(args)]),self.assertRaises(Rejected):f.service('safe-stop')
        self.assertEqual(f.boundary.calls.count('bootout'),0)
    def test_copied_root_and_lock_rejected_before_platform_effect(self):
        f=self.f;self.owned();root=f.layout.domain_root;saved=root.with_name('original-domain')
        root.rename(saved);shutil.copytree(saved,root)
        with self.assertRaises(Rejected):f.service('safe-stop')
        self.assertEqual(f.boundary.calls.count('bootout'),0)
        shutil.rmtree(root);saved.rename(root)
        p=root/'runner.lock';raw=p.read_bytes();p.rename(root/'original-lock');p.write_bytes(raw);p.chmod(0o600)
        with self.assertRaises(Rejected):f.service('safe-stop')
        self.assertEqual(f.boundary.calls.count('bootout'),0)
    def test_database_subclasses_only_inside_business_diagnosis(self):
        f=self.f;self.owned()
        for cls in (sqlite3.DatabaseError,sqlite3.OperationalError,sqlite3.IntegrityError,sqlite3.ProgrammingError):
            with patch.object(L,'load_admission',side_effect=cls('isolated database failure')):
                result=f.service('diagnose');self.assertFalse(result['business_identity_valid']);self.assertTrue(result['business_error'].startswith(cls.__name__))
        with patch.object(L,'load_admission',side_effect=RuntimeError('unexpected programming error')),self.assertRaises(RuntimeError):f.service('diagnose')
        self.assertEqual(f.boundary.calls.count('bootout'),0)
    def test_unknown_containment_never_repeats_platform_stop(self):
        f=self.f;self.owned();self.corrupt()
        def crash(point):
            if point=='containment-intent':raise RuntimeError('lost controller')
        with self.assertRaises(RuntimeError):L.safe_containment(f.path,stop=True,reader=f.reader,layout=f.layout,boundary=f.boundary,checkpoint=crash,deployment=f.deployment)
        with self.assertRaisesRegex(Rejected,'outcome unknown'):f.service('safe-stop')
        self.assertEqual(f.boundary.calls.count('bootout'),0)
        f.boundary.running=False
        result=f.service('safe-stop');self.assertTrue(result['effect']['reconciled_absence']);self.assertFalse(result['application_control_success'])
    def test_read_and_store_failed_acquisition_close_connections_cursors(self):
        f=self.f;f.apply();real=sqlite3.connect;connections=[];cursors=[]
        class Cursor(sqlite3.Cursor):
            def execute(self,sql,*args):
                if 'integrity_check' in sql:raise sqlite3.DatabaseError('injected read failure')
                return super().execute(sql,*args)
        class Connection(sqlite3.Connection):
            def cursor(self,*args,**kwargs):
                c=super().cursor(factory=Cursor);cursors.append(c);return c
        def connect(*args,**kwargs):
            c=real(*args,**kwargs,factory=Connection);connections.append(c);return c
        with patch.object(sqlite3,'connect',side_effect=connect):
            for _ in range(8):
                with self.assertRaises(sqlite3.DatabaseError):E.db_read(f.layout.domain_root)
            domain=SimpleNamespace(read_only=False,tree=OwnedTree(f.layout.domain_root),deployment=f.deployment,admission=None,digest=E.digest(E.read(f.layout.domain_root/'domain.json')))
            with self.assertRaises(sqlite3.DatabaseError):Store(domain)
        for c in cursors:
            with self.assertRaises(sqlite3.ProgrammingError):c.execute('SELECT 1')
        for c in connections:
            with self.assertRaises(sqlite3.ProgrammingError):c.execute('SELECT 1')
        self.assertEqual(len(connections),9);self.assertEqual(len(cursors),9)
        with E.writer_probe(f.layout.domain_root):pass
    def test_read_deadline_cancels_and_closes(self):
        f=self.f;f.apply();real=sqlite3.connect;connections=[]
        class Cursor(sqlite3.Cursor):
            def execute(self,sql,*args):
                if 'integrity_check' in sql:
                    sql='WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1000000) SELECT sum(x) FROM n'
                return super().execute(sql,*args)
        class Connection(sqlite3.Connection):
            def cursor(self):return super().cursor(factory=Cursor)
        def connect(*args,**kwargs):
            c=real(*args,**kwargs,factory=Connection);connections.append(c);return c
        with patch.object(sqlite3,'connect',side_effect=connect),patch.object(E.time,'monotonic',side_effect=[0,6]),self.assertRaises(sqlite3.OperationalError):E.db_read(f.layout.domain_root)
        with self.assertRaises(sqlite3.ProgrammingError):connections[0].execute('SELECT 1')
    def test_backup_target_acquisition_failure_closes_source_and_reenters(self):
        f=self.f;real=sqlite3.connect;connections=[]
        def connect(path,*args,**kwargs):
            if str(path).endswith('identity-backup.sqlite3'):raise sqlite3.OperationalError('injected target open failure')
            c=real(path,*args,**kwargs);connections.append(c);return c
        with patch.object(sqlite3,'connect',side_effect=connect),self.assertRaises(sqlite3.OperationalError):f.apply()
        for c in connections:
            with self.assertRaises(sqlite3.ProgrammingError):c.execute('SELECT 1')
        with self.assertRaises(Rejected):f.reopen()
        self.assertTrue(f.apply()['committed']);E.check_preserved(f.plan['before'],f.layout.domain_root,deployment=f.deployment)
    def inputs(self,index):
        f=self.f;item=f.config['canary_requests'][index];tree=OwnedTree(Path(f.config['lanes'][index]['root']))
        rel='.ai/frontend/m4-canary-'+('create','assign')[index]+'-discussion.json';tree.write(rel,encode(discussion()))
        return item,tree,rel
    def test_original_enrolled_canary_both_lanes_reentry_zero_effect(self):
        f=self.f;f.apply();permit=f.permit();before=E.snapshot(f.layout.domain_root,deployment=f.deployment);remote=copy.deepcopy(f.fake.read());calls=len(f.fake.calls)
        for index in (0,1):
            item,tree,rel=self.inputs(index);rid=item['request_id']
            first=canary_draft(permit,rid,rel);self.assertEqual(first,canary_draft(permit,rid,rel));self.assertFalse(first['execution_approved'])
            with self.assertRaises(Rejected):canary_draft(permit,str(uuid.uuid4()),rel)
            for wrong in ('.ai/frontend/wrong.json','../'+rel,'/'+rel):
                with self.assertRaises(Rejected):canary_draft(permit,rid,wrong)
            tree.write(rel,encode({**discussion(),'title':'changed'}),replace=True)
            with self.assertRaisesRegex(Rejected,'Same-ID'):canary_draft(permit,rid,rel)
        self.assertEqual(before['tables'],E.snapshot(f.layout.domain_root,deployment=f.deployment)['tables']);self.assertEqual(remote,f.fake.read());self.assertEqual(calls,len(f.fake.calls))
    def test_canary_interrupted_each_write_consistency(self):
        f=self.f;f.apply();permit=f.permit();item,tree,rel=self.inputs(0);rid=item['request_id']
        for point in ('intent','discussion','spec'):
            def crash(at):
                if at==point:raise RuntimeError('interrupted '+at)
            with self.assertRaises(RuntimeError):canary_draft(permit,rid,rel,checkpoint=crash)
            saved=tree.read('.ai/drafts/'+rid+'/producer-intent.json')
            tree.write(rel,encode({**discussion(),'title':'changed'}),replace=True)
            with self.assertRaises(Rejected):canary_draft(permit,rid,rel)
            self.assertEqual(saved,tree.read('.ai/drafts/'+rid+'/producer-intent.json'));tree.write(rel,encode(discussion()),replace=True)
        first=canary_draft(permit,rid,rel);self.assertEqual(first,canary_draft(permit,rid,rel));self.assertFalse(first['execution_approved'])
    def test_canary_wrong_project_alias_and_replaced_root(self):
        f=self.f;f.apply();permit=f.permit();item,tree,rel=self.inputs(0);rid=item['request_id'];root=tree.root
        with self.assertRaises(Rejected):canary_draft(permit,f.config['canary_requests'][1]['request_id'],rel)
        source=tree.path(rel);saved=source.with_name('original-input.json');source.rename(saved);source.symlink_to(saved)
        with self.assertRaises(Rejected):canary_draft(permit,rid,rel)
        source.unlink();saved.rename(source)
        prior=root.with_name('original-root');root.rename(prior);root.symlink_to(prior)
        with self.assertRaises(Rejected):canary_draft(permit,rid,rel)
        root.unlink();shutil.copytree(prior,root)
        with self.assertRaisesRegex(Rejected,'identity changed'):canary_draft(permit,rid,rel)
        self.assertFalse((root/'.ai/drafts'/rid).exists())
    def test_supported_unenrolled_legacy_draft(self):
        self.f.close()
        with legacy_producers():self.f=Fixture(enroll=False)
        f=self.f;f.apply();item,tree,rel=self.inputs(0)
        db=E.db_read(f.layout.domain_root)
        try:row=db.execute('SELECT data FROM projects WHERE key=?',(item['project_key'],)).fetchone()
        finally:db.close()
        self.assertIsInstance(json.loads(row['data'])['root_identity'],list)
        self.assertNotIn('identity_contract',f.config)
        first=canary_draft(f.permit(),item['request_id'],rel)
        self.assertFalse(first['execution_approved']);self.assertEqual(first,canary_draft(f.permit(),item['request_id'],rel))
    def test_corrupt_running_store_rejects_both_effect_entrances(self):
        f=self.f;f.apply();f.reopen();calls=len(f.fake.calls)
        self.corrupt()
        # Drop SQLite's page cache to force an actual current disk read, without
        # changing either entry's identity/approval/business guard.
        f.domain.store.db.execute('PRAGMA shrink_memory').close()
        with self.assertRaises((sqlite3.DatabaseError,Rejected)):f.workflow.before_effect()
        with self.assertRaises((sqlite3.DatabaseError,Rejected)):f.provider._call(['project','list'])
        self.assertEqual(calls,len(f.fake.calls))
    def test_canary_foreign_registered_identity_and_hardlink(self):
        f=self.f;f.apply();permit=f.permit();item,tree,rel=self.inputs(0)
        p=tree.path(rel);os.link(p,p.with_name('linked-input'))
        with self.assertRaises(Rejected):canary_draft(permit,item['request_id'],rel)
        p.with_name('linked-input').unlink()
        db=sqlite3.connect(f.layout.domain_root/'state.sqlite3')
        try:
            data=json.loads(db.execute('SELECT data FROM projects WHERE key=?',(item['project_key'],)).fetchone()[0])
            data['root_identity']=I.persistent(Path(f.config['lanes'][1]['root']))
            with db:db.execute('UPDATE projects SET data=? WHERE key=?',(encode(data).decode(),item['project_key']))
        finally:db.close()
        with self.assertRaisesRegex(Rejected,'identity changed'):canary_draft(permit,item['request_id'],rel)
        self.assertFalse(tree.path('.ai/drafts/'+item['request_id']).exists())
    def test_historical_cli_cannot_bypass_installed_admission(self):
        from bridge.mac_local.__main__ import run,parser
        f=self.f;f.apply();item,tree,rel=self.inputs(0)
        args=parser().parse_args(['canary-draft','--config',str(f.path),'--request-id',item['request_id'],'--input-relative',rel])
        with self.assertRaises(Rejected):run(args)
        self.assertFalse(tree.path('.ai/drafts/'+item['request_id']).exists())
