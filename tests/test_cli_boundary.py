"""Real installed CLI operand/SQLite rejection, with inert synthetic state."""
import hashlib,json,os,sqlite3,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local.mock import MockWorkspace

class DatabaseCleanup(unittest.TestCase):
    def test_failed_store_acquisition_closes_cursor_connection_and_writer(self):
        import fcntl
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()/'work';MockWorkspace.create(root)
            db=root/'domain/state.sqlite3'
            with db.open('r+b') as f:f.write(b'BROKEN_SQLITE_DB!')
            raw=db.read_bytes();connections=[];cursors=[];connect=sqlite3.connect
            class Cursor(sqlite3.Cursor):
                closed=False
                def close(self):self.closed=True;return super().close()
            class Connection(sqlite3.Connection):
                closed=False
                def cursor(self,*a,**kw):
                    c=super().cursor(factory=Cursor);cursors.append(c);return c
                def close(self):self.closed=True;return super().close()
            def tracked(*a,**kw):
                c=connect(*a,**kw,factory=Connection);connections.append(c);return c
            for _ in range(3):
                with patch.object(sqlite3,'connect',side_effect=tracked),self.assertRaises(sqlite3.DatabaseError):MockWorkspace(root)
                fd=os.open(root/'domain/runner.lock',os.O_RDWR)
                try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                finally:os.close(fd)
            self.assertTrue(connections and all(c.closed for c in connections))
            self.assertTrue(cursors and all(c.closed for c in cursors));self.assertEqual(db.read_bytes(),raw)
    def test_programming_exception_is_not_reclassified_as_database_error(self):
        from bridge.mac_local import __main__ as cli
        with patch.object(sys,'argv',['ai-engineering-os','version']),patch.object(cli,'run',side_effect=AttributeError('programming defect')),self.assertRaises(AttributeError):cli.main()

@unittest.skipUnless(sys.prefix!=sys.base_prefix,'Actual installed console required')
class InstalledCliBoundary(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-cli-boundary-');self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve();self.cli=Path(sys.prefix)/'bin/ai-engineering-os'
    def call(self,*args,code=0):
        cp=subprocess.run([str(self.cli),*[str(a) for a in args]],cwd='/',capture_output=True,text=True,timeout=20)
        self.assertEqual(cp.returncode,code,cp.stderr);self.assertNotIn('Traceback',cp.stderr);return cp
    def test_each_fresh_verb_requires_exact_operands_before_entry(self):
        verbs={'contract':['input'],'prepare':['input','config','installation'],'bind-review':['config','review-reference'],'validate':['config'],'admit':['config']}
        for verb,fields in verbs.items():
            for missing in fields:
                args=['fresh',verb]
                for k in fields:
                    if k!=missing:args+=['--'+k,self.root/(k+'.json')]
                with self.subTest(verb=verb,missing=missing):
                    cp=self.call(*args,code=2);self.assertIn('--'+missing,cp.stderr);self.assertIn('required',cp.stderr)
        self.call('fresh','contract','--input',self.root/'missing','--config',self.root/'unused',code=2)
        self.assertEqual(list(self.root.iterdir()),[])
    def test_invalid_files_and_valid_contract_neighbor(self):
        spec={'schema':1,'domain_id':'00000000-0000-4000-8000-000000000001','deployment':{},'service':{},'authority_decision':None,'service_install':False}
        path=self.root/'input.json';path.write_text(json.dumps(spec));cp=self.call('fresh','contract','--input',path);value=json.loads(cp.stdout);self.assertFalse(value['business_execution']);self.assertFalse(value['business_publication'])
        path.write_text('{bad json')
        cases=[['contract','--input',path],['prepare','--input',path,'--config',self.root/'config-v0.json','--installation',path],['bind-review','--config',path,'--review-reference',path],['validate','--config',path],['admit','--config',path]]
        for args in cases:
            with self.subTest(verb=args[0]):self.assertEqual(json.loads(self.call('fresh',*args,code=2).stderr)['result'],'REJECTED')
        self.assertEqual([p.name for p in self.root.iterdir()],['input.json'])
    def test_corrupt_mock_readback_and_business_entries_preserve_bytes_no_effect(self):
        root=self.root/'work';self.call('init','--mode','mock','--root',root);self.call('demo','--workspace',root);self.call('readback','--workspace',root)
        db=root/'domain/state.sqlite3';identity=(db.stat().st_dev,db.stat().st_ino)
        with db.open('r+b') as f:f.write(b'BROKEN_SQLITE_DB!')
        def snapshot():return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
        before=snapshot()
        for verb in ('readback','demo','publish','execute'):
            with self.subTest(verb=verb):
                error=json.loads(self.call(verb,'--workspace',root,code=2).stderr);self.assertIn('DatabaseError:',error['reason']);self.assertLess(len(error['reason']),550)
                self.assertEqual(snapshot(),before);self.assertEqual((db.stat().st_dev,db.stat().st_ino),identity)
        self.call('init','--mode','mock','--root',root,code=2);self.assertEqual(snapshot(),before)
