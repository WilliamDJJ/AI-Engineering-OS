"""Literal POSIX paths through the installed CLI and shared SQLite consumers."""
import fcntl,hashlib,json,os,sqlite3,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local.mock import MockWorkspace
from bridge.mac_local import evolution

@unittest.skipUnless(sys.prefix!=sys.base_prefix,'Actual installed console required')
class ConnectionPaths(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-db-path-');self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name).resolve();self.cli=Path(sys.prefix)/'bin/ai-engineering-os'
    def call(self,*args,code=0):
        cp=subprocess.run([str(self.cli),*map(str,args)],cwd='/',capture_output=True,text=True,timeout=20)
        self.assertEqual(cp.returncode,code,cp.stderr);self.assertNotIn('Traceback',cp.stderr)
        return json.loads(cp.stdout if code==0 else cp.stderr)
    def outside(self,root):
        return {str(p.relative_to(self.base)):('dir' if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest())
                for p in self.base.rglob('*') if p!=root and root not in p.parents}
    def exercise(self,name,sentinels=False):
        root=self.base/name
        if sentinels:
            # The old URI truncation targeted these names. Never open/adopt them.
            for n in ['question-root','hash-root','encoded?root','encoded#root','encoded%root','encoded']:
                (self.base/n).write_bytes(b'FOREIGN SIBLING SENTINEL\x00'+n.encode())
        outside=self.outside(root)
        self.call('init','--mode','mock','--root',root)
        db=root/'domain/state.sqlite3';ident=(db.stat().st_dev,db.stat().st_ino)
        self.assertTrue(db.read_bytes().startswith(b'SQLite format 3\x00'))
        with MockWorkspace(root) as w:
            self.assertEqual(Path(w.domain.store.db.execute('PRAGMA database_list').fetchone()[2]),db)
            self.assertEqual(w.domain.store.db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
        result=self.call('demo','--workspace',root);self.assertEqual(result['live_effects'],0)
        first=self.call('readback','--workspace',root)
        self.assertEqual(first['mock_effects'],{'create':1,'assign':1,'execute':1})
        with MockWorkspace(root) as w:
            rows={t:[tuple(r) for r in w.domain.store.db.execute('SELECT * FROM '+t)] for t in ['requests','effects','events']}
        for verb in ['publish','execute','readback']:self.call(verb,'--workspace',root)
        self.assertEqual(self.call('readback','--workspace',root),first)
        # Existing read-only production consumer uses the same exact populated DB.
        conn=evolution.db_read(root/'domain')
        try:
            self.assertEqual(Path(conn.execute('PRAGMA database_list').fetchone()[2]),db)
            self.assertEqual({t:[tuple(r) for r in conn.execute('SELECT * FROM '+t)] for t in rows},rows)
            with self.assertRaises(sqlite3.OperationalError):conn.execute('DELETE FROM events')
        finally:conn.close()
        self.call('init','--mode','mock','--root',root,code=2)
        self.assertEqual((db.stat().st_dev,db.stat().st_ino),ident)
        self.assertEqual(self.outside(root),outside)
    def test_literal_question_and_fragment_no_escaped_creation(self):
        for name in ['question-root?marker','hash-root#marker']:
            with self.subTest(name=name):self.exercise(name)
    def test_literal_syntax_with_foreign_sibling_sentinels(self):
        self.exercise('question-root?marker',True)
        self.exercise('hash-root#marker')
    def test_percent_looking_names_are_not_decoded_twice(self):
        for name in ['encoded%3Froot','encoded%23root','encoded%25root','encoded%2Fchild']:
            with self.subTest(name=name):self.exercise(name)
    def test_space_and_unicode_path(self):self.exercise('space \u00e9 \u4e2d\u6587')
    def test_missing_db_does_not_create_target_or_escape(self):
        root=self.base/'missing?db#%23';self.call('init','--mode','mock','--root',root)
        db=root/'domain/state.sqlite3';db.rename(root/'saved-db');outside=self.outside(root)
        self.call('readback','--workspace',root,code=2)
        with self.assertRaises(FileNotFoundError):evolution.db_read(root/'domain')
        self.assertFalse(db.exists());self.assertEqual(self.outside(root),outside)
        fd=os.open(root/'domain/runner.lock',os.O_RDWR)
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        finally:os.close(fd)
    def test_mode_rw_connection_failure_cleanup_and_reentry(self):
        root=self.base/'failure?mode=rwc#%25';self.call('init','--mode','mock','--root',root)
        outside=self.outside(root);db=root/'domain/state.sqlite3';raw=db.read_bytes();seen=[]
        def fail(database,**kw):
            seen.append((database,kw));raise sqlite3.OperationalError('isolated connection failure')
        with patch.object(sqlite3,'connect',side_effect=fail),self.assertRaises(sqlite3.OperationalError):MockWorkspace(root)
        self.assertEqual(seen,[(db.as_uri()+'?mode=rw',{'uri':True,'timeout':5.0})])
        self.assertEqual(db.read_bytes(),raw);self.assertEqual(self.outside(root),outside)
        self.call('demo','--workspace',root)
    def test_special_path_alias_and_replacement_reject_before_effects(self):
        root=self.base/'owned?#%23';self.call('init','--mode','mock','--root',root);self.call('demo','--workspace',root)
        # Inventory the transport rather than depending on an internal filename.
        saved={str(p):p.read_bytes() for p in (root/'mock-provider').rglob('*') if p.is_file()}
        alias=self.base/'alias';alias.symlink_to(root);self.call('execute','--workspace',alias,code=2)
        db=root/'domain/state.sqlite3';replacement=root/'replacement';replacement.write_bytes(db.read_bytes());replacement.chmod(0o600);os.replace(replacement,db)
        for verb in ['readback','publish','execute']:self.call(verb,'--workspace',root,code=2)
        self.assertEqual({str(p):p.read_bytes() for p in (root/'mock-provider').rglob('*') if p.is_file()},saved)
