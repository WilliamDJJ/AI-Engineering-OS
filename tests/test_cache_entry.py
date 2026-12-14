"""Timestamp-valid hostile application caches in the actual installed artifacts."""
import hashlib
import importlib.util
from pathlib import Path
import py_compile
import struct
import subprocess
import sys
import tempfile
import unittest
from bridge.mac_local.installation import entry_path,argv

@unittest.skipUnless(sys.prefix!=sys.base_prefix,'Installed copied environment required')
class CacheBoundary(unittest.TestCase):
    def call(self,*args):
        return subprocess.run([str(Path(sys.prefix)/'bin/ai-engineering-os'),*args],cwd='/',capture_output=True,text=True,timeout=30)
    def test_actual_console_service_ignore_hostile_cache_before_import(self):
        entry=entry_path();root=entry.parents[3];saved={};cachehash={}
        try:
            for rel in ('__init__.py','mac_local/__init__.py','mac_local/__main__.py','mac_local/local.py','mac_local/runner.py','mac_local/installation.py'):
                target=root/rel;cache=Path(importlib.util.cache_from_source(str(target)));saved[cache]=cache.read_bytes() if cache.exists() else None
                cache.parent.mkdir(exist_ok=True)
                with tempfile.TemporaryDirectory() as tmp:
                    payload=Path(tmp)/'payload.py';payload.write_text("raise RuntimeError('UNAUDITED_CACHE_EXECUTED')\n")
                    py_compile.compile(str(payload),cfile=str(cache),dfile=str(target),doraise=True,invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
                raw=bytearray(cache.read_bytes());st=target.stat();raw[8:16]=struct.pack('<II',int(st.st_mtime)&0xffffffff,st.st_size&0xffffffff);cache.write_bytes(raw);cachehash[cache]=hashlib.sha256(raw).hexdigest()
            for args in (('doctor',),('help',),('runner','--help')):
                cp=self.call(*args);self.assertEqual(cp.returncode,0,cp.stderr)
            c={'schema_version':4,'service':{'program':'bridge.mac_local.runner','interpreter':sys.executable},'config_path':'/synthetic-unused.json'}
            command=argv(c);self.assertEqual(command[:5],[sys.executable,'-I','-B','-S',str(entry)])
            cp=subprocess.run(command[:6]+['--help'],cwd='/',capture_output=True,text=True,timeout=30);self.assertEqual(cp.returncode,0,cp.stderr)
            for path,h in cachehash.items():self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),h,'Foreign cache must be preserved')
        finally:
            for cache,old in saved.items():
                if old is None:cache.unlink()
                else:cache.write_bytes(old)
    def test_changed_source_and_foreign_executable_rejected_before_import(self):
        root=entry_path().parents[3];p=root/'mac_local/local.py';original=p.read_bytes()
        try:
            p.write_bytes(original+b'\nraise RuntimeError("SOURCE_EXECUTED")\n')
            cp=self.call('doctor');self.assertEqual(cp.returncode,2);self.assertIn('source/closure differs',cp.stderr);self.assertNotIn('SOURCE_EXECUTED',cp.stderr)
        finally:p.write_bytes(original)
        foreign=root/'mac_local/unrecognized.py';foreign.write_text('raise RuntimeError("FOREIGN")\n')
        try:
            cp=self.call('help');self.assertEqual(cp.returncode,2);self.assertTrue(foreign.exists())
        finally:foreign.unlink()
        self.assertEqual(self.call('doctor').returncode,0)
