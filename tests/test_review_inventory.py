"""Complete synthetic inventory through the installed reader and owned child.

No account history or live CLI is used. Only the external CLI response is fake.
"""
import contextlib
import copy
import io
import json
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest.mock import patch
from bridge.mac_local import admission as A
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.local import Rejected,strict_json
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha

class ReviewInventory(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-inventory-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();value=Deployment.mock(self.root).value
        value.update(mode='NATIVE_MAC',endpoint='https://synthetic.invalid');self.deployment=Deployment(encode(value))
        self.target='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        self.row={'id':self.target,'agent_id':self.deployment.binding('reviewer'),
                  'issue_id':self.deployment.binding('coordination_issue'),
                  'runtime_id':self.deployment.binding('runtime'),'status':'completed'}
        self.output=self.root/'inventory.json';self.output.write_bytes(b'[]')
        cli=self.root/'multica';cli.write_text('#!/bin/sh\nexec /bin/cat '+shlex.quote(str(self.output))+'\n');cli.chmod(0o700)
        self.reader=A.NativeEvidenceReader(cli,sha(cli.read_bytes()),self.root,deployment=self.deployment)
    def verify(self,raw):
        from bridge.mac_local import provider
        self.output.write_bytes(raw);children=[];popen=provider.subprocess.Popen
        def launch(*args,**kwargs):
            child=popen(*args,**kwargs);children.append(child);return child
        try:
            with patch.object(provider.subprocess,'Popen',side_effect=launch):
                return self.reader.verify_review_run({'source_task_id':self.target})
        finally:
            self.assertTrue(children)
            self.assertTrue(all(child.returncode is not None for child in children))
    def inventory(self):
        rows=[dict(self.row,id=f'{i:08x}-1111-4111-8111-111111111111',status='failed',detail='SYNTHETIC') for i in range(251)]
        rows.insert(250,dict(self.row));raw=encode(rows)
        rows[0]['detail']+='x'*(1_053_835-len(raw));raw=encode(rows)
        assert len(raw)==1_053_835
        return rows,raw
    def test_exact_1053835_bytes_complete_target_near_end(self):
        rows,raw=self.inventory();self.assertEqual(len(rows),252);self.assertEqual(rows[250]['id'],self.target)
        self.assertIsNone(self.verify(raw));self.assertEqual(len(self.output.read_bytes()),1_053_835)
    def test_default_document_limit_unchanged(self):
        _,raw=self.inventory()
        with self.assertRaises(Rejected):strict_json(raw)
        self.assertEqual(strict_json(b'{"n":1791173618079349864}'),{'n':1791173618079349864})
    def test_missing_target_rejects_complete_inventory(self):
        rows,_=self.inventory();rows.pop(250)
        with self.assertRaisesRegex(Rejected,'completed Mac Reviewer'):self.verify(encode(rows))
    def test_duplicate_target_rejects(self):
        with self.assertRaisesRegex(Rejected,'duplicate'):self.verify(encode([self.row,self.row]))
    def test_wrong_author_issue_runtime_or_status_rejects(self):
        for field in ('agent_id','issue_id','runtime_id','status'):
            with self.subTest(field=field),self.assertRaises(Rejected):
                self.verify(encode([dict(self.row,**{field:'failed' if field=='status' else 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'})]))
    def test_malformed_rows_anywhere_reject_before_target_acceptance(self):
        for bad in (None,[],True,1,'row',{},dict(self.row,status=False),dict(self.row,runtime_id=None),dict(self.row,id='invalid')):
            with self.subTest(bad=type(bad).__name__),self.assertRaises(Rejected):self.verify(encode([self.row,bad]))
    def test_nonlist_and_truncated_inventory_reject(self):
        for raw in (encode(self.row),encode({'items':[self.row],'has_more':True}),encode([self.row])[:-2]):
            with self.subTest(raw=raw[:1]),self.assertRaises(Rejected):self.verify(raw)
    def test_invalid_utf8_syntax_duplicate_keys_and_unicode_reject(self):
        for raw in (b'["\xff"]',b'[',b'[{"id":"a","id":"b"}]',b'["\\ud800"]'):
            with self.subTest(raw=raw),self.assertRaises(Rejected):self.verify(raw)
    def test_nonfinite_and_exponent_overflow_reject(self):
        for number in (b'NaN',b'Infinity',b'-Infinity',b'1e999'):
            raw=encode([dict(self.row,extra=0)]).replace(b'"extra":0',b'"extra":'+number)
            with self.subTest(number=number),self.assertRaises(Rejected):self.verify(raw)
    def test_bom_and_cr_reject(self):
        for raw in (b'\xef\xbb\xbf'+encode([self.row]),encode([self.row])+b'\r\n'):
            with self.subTest(raw=raw[:3]),self.assertRaises(Rejected):self.verify(raw)
    def test_nesting_bound_before_json_allocation(self):
        with self.assertRaisesRegex(Rejected,'nesting'):self.verify(b'['*33+b'0'+b']'*33)
    def test_item_bound_before_json_allocation(self):
        with self.assertRaisesRegex(Rejected,'item limit'):self.verify(b'['+b'0,'*65_536+b'0]')
    def test_row_bound_rejects(self):
        with self.assertRaisesRegex(Rejected,'row limit'):self.verify(b'['+b'{},'*4_096+b'{}]')
    def test_strings_with_escaped_brackets_do_not_consume_depth(self):
        row=dict(self.row,detail='[{}]"\\'*10000)
        self.assertIsNone(self.verify(encode([row])))
    def test_over_four_mib_child_is_bounded_and_reaped(self):
        with self.assertRaisesRegex(Rejected,'output bound'):self.verify(b' '*(4_194_304+1))
    def test_four_mib_ceiling_and_parser_overflow(self):
        raw=encode([self.row]);self.assertIsNone(self.verify(raw+b' '*(4_194_304-len(raw))))
        with self.assertRaisesRegex(Rejected,'byte limit'):A.review_run_inventory(b' '*(4_194_304+1))
    def test_nonzero_exit_or_stderr_is_incomplete_even_with_target(self):
        for response in ((1,encode([self.row]),b''),(0,encode([self.row]),b'Next page')):
            with patch.object(self.reader,'_read',return_value=response),self.assertRaisesRegex(Rejected,'incomplete'):
                self.reader.verify_review_run({'source_task_id':self.target})
    def test_public_diagnose_reports_bounded_reader_failure(self):
        from native_fixture import Fixture
        from bridge.mac_local import lifecycle as L,__main__ as CLI
        f=Fixture(enroll=False);self.addCleanup(f.close)
        from test_installed_evolution import InstalledEvolution
        evolution=InstalledEvolution();evolution.f=f;evolution.revision_four();evolution.advance(4,True);f.apply()
        before_calls=list(f.boundary.calls);old=f.reader.comment
        def comment(ref):
            self.verify(b'[{"private":"SYNTHETIC_DO_NOT_ECHO",')
            return old(ref)
        original=L.safe_containment
        def containment(path,**kw):
            return original(path,reader=f.reader,layout=f.layout,boundary=f.boundary,deployment=f.deployment)
        import sys
        out=io.StringIO();err=io.StringIO()
        with patch.object(f.reader,'comment',side_effect=comment),patch.object(L,'safe_containment',side_effect=containment),patch.object(sys,'argv',['ai-engineering-os','service','diagnose','--config',str(f.path)]),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:CLI.main()
        self.assertEqual(caught.exception.code,2);value=json.loads(err.getvalue());self.assertEqual(value['result'],'REJECTED')
        self.assertIn('reviewer run inventory',value['reason']);self.assertNotIn('SYNTHETIC_DO_NOT_ECHO',err.getvalue());self.assertLess(len(err.getvalue()),1024)
        self.assertEqual(f.boundary.calls,before_calls)

if __name__=='__main__':unittest.main()
