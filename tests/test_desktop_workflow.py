from comment_fixture import comment, response
"""Installed desktop entrances and native hash gates; synthetic state/provider only."""
import contextlib,io,json,os,subprocess,sys,tempfile,unittest,uuid
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import desktop,desktop_setup as S
from bridge.mac_local.local import Rejected
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha

@unittest.skipUnless(sys.platform=='darwin' and sys.prefix!=sys.base_prefix,'Actual copied installed Mac core required')
class InstalledDesktop(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name).resolve();self.root=self.base/'Project';self.root.mkdir()
        self.cli=Path(sys.prefix)/'bin/ai-engineering-os'
    def call(self,*args,success=True):
        cp=subprocess.run([str(self.cli),*map(str,args)],capture_output=True,text=True,timeout=20,cwd=self.base)
        self.assertEqual(cp.returncode,0 if success else 2,cp.stderr)
        return json.loads(cp.stdout) if success else cp
    def test_installed_plan_to_draft_exact_hash_replay_and_changed_revision(self):
        from bridge.mac_local.fixtures import discussion
        path=self.base/'discussion.json';path.write_bytes(encode(discussion()));pid=str(uuid.uuid4())
        plan=self.call('desktop','plan','--root',self.root,'--input',path,'--plan-id',pid)
        self.call('desktop','approve',pid,'1','--root',self.root,'--confirm-planning-only','--spec-sha256','0'*64,success=False)
        self.call('desktop','approve',pid,'1','--root',self.root,'--confirm-planning-only','--spec-sha256',plan['spec_sha256'])
        args=('desktop','request',pid,'1','--root',self.root,'--spec-sha256',plan['spec_sha256']);draft=self.call(*args)
        self.assertEqual(draft,self.call(*args));self.assertFalse(draft['publication_approved']);self.assertFalse(draft['execution_approved'])
        preview=self.call('project-preview','--root',self.root,'--request-id',draft['request_id'],'--project-id',str(uuid.uuid4()),'--planning-reference',draft['planning_reference'])
        self.assertEqual(preview['status'],'NOT_PUBLISHED')
        self.call('desktop','cancel',pid,'1','--root',self.root)
        self.call(*args,success=False);self.assertEqual(len(list((self.root/'.ai/drafts').glob('*/draft.json'))),1)
        self.assertEqual(list(self.root.rglob('*.sqlite3')),[])
    def test_dotted_profile_actual_installed_parser_fake_transport_and_task_denial(self):
        cli=self.base/'multica';marker=self.base/'called.json'
        # No member credentials: this executable only records argv and returns empty summaries.
        cli.write_text('#!'+sys.executable+'\nimport sys,json\nfrom pathlib import Path\nPath('+repr(str(marker))+').write_text(json.dumps(sys.argv[1:]))\nprint("[]")\n');cli.chmod(0o700)
        with patch.object(S,'task_context',return_value=False),contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(desktop.main(['environment','--cli',str(cli),'--profile','synthetic.example.test']),0)
        self.assertIn('synthetic.example.test',json.loads(marker.read_bytes()));marker.unlink()
        with patch.object(S,'task_context',return_value=True),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(desktop.main(['environment','--cli',str(cli),'--profile','synthetic.example.test']),2)
        self.assertFalse(marker.exists())

@unittest.skipUnless(sys.platform=='darwin','Native APFS isolated fixture required')
class NativeReviewedInput(unittest.TestCase):
    def setUp(self):
        from native_fixture import Fixture
        self.f=Fixture();self.addCleanup(self.f.close);self.f.apply()
    def send(self,op,**kw):
        from native_fixture import NativeCLI
        from bridge.mac_local.native import run_command
        f=self.f;p=f.base/'operations';p.mkdir(exist_ok=True);file=p/(op['operation_id']+'.json');file.write_bytes(encode(op))
        return run_command(f.path,op['operation'],'operations/'+file.name,reader=f.reader,layout=f.layout,boundary=f.boundary,transport_factory=NativeCLI,deployment=f.deployment,expected_input_sha256=kw.get('input_hash',sha(file.read_bytes())),expected_config_sha256=kw.get('config_hash',sha(f.path.read_bytes())),expected_project_root=kw.get('project_root'))
    def test_exact_input_config_hashes_and_valid_capture_neighbor(self):
        f=self.f;before=(f.base/'private-service/remote.json').read_bytes()
        rid=f.config['canary_requests'][0]['request_id'] # no canary is executed
        f.reopen();rid=f.domain.store.db.execute('SELECT id FROM requests LIMIT 1').fetchone()[0];selected=f.domain.store.project(f.domain.store.request(rid)['data']['project_key'])['data']['root'];f.domain.close();f.domain=None
        op={'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'capture','request_id':rid}
        for bad in ({'input_hash':'0'*64},{'config_hash':'0'*64},{'project_root':str(f.base)}):
            with self.assertRaises(Rejected):self.send(op,**bad)
            self.assertEqual((f.base/'private-service/remote.json').read_bytes(),before)
        result=self.send(op,project_root=selected);self.assertEqual(result['result']['request_id'],rid);self.assertTrue(result['result']['captured'])
        self.assertEqual(self.send(op)['result'],result['result']);self.assertEqual((f.base/'private-service/remote.json').read_bytes(),before)
    def test_planning_approval_cannot_publish_or_bind_execution(self):
        f=self.f;f.reopen();rid=f.domain.store.db.execute('SELECT id FROM requests LIMIT 1').fetchone()[0];f.domain.close();f.domain=None
        before=(f.base/'private-service/remote.json').read_bytes()
        op={'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'bind-execution','request_id':rid,'decision':{'state':'PLANNING_APPROVED','spec_sha256':'0'*64}}
        with self.assertRaises((Rejected,KeyError)):self.send(op)
        self.assertEqual((f.base/'private-service/remote.json').read_bytes(),before)

@unittest.skipUnless(sys.platform=='darwin','Native APFS isolated fixture required')
class TypedWorkflow(unittest.TestCase):
    def setUp(self):
        from native_fixture import Fixture
        self.f=Fixture();self.addCleanup(self.f.close);self.f.apply();self.f.reopen()
        self.root=Path(self.f.config['lanes'][0]['root']);self.rid=next(r['id'] for r in [self.f.domain.store.request(x['id']) for x in self.f.domain.store.db.execute('SELECT id FROM requests')] if r['data']['project_key']==self.f.config['lanes'][0]['key'])
    def test_actual_project_status_runs_handoff_and_wrong_root(self):
        from bridge.mac_local.desktop_workflow import status
        f=self.f;before=f.fake.read();v=status(f.domain,f.workflow,self.root)
        self.assertEqual(v['root'],str(self.root));self.assertTrue(v['requests']);self.assertIn('runs',v['requests'][0]);self.assertEqual(v['requests'][0]['issue_title'],f.provider.get_issue(v['requests'][0]['request_id']).title);self.assertEqual(f.fake.read(),before)
        with self.assertRaises(Rejected):status(f.domain,f.workflow,f.base)
    def test_status_titles_reuse_exact_issue_read_without_extra_query(self):
        from bridge.mac_local.desktop_workflow import status
        f=self.f
        with patch.object(f.provider,'get_issue',wraps=f.provider.get_issue) as get_issue,patch.object(f.provider,'runs',wraps=f.provider.runs) as runs:
            value=status(f.domain,f.workflow,self.root)
        published=[r for r in value['requests'] if r['issue_id']]
        self.assertEqual(get_issue.call_count,len(published));self.assertEqual(runs.call_count,len(published))
        self.assertTrue(all(isinstance(r['issue_title'],str) and r['issue_title'] for r in published))
        self.assertEqual(value['business_effects'],0)

    def test_inert_prepare_capture_exact_replay_then_real_consumer(self):
        from bridge.mac_local.desktop_workflow import prepare
        from bridge.mac_local.native import execute_operation
        f=self.f;rid=next(r['id'] for r in [f.domain.store.request(x['id']) for x in f.domain.store.db.execute('SELECT id FROM requests')] if r['data']['project_key']==f.config['lanes'][0]['key'])
        before=f.fake.read();v=prepare(f.domain,f.workflow,self.root,rid,'capture');self.assertEqual(v,prepare(f.domain,f.workflow,self.root,rid,'capture'));self.assertEqual(f.fake.read(),before)
        result=execute_operation(f.domain,f.workflow,v['operation'],expected_project_root=self.root);self.assertTrue(result['captured']);self.assertEqual(f.fake.read(),before)
    def test_actual_preview_genuine_decision_and_cross_project_denial(self):
        from bridge.mac_local.desktop_workflow import prepare
        from bridge.mac_local.local import save_draft
        from bridge.mac_local.fixtures import discussion
        f=self.f;rid=save_draft(self.root,discussion())['request_id'];f.reader.decision_inventory=lambda:[]
        first=prepare(f.domain,f.workflow,self.root,rid,'publish');self.assertEqual(first['decisions'],[]);self.assertNotIn('operation',first)
        cid=str(uuid.uuid4());body=first['decision_example_inert']+'\n';ref={'issue_id':f.deployment.binding('coordination_issue'),'comment_id':cid,'sha256':sha(body.encode())}
        row={'id':cid,'issue_id':ref['issue_id'],'author_type':'member','author_id':f.deployment.binding('human'),'content':body};f.reader.rows[cid]=row;f.reader.decision_inventory=lambda:[row]
        final=prepare(f.domain,f.workflow,self.root,rid,'publish',ref['sha256']);self.assertEqual(final['operation']['decision'],ref)
        row['author_type']='agent'
        with self.assertRaises(Rejected):prepare(f.domain,f.workflow,self.root,rid,'publish',ref['sha256'])
        self.assertIsNone(f.domain.store.request(rid,required=False))
        with self.assertRaises(Rejected):prepare(f.domain,f.workflow,Path(f.config['lanes'][1]['root']),self.rid,'capture')
    def test_prepare_execute_without_separate_bound_approval_rejects(self):
        from bridge.mac_local.desktop_workflow import prepare
        f=self.f;rid=next(r['id'] for r in [f.domain.store.request(x['id']) for x in f.domain.store.db.execute('SELECT id FROM requests')] if r['data']['project_key']==f.config['lanes'][0]['key'])
        before=f.fake.read()
        with self.assertRaises(Rejected):prepare(f.domain,f.workflow,self.root,rid,'execute')
        self.assertEqual(f.fake.read(),before)

    def test_typed_publication_reentry_and_separate_execution_binding(self):
        from bridge.mac_local.desktop_workflow import prepare
        from bridge.mac_local.native import execute_operation
        from bridge.mac_local.local import save_draft
        from bridge.mac_local.fixtures import discussion
        f=self.f;rid=save_draft(self.root,discussion())['request_id'];available=[];f.reader.decision_inventory=lambda:available
        def approved(action):
            v=prepare(f.domain,f.workflow,self.root,rid,action)
            body=v['decision_example_inert']+'\n';cid=str(uuid.uuid4());row={'id':cid,'issue_id':f.deployment.binding('coordination_issue'),'author_id':f.deployment.binding('human'),'author_type':'member','content':body};available.append(row);f.reader.rows[cid]=row
            return prepare(f.domain,f.workflow,self.root,rid,action,sha(body.encode()))['operation']
        publication=approved('publish');result=execute_operation(f.domain,f.workflow,publication,expected_project_root=self.root)
        count=len(f.fake.read()['issues']);self.assertEqual(execute_operation(f.domain,f.workflow,publication,expected_project_root=self.root),result);self.assertEqual(len(f.fake.read()['issues']),count)
        self.assertEqual(f.provider.runs(rid),[])
        binding=approved('bind-execution');v=execute_operation(f.domain,f.workflow,binding,expected_project_root=self.root);self.assertIn('approval_sha256',v)
        execution=prepare(f.domain,f.workflow,self.root,rid,'execute');self.assertEqual(execution['operation']['approval_sha256'],v['approval_sha256']);self.assertEqual(f.provider.runs(rid),[])
        # Preparing execution is still inert. The existing native release consumer owns actual dispatch.

class DecisionInventory(unittest.TestCase):
    def setUp(self):
        from bridge.mac_local.admission import NativeEvidenceReader
        from bridge.mac_local.deployment import Deployment
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.deployment=Deployment.mock(Path(self.tmp.name).resolve());self.reader=object.__new__(NativeEvidenceReader);r=self.reader;r.deployment=self.deployment;r.executable=Path('/inert/multica');r.profile_args=[];r.check=lambda:None
        self.row=comment({'id':str(uuid.uuid4()),'issue_id':self.deployment.binding('coordination_issue'),'content':'inert','author_type':'member','author_id':self.deployment.binding('human')})
    def test_two_identical_scoped_reads(self):
        calls=[]
        def read(args,limit):calls.append(args);return response(args,[self.row])
        self.reader._read=read;self.assertEqual(self.reader.decision_inventory(),json.loads(response(['--roots-only'],[self.row])[1]));self.assertEqual(len(calls),8)
        self.assertTrue(all(self.row['issue_id'] in a for a in calls));self.assertTrue(all('--profile' not in a for a in calls))
    def test_foreign_duplicate_truncated_and_unknown_cursor_fail_closed(self):
        from bridge.mac_local.domain import GateClosed
        for rows,err in [([self.row,self.row],b''),([{**self.row,'issue_id':str(uuid.uuid4())}],b''),([{**self.row,'content_truncated':True}],b''),([self.row],b'unknown incomplete cursor')]:
            self.reader._read=lambda args,limit:(0,encode(rows),err)
            with self.assertRaises(GateClosed):self.reader.decision_inventory()
    def test_changed_inventory_rejects(self):
        from bridge.mac_local.domain import GateClosed
        calls=[]
        def read(args,limit):calls.append(1);return response(args,[self.row] if len(calls)==1 else [])
        self.reader._read=read
        with self.assertRaises(GateClosed):self.reader.decision_inventory()
