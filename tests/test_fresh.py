"""Real fresh CLI/admission/store/provider consumers; synthetic authors and transport."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch
from native_fixture import Evidence,NativeCLI,Boundary
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.admission import Layout,load_admission,digest
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.installation import record
from bridge.mac_local.local import Rejected,save_draft,prepare_preview,TRIGGER
from bridge.mac_local import fresh
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha

class Authors(Evidence):
    def human(self,prefix,binding):
        ref=self.add(prefix,binding);row=self.rows[ref['comment_id']];row.update(author_id=self.deployment.binding('human'),author_type='member');return ref

@unittest.skipUnless(sys.platform in ('darwin','linux') and sys.prefix!=sys.base_prefix,'Actual copied installed macOS/Linux entry required')
class FreshSetup(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-fresh-');self.base=Path(self.tmp.name).resolve();self.base.chmod(0o700)
        self.addCleanup(self.tmp.cleanup)
        if sys.platform=='linux':
            from bridge.mac_local.fs_identity import persistent
            try:persistent(self.base);persistent(Path(sys.prefix))
            except Rejected as e:self.skipTest('Actual Linux native identity unavailable: '+str(e))
        for n in ('Desktop','Desktop/Ideas','evidence','configs','private-service','LaunchAgents'):(self.base/n).mkdir(parents=True,exist_ok=True)
        v=Deployment.mock(self.base).value;v.update(mode='NATIVE_LINUX' if sys.platform=='linux' else 'NATIVE_MAC',profile='synthetic-approved',endpoint='https://synthetic.invalid',incubator=str(self.base/'Desktop/Ideas'))
        p=self.base/'evidence/authorization.txt';p.write_text('Synthetic source: no production authority.\n');ref={'path':str(p),'sha256':sha(p.read_bytes())}
        (p.parent/'authority.json').write_bytes(encode({'sha256':ref['sha256'],'source_kind':'explicit_user_attachment','provenance':'SYNTHETIC'}))
        v['authorities']={'original':ref};v['service_paths']={'cwd':str(self.base/'private-service'),'launchagents':str(self.base/'LaunchAgents'),'logs':str(self.base/'private-service/logs')}
        self.dep=Deployment(encode(v));d=self.base/'deployment.json';d.write_bytes(self.dep.encoded);self.layout=Layout.isolated(self.base,deployment=self.dep);self.reader=Authors(self.dep)
        release=self.base/'synthetic-release.json';release.write_bytes(encode({'synthetic':True}));self.inst=record(wheel_sha256='f'*64,release_manifest=release)
        python=Path(sys.executable)
        self.spec={'schema':1,'domain_id':str(uuid.uuid4()),'deployment':{'path':str(d),'sha256':self.dep.sha},'service':{'interpreter':str(python),'interpreter_sha256':sha(python.read_bytes()),'program':'bridge.mac_local.runner','cli':str(python),'cli_sha256':sha(python.read_bytes()),'profile':'synthetic-approved',**v['service_paths']},'authority_decision':None,'service_install':True}
        self.spec['authority_decision']=self.reader.human('AIEB-SETUP-AUTHORITY-V1',fresh.contract(self.spec))
        self.path=self.base/'configs/config-v0.json'
        fresh.prepare(self.spec,self.path,self.inst)
        self.c=__import__('json').loads(self.path.read_bytes());self.c['review']=self.reader.add('AIEB-FRESH-ADMISSION-V1',fresh.review_binding(self.c));self.path.write_bytes(encode(self.c))
    def tearDown(self):self.tmp.cleanup()
    def permit(self):return load_admission(self.path,reader=self.reader,layout=self.layout)
    def admit(self,**kw):return fresh.admit(self.path,reader=self.reader,layout=self.layout,**kw)
    def test_actual_cli_prepare_validate_admit_and_identical_reentry(self):
        from bridge.mac_local.__main__ import run,parser
        proposal_dir=self.base/'configs/cli-proposal';proposal_dir.mkdir();spec_path=self.base/'input.json';spec_path.write_bytes(encode(self.spec));installation_path=self.base/'installation.json';installation_path.write_bytes(encode(self.inst))
        prepared=run(parser().parse_args(['fresh','prepare','--input',str(spec_path),'--installation',str(installation_path),'--config',str(proposal_dir/'config-v0.json')]))
        self.assertIsNone(prepared['review']);self.assertFalse(self.layout.domain_root.exists())
        original=fresh.validate
        def validate(path,**kw):return original(path,reader=self.reader,layout=self.layout)
        with patch.object(fresh,'validate',side_effect=validate):
            self.assertTrue(run(parser().parse_args(['fresh','validate','--config',str(self.path)]))['valid'])
            self.assertFalse(run(parser().parse_args(['fresh','admit','--config',str(self.path)]))['reentry'])
            self.assertTrue(run(parser().parse_args(['fresh','admit','--config',str(self.path)]))['reentry'])
        with self.permit().open() as d:
            for table in ('projects','requests','effects','events'):self.assertEqual(d.store.db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
            with self.assertRaises(BlockingIOError):self.permit().open()
    def test_no_review_wrong_author_changed_authority_and_foreign_state(self):
        good=copy.deepcopy(self.c)
        for change in ('missing','wrong_author','changed_scope'):
            c=copy.deepcopy(good)
            if change=='missing':c['review']=None
            elif change=='wrong_author':self.reader.rows[c['review']['comment_id']]['author_id']=self.dep.binding('builder')
            else:c['fresh_setup']['contract']['business_execution']=True
            self.path.write_bytes(encode(c))
            with self.assertRaises((Rejected,TypeError)):self.admit()
            self.reader.rows[good['review']['comment_id']]['author_id']=self.dep.binding('reviewer')
            self.assertFalse(self.layout.domain_root.exists())
        self.path.write_bytes(encode(good));self.layout.domain_root.mkdir()
        with self.assertRaisesRegex(Rejected,'Existing state'):self.admit()
    def test_interrupted_creation_holds_no_reset_and_completed_reentry(self):
        def stop(at):raise InterruptedError(at)
        with self.assertRaises(InterruptedError):self.admit(checkpoint=stop)
        self.assertFalse(self.layout.domain_root.exists())
        with self.assertRaisesRegex(Rejected,'unresolved'):self.admit()
        with self.assertRaises((Rejected,OSError)):self.permit().open()
    def test_completion_interruption_reentry_and_replacement_denied(self):
        def stop(at):
            if at=='complete':raise InterruptedError(at)
        with self.assertRaises(InterruptedError):self.admit(checkpoint=stop)
        self.assertTrue(self.admit()['reentry'])
        p=self.layout.domain_root/'state.sqlite3';raw=p.read_bytes();p.rename(p.with_suffix('.original'));p.write_bytes(raw);p.chmod(0o600)
        with self.assertRaises(Rejected):self.permit().open()
    def test_fresh_successor_preserves_genesis_and_rejects_old_admission(self):
        from bridge.mac_local import evolution as E
        self.admit();c=copy.deepcopy(self.c);before=E.snapshot(c['root'],deployment=self.dep)
        folder=self.base/'configs/revision-1';folder.mkdir();path=folder/'config-v1.json'
        c.update(revision=1,review=None,config_path=str(path),evolution_plan=str(folder/'evolution-plan.json'),predecessor={'path':str(self.path),'file_sha256':sha(self.path.read_bytes()),'config_sha256':digest(self.c),'runtime_source_sha256':self.c['source_sha256'],'candidate_source_sha256':self.c['candidate_source_sha256'],'review':self.c['review']},genesis={'path':str(self.layout.domain_root/'domain.json'),'sha256':before['genesis_sha256'],'root_identity':before['root_identity'],'db_identity':before['db_identity']})
        boundary=Boundary();plan=E.prepare(c,self.reader,boundary=boundary,deployment=self.dep)
        Path(c['evolution_plan']).write_bytes(encode(plan));c['review']=self.reader.add('AIEB-INSTALL-EVOLUTION-V1',E.review_binding(c,plan,deployment=self.dep));path.write_bytes(encode(c))
        result=E.apply(c,plan,self.reader,test=True,boundary=boundary,deployment=self.dep);self.assertTrue(result['preserved'])
        E.check_preserved(before,c['root'],deployment=self.dep)
        with load_admission(path,reader=self.reader,layout=self.layout).open() as d:d.check()
        with self.assertRaises(Rejected):self.permit().open()
        lock=self.layout.domain_root/'runner.lock';lock.rename(lock.with_suffix('.original'));lock.write_bytes(b'');lock.chmod(0o600)
        with self.assertRaises(Rejected):load_admission(path,reader=self.reader,layout=self.layout).open()
    def test_review_binding_entry_rejects_changed_core(self):
        review=self.c['review'];c=copy.deepcopy(self.c);c['review']=None;self.path.write_bytes(encode(c))
        from bridge.mac_local.__main__ import run,parser
        ref=self.base/'review-reference.json';ref.write_bytes(encode(review));original=fresh.bind_review
        with patch.object(fresh,'bind_review',side_effect=lambda path,reference:original(path,reference,reader=self.reader,layout=self.layout)):
            run(parser().parse_args(['fresh','bind-review','--config',str(self.path),'--review-reference',str(ref)]))
        self.assertEqual(__import__('json').loads(self.path.read_bytes()),self.c)
        c['service']['profile']='wrong';self.path.write_bytes(encode(c))
        with self.assertRaises(Rejected):fresh.bind_review(self.path,review,reader=self.reader,layout=self.layout)
    def test_fresh_configured_incubator_promotion_and_reentry_stays_unpublished(self):
        from bridge.mac_local.local import now
        from bridge.mac_local.native import run_command
        self.admit();key=str(uuid.uuid4());idea=self.dep.path('incubator')/'one-idea';idea.mkdir();root=self.dep.path('desktop')/'New-Project'
        tree=OwnedTree(idea);tree.write('materials/origin.md',b'# Synthetic origin\n');tree.write('materials/spec.md',b'# Synthetic specification\n')
        from importlib.resources import files
        packet=__import__('json').loads(files('bridge.mac_local').joinpath('data/examples/promotion.json').read_bytes())
        packet.update(request_id=key,created_at=now(),formal_project={'title':'Synthetic new','folder_name':root.name})
        r={'project_key':key,'domain':{'domain_id':self.c['domain_id'],'generation':1},'revision':0,'mode':'new_idea','root':str(root),'idea_root':str(idea),'project_id':None,'resource_id':None,'root_identity':None,'idea_identity':self.dep.identity(idea),'packet':packet,'materials':{k:sha(tree.read(v)) for k,v in packet['bundle'].items()},'daemon_id':self.dep.binding('daemon'),'execution_mode':'in_place'}
        decision=self.reader.human('AIEB-PROJECT-APPROVAL-V1',{'action':'promote','binding':r});op={'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'register-project','registration':r,'decision':decision}
        name=op['operation_id']+'.json';OwnedTree(self.dep.path('operation_root')).write(name,encode(op));boundary=Boundary()
        def call():return run_command(self.path,'register-project',name,submit_mode=True,reader=self.reader,layout=self.layout,boundary=boundary,transport_factory=NativeCLI)
        first=call()['result'];self.assertEqual(call()['result'],first);self.assertTrue(root.is_dir())
        remote=__import__('json').loads((self.base/'private-service/remote.json').read_bytes());self.assertEqual(remote['issues'],{});self.assertTrue(all(not x for x in remote['runs'].values()))
    def test_fresh_corrupt_store_containment_and_replaced_lock_denial(self):
        from bridge.mac_local.lifecycle import service_command
        self.admit();boundary=Boundary()
        def call(verb):return service_command(self.path,verb,reader=self.reader,layout=self.layout,boundary=boundary,transport_factory=NativeCLI)
        call('install');db=self.layout.domain_root/'state.sqlite3';db.write_bytes(b'corrupt SQLite, same object')
        result=call('diagnose');self.assertFalse(result['business_identity_valid'])
        self.assertFalse(call('safe-stop')['application_control_success'])
        lock=self.layout.domain_root/'runner.lock';lock.rename(lock.with_suffix('.original'));lock.write_bytes(b'');lock.chmod(0o600)
        before=list(boundary.calls)
        with self.assertRaises(Rejected):call('safe-stop')
        self.assertNotIn('bootout',boundary.calls[len(before):])
    def test_real_provider_registration_publication_separate_execution_and_lifecycle(self):
        self.admit()
        from bridge.mac_local.lifecycle import open_runtime,submit,service_command
        from bridge.mac_local.fixtures import discussion
        boundary=Boundary()
        d,runner=open_runtime(self.path,reader=self.reader,layout=self.layout,transport_factory=NativeCLI)
        root=self.base/'Desktop/Existing';root.mkdir();key=str(uuid.uuid4())
        r={'project_key':key,'domain':d.envelope,'revision':0,'mode':'existing_project','root':str(root),'idea_root':None,'project_id':str(uuid.uuid4()),'resource_id':str(uuid.uuid4()),'root_identity':self.dep.identity(root),'idea_identity':None,'packet':None,'materials':None,'daemon_id':self.dep.binding('daemon'),'execution_mode':'in_place'}
        fake=runner.workflow.provider.transport;data=fake.read();data['projects'][r['project_id']]={'id':r['project_id'],'workspace_id':self.c['workspace_id'],'title':'Synthetic','description':''};data['resources'][r['project_id']]=[{'id':r['resource_id'],'project_id':r['project_id'],'workspace_id':self.c['workspace_id'],'type':'local_directory','resource_ref':{'local_path':str(root),'daemon_id':r['daemon_id'],'execution_mode':'in_place'}}];fake.save(data);d.close()
        decision=self.reader.human('AIEB-PROJECT-APPROVAL-V1',{'action':'register','binding':r})
        op={'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'register-project','registration':r,'decision':decision}
        def send(value):
            from bridge.mac_local.native import run_command
            name=value['operation_id']+'.json';OwnedTree(self.dep.path('operation_root')).write(name,encode(value))
            return run_command(self.path,value['operation'],name,submit_mode=True,reader=self.reader,layout=self.layout,boundary=boundary,transport_factory=NativeCLI)
        self.assertEqual(send(op)['result']['project_id'],r['project_id']);self.assertEqual(send(op)['result']['project_id'],r['project_id'])
        draft=save_draft(root,discussion());rid=draft['request_id'];preview=prepare_preview(root,rid,r['project_id'],human_trigger=TRIGGER,approval_ref='synthetic separate decision')
        binding={'envelope':r['domain'],'request_id':rid,'project_key':key,'project_id':r['project_id'],'resource_id':r['resource_id'],'packet_sha256':preview['packet_sha256'],'spec_sha256':preview['spec_sha256']}
        publish=self.reader.human('AIEB-APPROVAL-V1',{'action':'publish','binding':binding})
        op={'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'publish','project_key':key,'request_id':rid,'decision':publish}
        receipt=send(op)['result'];self.assertEqual(fake.read()['issues'][receipt['issue_id']]['status'],'backlog')
        with self.assertRaises(Rejected):send({'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'bind-execution','request_id':rid,'decision':publish})
        self.assertTrue(all(not runs for runs in fake.read()['runs'].values()))
        service_command(self.path,'install',reader=self.reader,layout=self.layout,boundary=boundary,transport_factory=NativeCLI)
        self.assertNotIn('bootstrap',boundary.calls)
        service_command(self.path,'rollback',reader=self.reader,layout=self.layout,boundary=boundary,transport_factory=NativeCLI)
        self.assertTrue(root.is_dir());self.assertTrue((self.layout.domain_root/'state.sqlite3').is_file())
