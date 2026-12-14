"""Documented marker consumers and installed promotion flow; synthetic authors/providers."""
import copy,json,os,re,subprocess,sys,tempfile,unittest,uuid
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
import test_fresh as fixtures
from native_fixture import Boundary,NativeCLI
from bridge.mac_local import admission as A,fresh,initializer as I
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.local import Rejected,now
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha

ROOT=Path(__file__).resolve().parents[1]
def examples(prefix,doc='WORKFLOWS.md'):
    return [line for line in (ROOT/'docs'/doc).read_text().splitlines() if line.startswith(prefix+' ')]
def marker(prefix,value):return prefix+' '+json.dumps(value,separators=(',',':'))+'\n'

class Markers(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.dep=Deployment.mock(Path(self.tmp.name).resolve());self.reader=fixtures.Authors(self.dep)
        self.p=object.__new__(A.Admission);self.p.deployment=self.dep;self.p.reader=self.reader
        self.p.evolved=True;self.p.store=None;self.p.sha='f'*64;self.p.config={'canary_requests':[]}
        self.p.recheck=lambda:self.p;self.p.lane=lambda _: {'kind':'ORDINARY'};self.p.fixture_authority=lambda _:False
    def ref(self,content,review=False):
        ref=self.reader.add('unused',{});row=self.reader.rows[ref['comment_id']]
        row.update(content=content,author_id=self.dep.binding('reviewer' if review else 'human'),author_type='agent' if review else 'member')
        ref['sha256']=sha(content.encode());return ref
    def test_complete_documented_business_wrappers_and_full_content_reference(self):
        for line in examples('AIEB-APPROVAL-V1'):
            value=A.document_marker(line,'AIEB-APPROVAL-V1');self.assertEqual(set(value),{'action','binding'})
            ref=self.ref(line+'\n');self.assertEqual(self.p.authorize(value['action'],value['binding'],ref)['binding'],value['binding'])
        text=(ROOT/'docs/WORKFLOWS.md').read_text();reference=json.loads(re.search(r'```json\n(.*?)\n```',text,re.S)[1])
        self.assertEqual(reference['sha256'],sha((examples('AIEB-APPROVAL-V1')[0]+'\n').encode()))
        for line in examples('AIEB-PROJECT-APPROVAL-V1'):
            value=A.document_marker(line,'AIEB-PROJECT-APPROVAL-V1');self.assertEqual(set(value),{'action','binding'})
            self.assertEqual(value['action'],'promote' if value['binding']['mode']=='new_idea' else 'register')
    def test_malformed_duplicate_missing_wrapper_and_wrong_action_reject(self):
        prefix='AIEB-APPROVAL-V1';line=examples(prefix)[0];value=A.document_marker(line,prefix)
        invalid=[prefix+' {broken',prefix+' {"action":"publish","action":"execute"}',line+'\n'+line,' '+line,marker(prefix,value['binding']),marker(prefix,{**value,'action':'execute'}),marker(prefix,{'action':'publish'})]
        for content in invalid:
            with self.subTest(content=content),self.assertRaises(Rejected):self.p.authorize('publish',value['binding'],self.ref(content))
    def test_changed_content_wrong_author_type_or_binding_cannot_authorize(self):
        line=examples('AIEB-APPROVAL-V1')[0];value=A.document_marker(line,'AIEB-APPROVAL-V1')
        for change in ({'content':line+'changed'},{'author_id':self.dep.binding('builder')},{'author_type':'agent'},{'content_truncated':True}):
            ref=self.ref(line);self.reader.rows[ref['comment_id']].update(change)
            with self.subTest(change=change),self.assertRaises(Rejected):self.p.authorize('publish',value['binding'],ref)
        binding=copy.deepcopy(value['binding']);binding['spec_sha256']='0'*64
        with self.assertRaises(Rejected):self.p.authorize('publish',binding,self.ref(line))
    def test_fresh_returned_bindings_review_first_line_and_actual_run_consumer(self):
        line=examples('AIEB-SETUP-AUTHORITY-V1','NATIVE-SETUP.md')[0];expected=A.document_marker(line,'AIEB-SETUP-AUTHORITY-V1')
        self.p.config={'fresh_setup':{'contract':expected,'authority_decision':self.ref(line)}};fresh.verify_authority(self.p)
        for content in [line+'\n'+line,marker('AIEB-SETUP-AUTHORITY-V1',{'binding':expected})]:
            self.p.config['fresh_setup']['authority_decision']=self.ref(content)
            with self.assertRaises(Rejected):fresh.verify_authority(self.p)
        review_line=examples('AIEB-FRESH-ADMISSION-V1','NATIVE-SETUP.md')[0];binding=A.document_marker(review_line,'AIEB-FRESH-ADMISSION-V1')
        content='REVIEW_PASS\n'+review_line+'\n';ref=self.ref(content,review=True)
        # Real completed-run consumer, with only its external read replaced.
        native=object.__new__(A.NativeEvidenceReader);native.deployment=self.dep;native.executable=Path('/synthetic/multica');native.profile_args=[]
        task=str(uuid.uuid4());row=self.reader.rows[ref['comment_id']];row['source_task_id']=task
        run={'id':task,'agent_id':self.dep.binding('reviewer'),'issue_id':self.dep.binding('coordination_issue'),'runtime_id':self.dep.binding('runtime'),'status':'completed'}
        native._read=lambda *_:(0,encode([run]),b'');self.reader.production=True;self.reader.verify_review_run=native.verify_review_run
        self.p._review(ref,'AIEB-FRESH-ADMISSION-V1',binding)
        for change in ({'status':'running'},{'agent_id':self.dep.binding('builder')},{'runtime_id':str(uuid.uuid4())}):
            with patch.object(native,'_read',return_value=(0,encode([{**run,**change}]),b'')),self.assertRaises(Rejected):self.p._review(ref,'AIEB-FRESH-ADMISSION-V1',binding)
        for bad in ['prose\n'+content,'REVIEW_PASS\n'+marker('AIEB-FRESH-ADMISSION-V1',{'binding':binding}),content+review_line]:
            badref=self.ref(bad,review=True);self.reader.rows[badref['comment_id']]['source_task_id']=task
            with self.assertRaises(Rejected):self.p._review(badref,'AIEB-FRESH-ADMISSION-V1',binding)

@unittest.skipUnless(sys.platform in ('darwin','linux') and sys.prefix!=sys.base_prefix,'Actual installed native consumers required')
class Promotion(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.FreshSetup();self.addCleanup(self.f.doCleanups);self.f.setUp();self.f.admit();self.boundary=Boundary()
        self.assertEqual(set(A.document_marker(examples('AIEB-SETUP-AUTHORITY-V1','NATIVE-SETUP.md')[0],'AIEB-SETUP-AUTHORITY-V1')),set(fresh.contract(self.f.spec)))
        documented=A.document_marker(examples('AIEB-FRESH-ADMISSION-V1','NATIVE-SETUP.md')[0],'AIEB-FRESH-ADMISSION-V1');returned=fresh.review_binding(self.f.c)
        self.assertEqual(set(documented),set(returned));self.assertEqual(documented['required_native_checks'],returned['required_native_checks'])
    def send(self,value):
        from bridge.mac_local.native import run_command
        f=self.f;name=value['operation_id']+'.json';OwnedTree(f.dep.path('operation_root')).write(name,encode(value))
        return run_command(f.path,value['operation'],name,submit_mode=True,reader=f.reader,layout=f.layout,boundary=self.boundary,transport_factory=NativeCLI)['result']
    def promotion(self,spec):
        f=self.f;key=str(uuid.uuid4());idea=f.dep.path('incubator')/key;idea.mkdir();root=f.dep.path('desktop')/('Project-'+key)
        origin=b'# Approved origin\n\nPreserve decisions verbatim.\n';tree=OwnedTree(idea);tree.write('materials/origin.md',origin);tree.write('materials/spec.md',spec)
        from importlib.resources import files
        packet=json.loads(files('bridge.mac_local').joinpath('data/examples/promotion.json').read_bytes());packet.update(request_id=key,created_at=now(),formal_project={'title':'Approved project','folder_name':root.name})
        r={'project_key':key,'domain':{'domain_id':f.c['domain_id'],'generation':1},'revision':0,'mode':'new_idea','root':str(root),'idea_root':str(idea),'project_id':None,'resource_id':None,'root_identity':None,'idea_identity':f.dep.identity(idea),'packet':packet,'materials':{k:sha(tree.read(v)) for k,v in packet['bundle'].items()},'daemon_id':f.dep.binding('daemon'),'execution_mode':'in_place'}
        # Preserve the complete documented wrapper and substitute actual returned input.
        example=A.document_marker(examples('AIEB-PROJECT-APPROVAL-V1')[1],'AIEB-PROJECT-APPROVAL-V1');example['binding']=r
        decision=f.reader.human('AIEB-PROJECT-APPROVAL-V1',example)
        return {'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'register-project','registration':r,'decision':decision},root,origin
    def remote(self):return json.loads((self.f.base/'private-service/remote.json').read_bytes())
    def cli(self,*args):
        cp=subprocess.run([str(Path(sys.prefix)/'bin/ai-engineering-os'),*map(str,args)],cwd=self.f.base,capture_output=True,text=True,timeout=20)
        self.assertEqual(cp.returncode,0,cp.stderr);return json.loads(cp.stdout)
    def test_linux_network_spec_interrupted_scaffold_reentry_and_immutable_origin(self):
        spec=b'# Approved specification\n\nImplement a Rust service on Linux using approved crates and HTTPS APIs.\nUse the approved secret store; validate with cargo test.\n'
        op,root,origin=self.promotion(spec);original=I.Initializer.initialize
        for point in ('promotion:staging','promotion:scaffold','promotion:rename'):
            def interrupted(instance,*args,**kwargs):
                instance.checkpoint=lambda at: (_ for _ in ()).throw(InterruptedError(at)) if at==point else None
                return original(instance,*args,**kwargs)
            with patch.object(I.Initializer,'initialize',interrupted),self.assertRaises(InterruptedError):self.send(op)
        result=self.send(op);before=self.remote();onboard=(root/'.ai/onboarding.json').read_bytes()
        self.assertEqual(self.send(op),result);self.assertEqual(self.remote(),before)
        self.assertEqual((root/'.ai/specs/initial.md').read_bytes(),spec);self.assertEqual((root/'.ai/origin.md').read_bytes(),origin)
        for name in ('AGENTS.md','.ai/PROJECT.md','.ai/ARCHITECTURE.md','.ai/DECISIONS.md'):
            text=(root/name).read_text();self.assertIn('specs/initial.md',text)
            for injected in ('Mac Builder','Mac Reviewer','Python','standard-library CLI','No network','no-network','unittest discover'):self.assertNotIn(injected,text)
        self.assertEqual(before['issues'],{});self.assertTrue(all(not r for r in before['runs'].values()))
        (root/'.ai/specs/initial.md').write_bytes(spec+b'changed')
        with self.assertRaises(Rejected):self.send(op)
        self.assertEqual(self.remote(),before);self.assertEqual((root/'.ai/onboarding.json').read_bytes(),onboard)
    def test_constrained_spec_installed_draft_preview_separate_publication_and_replay(self):
        spec=b'# Approved local scope\n\nPython standard library only; no network or credentials.\nValidate with python3 -m unittest.\n'
        op,root,_=self.promotion(spec);result=self.send(op);before=self.remote();self.assertEqual(before['issues'],{})
        self.assertEqual(result['root'],str(root));self.assertEqual((root/'.ai/specs/initial.md').read_bytes(),spec)
        from bridge.mac_local.fixtures import discussion
        inputfile=self.f.base/'discussion.json';inputfile.write_bytes(encode(discussion()))
        draft=self.cli('project-draft','--root',result['root'],'--input',inputfile);rid=draft['request_id'];self.assertNotEqual(rid,op['registration']['project_key'])
        self.assertEqual(draft,self.cli('project-draft','--root',result['root'],'--input',inputfile,'--request-id',rid))
        preview=self.cli('project-preview','--root',result['root'],'--request-id',rid,'--project-id',result['project_id'],'--planning-reference','SYNTHETIC_EXPLICIT_PLANNING')
        self.assertEqual(before,self.remote());f=self.f
        bind={'envelope':op['registration']['domain'],'request_id':rid,'project_key':op['registration']['project_key'],'project_id':result['project_id'],'resource_id':result['resource_id'],'packet_sha256':preview['packet_sha256'],'spec_sha256':preview['spec_sha256']}
        def publication(decision):return {'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'publish','project_key':bind['project_key'],'request_id':rid,'decision':decision}
        for decision in [op['decision'],f.reader.human('AIEB-APPROVAL-V1',bind),f.reader.human('AIEB-APPROVAL-V1',{'action':'execute','binding':bind})]:
            with self.assertRaises(Rejected):self.send(publication(decision))
            self.assertEqual(before,self.remote())
        good=f.reader.human('AIEB-APPROVAL-V1',{'action':'publish','binding':bind});pub=publication(good);receipt=self.send(pub);effects=self.remote()
        self.assertEqual(self.send(pub),receipt);self.assertEqual(self.remote(),effects)
        self.assertEqual(len(effects['issues']),1);self.assertEqual(effects['issues'][receipt['issue_id']]['status'],'backlog');self.assertTrue(all(not r for r in effects['runs'].values()))
        self.assertEqual(effects['effects']['execute'],0)
        with self.assertRaises(Rejected):self.send({'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'bind-execution','request_id':rid,'decision':good})
        self.assertEqual(self.remote(),effects)
        self.assertEqual(self.send(op),result);self.assertEqual(self.remote(),effects)

class PortablePromotion(unittest.TestCase):
    def test_mock_domain_neutral_guidance_and_original_bytes_on_both_hosts(self):
        from bridge.mac_local.domain import Domain
        from importlib.resources import files
        with tempfile.TemporaryDirectory(prefix='aieb-portable-promotion-') as tmp:
            base=Path(tmp).resolve();dep=Deployment.mock(base);desktop=base/'Desktop';desktop.mkdir()
            with Domain.create_test(base/'domain',deployment=dep) as domain:
                for spec in (b'Rust/Linux; HTTPS and approved external dependencies.\n',b'Local Python only; no credentials or network.\n'):
                    key=str(uuid.uuid4());idea=base/key;idea.mkdir();tree=OwnedTree(idea);origin=b'Exact approved origin.\n'
                    tree.write('materials/origin.md',origin);tree.write('materials/spec.md',spec)
                    packet=json.loads(files('bridge.mac_local').joinpath('data/examples/promotion.json').read_bytes());packet.update(request_id=key,created_at=now(),formal_project={'title':'Approved','folder_name':'Project-'+key})
                    root=desktop/packet['formal_project']['folder_name']
                    approval={'mode':'TEST_AUTHORITY','action':'promote','envelope':domain.envelope,'request_id':key,'packet_sha256':sha(encode(packet)),'origin_sha256':sha(origin),'spec_sha256':sha(spec),'idea_root':str(idea),'idea_identity':dep.identity(idea),'destination':str(root)}
                    args=dict(idea_root=idea,desktop=desktop,envelope=domain.envelope,approval=approval)
                    result=I.Initializer(domain).initialize(packet,**args);self.assertEqual(I.Initializer(domain).initialize(packet,**args),result)
                    self.assertEqual((root/'.ai/specs/initial.md').read_bytes(),spec);self.assertEqual((root/'.ai/origin.md').read_bytes(),origin)
                    guidance=(root/'AGENTS.md').read_text();self.assertIn('approved specification',guidance)
                    for injected in ('Mac Builder','Python standard-library CLI','No network or credentials'):self.assertNotIn(injected,guidance)
                self.assertEqual(domain.store.db.execute('SELECT count(*) FROM requests').fetchone()[0],0)
                self.assertEqual(domain.store.db.execute("SELECT count(*) FROM effects WHERE kind IN ('create','execute','project','resource')").fetchone()[0],0)
