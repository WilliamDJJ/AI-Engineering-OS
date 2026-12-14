"""Synthetic native-consumer inputs, never actual acceptance or launchctl effects."""
import copy
from dataclasses import asdict,replace
from pathlib import Path
import json
import os
import sys
import tempfile
import uuid
from bridge.mac_local import evolution as E,fs_identity as I,identity_upgrade as U
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.admission import Admission,Layout,digest
from bridge.mac_local.domain import source_identity,candidate_source_identity
from bridge.mac_local.local import save_draft,prepare_preview,TRIGGER,Rejected
from bridge.mac_local.fixtures import discussion,comments
from bridge.mac_local.testing import FakeCLI
from bridge.mac_local.provider import ScopedProvider
from bridge.mac_local.workflow import Workflow
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha

def fixture_service(python, program, paths):
    """Bind the fixture's two executable roles to one observation of the same file."""
    executable_sha256 = sha(python.read_bytes())
    return {
        'interpreter': str(python), 'interpreter_sha256': executable_sha256,
        'program': str(program), 'cli': str(python), 'cli_sha256': executable_sha256,
        **paths,
    }


class Evidence:
    production=False
    def __init__(self,deployment):self.deployment=deployment;self.rows={}
    def comment(self,ref):return copy.deepcopy(self.rows[ref['comment_id']])
    def add(self,prefix,payload):
        cid=str(uuid.uuid4());content='REVIEW_PASS\n'+prefix+' '+json.dumps(payload,sort_keys=True)+'\n'
        self.rows[cid]={'id':cid,'issue_id':self.deployment.binding('coordination_issue'),'author_id':self.deployment.binding('reviewer'),'author_type':'agent','content':content}
        return {'issue_id':self.deployment.binding('coordination_issue'),'comment_id':cid,'sha256':sha(content.encode())}

class Boundary:
    production=False
    def __init__(self):self.running=False;self.calls=[];self.uncertain=False;self.entry=None
    def call(self,verb,target):
        self.calls.append(verb)
        if verb=='print':return {'returncode':0 if self.running else 1,'pid':321 if self.running else None,'absent':not self.running,**(self.entry or {})}
        if verb in ('bootstrap','kickstart'):self.running=True
        if verb=='bootout':self.running=False
        if self.uncertain:self.uncertain=False;raise Rejected('Simulated uncertain lifecycle outcome')
        return {'returncode':0}

class NativeCLI(FakeCLI):
    def __init__(self,domain,root,**kw):
        super().__init__(domain,root,**kw);self.actor={'id':domain.deployment.binding('human'),'type':'member'}
    def call(self,args):
        if args==['project','list']:
            self.domain.check();self.calls.append(args)
            return [dict(row,status='active') for row in self.read()['projects'].values()],''
        if args[:2]==['project','create']:
            value,error=super().call(args)
            value.update(creator_id=self.actor['id'],creator_type=self.actor['type'])
            data=self.read();data['projects'][value['id']]=value;self.save(data)
            return value,error
        return super().call(args)

class Fixture:
    def __init__(self,*,enroll=True,fixture_source='TEST_ONLY_FIXTURE_AUTHORITY'):
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-native-');self.base=Path(self.tmp.name).resolve();self.domain=None
        v=Deployment.mock(self.base).value;v.update(mode='NATIVE_MAC',endpoint='https://mock.invalid',profile=None,legacy_config_relative='configs',legacy_native_relative='native-config.json',operations_relative='operations')
        v['fixture_policy']={'m2_folder':'Existing-Project','source':fixture_source}
        v['native_evidence_root']=str(self.base/'amendment');self.deployment=None
        for name in ('Desktop','evidence','amendment','configs','private-service','LaunchAgents','bridge/mac_local'):(self.base/name).mkdir(parents=True,exist_ok=True)
        self.base.chmod(0o700)
        refs={}
        for key,rel in [('original','evidence/authorization.txt'),('amendment','amendment/USER-SCOPE-AMENDMENT.txt'),('enrollment','evidence/enrollment.txt')]:
            p=self.base/rel;p.write_text('TEST_ONLY simulated '+key+' authority\n');refs[key]={'path':str(p),'sha256':sha(p.read_bytes())}
        refs['original']['phase']=fixture_source
        for key,folder in [('original','evidence'),('amendment','amendment')]:
            (self.base/folder/'authority.json').write_bytes(encode({'sha256':refs[key]['sha256'],'source_kind':'explicit_user_attachment','provenance':'ISOLATED_FIXTURE_NOT_HUMAN'}))
        preflight=self.base/'amendment/preflight.json';preflight.write_bytes(encode({'shared_automation_check':{'assessment':{'concrete_conflict_found':False}}}));refs['preflight']={'path':str(preflight),'sha256':sha(preflight.read_bytes())}
        v['authorities']=refs;v['service_paths']={'cwd':str(self.base/'private-service'),'launchagents':str(self.base/'LaunchAgents'),'logs':str(self.base/'domain/logs')}
        self.deployment=Deployment(encode(v));self.layout=Layout.isolated(self.base,deployment=self.deployment);self.reader=Evidence(self.deployment)
        program=self.base/'bridge/mac_local/runner.py';program.write_text('# Inert historical path pin; never executed.\n')
        lanes=[]
        for kind,name in [('M2','Existing-Project'),('M3','Promoted-Project')]:
            root=self.base/'Desktop'/name;root.mkdir();idea=self.base/'Desktop/Idea-Incubator/idea' if kind=='M3' else None
            if idea:idea.mkdir(parents=True)
            lanes.append({'key':str(uuid.uuid4()),'kind':kind,'root':str(root),'idea_root':str(idea) if idea else None,'project_id':str(uuid.uuid4()),'resource_id':str(uuid.uuid4())})
        python=Path(sys.executable).resolve()
        c={'schema_version':2,'domain_id':str(uuid.uuid4()),'generation':1,'root':str(self.layout.domain_root),'source_sha256':source_identity(),'candidate_source_sha256':candidate_source_identity(),'workspace_id':self.deployment.binding('workspace'),'authority':refs['original'],'scope_evidence':{k:refs[k] for k in ('amendment','preflight')},'lanes':lanes,'actor':{'id':self.deployment.binding('human'),'type':'member'},'review':None,'deployment_mode':'NATIVE_MAC_NEW_REQUESTS','legacy_migration_status':'NOT_APPLICABLE_TO_CURRENT_MAC_DEPLOYMENT',
           'service':fixture_service(python, program, v['service_paths']),'canary_requests':[{'request_id':str(uuid.uuid4()),'project_key':l['key']} for l in lanes]}
        c['review']=self.reader.add('AIEB-NATIVE-ADMISSION-V1',{'result':'NATIVE_ADMISSION_PASS','deployment_mode':c['deployment_mode'],'domain_id':c['domain_id'],'generation':1,'runtime_source_sha256':c['source_sha256'],'candidate_source_sha256':c['candidate_source_sha256'],'config_core_sha256':digest({k:x for k,x in c.items() if k!='review'}),'authority_sha256':refs['original']['sha256'],'amendment_sha256':refs['amendment']['sha256'],'preflight_sha256':refs['preflight']['sha256']})
        self.path=self.base/'native-config.json';self.config=c;self.path.write_bytes(encode(c))
        self.domain=self.permit().open(create=True);self.connect()
        for lane in lanes:self.domain.admission.reserve(self.domain,lane['key'])
        self.milestone_refs={}
        for index,kind in enumerate(('M2','M3')):
            rid=self.request(index);receipt=self.workflow.publish(rid);data=self.fake.read();data['issues'][receipt['issue_id']]['status']='in_review'
            issue=replace(self.provider.get_issue(rid),status='in_review');inventory=comments(issue,deployment=self.deployment);data['comments'][issue.id]=[asdict(x) for x in inventory.records];self.fake.save(data)
            handoff=self.workflow.capture_handoff(rid);self.milestone_refs[kind]=self.reader.add('AIEB-MILESTONE-V1',{'result':'PASS','kind':kind,'domain_id':c['domain_id'],'request_id':rid,'issue_id':issue.id,'handoff_sha256':handoff['sha256']})
        self.old=copy.deepcopy(c);self.old_path=self.path;self.domain.close();self.domain=None;self.path=self.base/'configs/config-v1.json';self.boundary=Boundary()
        c=copy.deepcopy(c);c.update(schema_version=3,revision=1,review=None,predecessor={'path':str(self.old_path),'file_sha256':sha(self.old_path.read_bytes()),'config_sha256':digest(self.old),'runtime_source_sha256':self.old['source_sha256'],'candidate_source_sha256':self.old['candidate_source_sha256'],'review':self.old['review']},genesis={'path':str(self.layout.domain_root/'domain.json'),'sha256':sha((self.layout.domain_root/'domain.json').read_bytes()),'root_identity':I.persistent(self.layout.domain_root),'db_identity':I.persistent(self.layout.domain_root/'state.sqlite3')},config_path=str(self.path),ordinary_policy={'version':1,'registration':'EXACT_MEMBER_DECISION','root_policy':'INDEPENDENT_DESKTOP_PEER','fixture_authority_for_ordinary':False},evolution_plan=str(self.path.parent/'evolution-plan.json'))
        self.config=c
        if enroll:
            before=E.snapshot(self.layout.domain_root,deployment=self.deployment);c['identity_contract']=U.build(c,before,before,system_root=self.base,deployment=self.deployment)
            c['identity_contract']['baseline_sha256']=digest(E.snapshot(self.layout.domain_root,c['identity_contract'],deployment=self.deployment))
        self.resign()
    def resign(self):
        c=self.config;self.plan=E.prepare(c,self.reader,boundary=self.boundary,deployment=self.deployment);Path(c['evolution_plan']).write_bytes(encode(self.plan));c['review']=self.reader.add('AIEB-M4-EVOLUTION-V1',E.review_binding(c,self.plan,deployment=self.deployment));self.path.write_bytes(encode(c))
    def permit(self):return Admission(copy.deepcopy(self.config),self.reader,layout=self.layout,deployment=self.deployment)
    def connect(self):self.fake=NativeCLI(self.domain,self.base/'private-service');self.provider=ScopedProvider(self.domain,self.fake);self.workflow=Workflow(self.domain,self.provider)
    def reopen(self):self.domain=self.permit().open();self.connect();return self.domain
    def apply(self,**kw):return E.apply(self.config,self.plan,self.reader,test=True,boundary=self.boundary,deployment=self.deployment,**kw)
    def service(self,verb,**kw):
        from bridge.mac_local.lifecycle import service_command
        from bridge.mac_local.installation import argv
        args=argv(self.config,self.path)
        self.boundary.entry={'plist_path':str(Path(self.config['service']['launchagents'])/('ai.engineeringos.macbridge.'+self.config['domain_id']+'.plist')),'program':args[0],'arguments':args}
        from unittest.mock import patch
        from bridge.mac_local import lifecycle as lifecycle_module
        actual=lifecycle_module.process_identity
        def synthetic(pid):
            if pid==321:return 'synthetic-fixture-start '+' '.join(args)
            return actual(pid)
        with patch.object(lifecycle_module,'process_identity',side_effect=synthetic):
            return service_command(self.path,verb,reader=self.reader,layout=self.layout,boundary=self.boundary,transport_factory=NativeCLI,deployment=self.deployment,**kw)
    def request(self,index):
        lane=self.config['lanes'][index];root=Path(lane['root']);d=save_draft(root,discussion());rid=d['request_id'];preview=prepare_preview(root,rid,lane['project_id'],human_trigger=TRIGGER,approval_ref='TEST_ONLY')
        binding={'envelope':self.domain.envelope,'request_id':rid,'project_key':lane['key'],'project_id':lane['project_id'],'resource_id':lane['resource_id'],'packet_sha256':preview['packet_sha256'],'spec_sha256':preview['spec_sha256']}
        decision={'source':self.deployment.value['fixture_policy']['source'],'sha256':self.config['authority']['sha256']}
        if index:decision['milestones']=self.milestone_refs
        approval=self.domain.admission.authorize('publish',binding,decision);self.workflow.admit(lane['key'],preview,self.domain.envelope,approval);return rid
    def close(self):
        if self.domain:self.domain.close()
        self.tmp.cleanup()
