"""Portable mock composition of the actual domain, provider and workflow."""
from pathlib import Path
from dataclasses import asdict
import uuid
from .deployment import Deployment
from .domain import Domain,OwnedTree,checked_path,path_key
from .local import Rejected,save_draft,prepare_preview,TRIGGER,strict_json
from .protocol.rendering import canonical_json_bytes
from .provider import ScopedProvider
from .testing import FakeCLI
from .workflow import Workflow,ExecutionRelease

class MockWorkspace:
    def __init__(self,root):
        self.tree=OwnedTree(Path(root));self.deployment=Deployment.load(self.tree.path('deployment.json'))
        if not self.deployment.test or self.deployment.path('system')!=self.tree.root:
            raise Rejected('Explicit original mock workspace required')
        doc=strict_json(self.tree.read('domain/domain.json'))
        self.domain=Domain.open_test(self.tree.path('domain'),doc['domain_id'],doc['generation'],deployment=self.deployment)
        try:
            self.transport=FakeCLI(self.domain,self.tree.path('mock-provider'))
            self.provider=ScopedProvider(self.domain,self.transport)
            self.workflow=Workflow(self.domain,self.provider)
            self.project=self.domain.store.project(self.tree_info()['project_key'])
        except BaseException:
            self.domain.close();raise

    @classmethod
    def create(cls,root):
        root=checked_path(Path(root),exists=False)
        if root.exists():raise Rejected('init is create-only; use readback for existing state')
        # Parent is caller-selected; init neither discovers nor copies any state.
        OwnedTree(root.parent);root.mkdir(mode=0o700)
        deployment=Deployment.mock(root);tree=OwnedTree(root)
        tree.write('deployment.json',deployment.encoded)
        for name in ('project','mock-provider','Desktop','evidence','configs'):tree.mkdir(name)
        from importlib.resources import files
        template=files('bridge.mac_local').joinpath('data/templates/PROJECT.md').read_bytes()
        tree.write('project/.ai/PROJECT.md',template)
        domain=Domain.create_test(root/'domain',deployment=deployment)
        try:
            key,project,resource=(str(uuid.uuid4()) for _ in range(3))
            domain.store.reserve_project(key,{'root':str(root/'project'),'root_identity':deployment.identity(root/'project'),'destination_key':path_key(root/'project')})
            domain.store.bind_project(key,project_id=project,resource_id=resource)
            tree.write('workspace.json',canonical_json_bytes({'mode':'TEST_ONLY','project_key':key,'domain_id':domain.domain_id}))
        finally:domain.close()
        return {'mode':'TEST_ONLY','root':str(root),'initialized':True,'live_effects':0}

    def tree_info(self):return strict_json(self.tree.read('workspace.json'))
    def current(self,request_id=None):
        if request_id:return request_id
        return strict_json(self.tree.read('current-draft.json'))['request_id']
    def draft(self,discussion,request_id=None):
        result=save_draft(Path(self.project['data']['root']),discussion,request_id=request_id)
        self.tree.write('current-draft.json',canonical_json_bytes(result),replace=True)
        return result
    def preview(self,request_id=None):
        rid=self.current(request_id)
        return prepare_preview(Path(self.project['data']['root']),rid,self.project['project_id'],human_trigger=TRIGGER,approval_ref='Explicit simulated planning decision; TEST_ONLY')
    def approval(self,action,request_id=None):
        rid=self.current(request_id)
        if action=='publish':
            p=self.preview(rid)
            value={'mode':'TEST_AUTHORITY','action':'publish','envelope':self.domain.envelope,'request_id':rid,'project_key':self.project['key'],'packet_sha256':p['packet_sha256'],'spec_sha256':p['spec_sha256']}
        elif action=='execute':
            r=self.provider.request(rid)
            if r['phase']!='COMPLETED':raise Rejected('Publish and read Backlog before separate execution approval')
            value={'mode':'TEST_AUTHORITY','action':'execute','envelope':self.domain.envelope,'request_id':rid,'issue_id':r['issue_id'],'project_id':self.project['project_id'],'resource_id':self.project['resource_id'],'packet_sha256':r['data']['packet_sha256'],'spec_sha256':r['data']['spec_sha256']}
        else:raise Rejected('Separate publish or execute decision required')
        self.tree.write('decisions/'+rid+'-'+action+'.json',canonical_json_bytes(value))
        return {'mode':'TEST_ONLY','simulated_decision':value,'human_acceptance':False}
    def publish(self,request_id=None):
        rid=self.current(request_id);approval=strict_json(self.tree.read('decisions/'+rid+'-publish.json'))
        self.workflow.admit(self.project['key'],self.preview(rid),self.domain.envelope,approval)
        return self.workflow.publish(rid)
    def execute(self,request_id=None):
        rid=self.current(request_id);approval=strict_json(self.tree.read('decisions/'+rid+'-execute.json'))
        return ExecutionRelease(self.workflow).release(rid,approval)
    def readback(self,request_id=None):
        r=self.domain.store.request(self.current(request_id));return {'mode':'TEST_ONLY','request':r,'mock_effects':self.transport.read()['effects'],'live_effects':0}
    def demo(self):
        from .fixtures import discussion,comments
        from .runner import Runner
        self.draft(discussion());self.approval('publish');receipt=self.publish()
        if self.provider.runs(self.current()):raise Rejected('Mock Backlog unexpectedly has runs')
        self.approval('execute');execution=self.execute()
        data=self.transport.read();issue=data['issues'][receipt['issue_id']];issue['status']='in_review';issue['status_category']='started'
        from .provider import issue_record
        inventory=comments(issue_record(issue,deployment=self.deployment),deployment=self.deployment)
        data['comments'][issue['id']]=[asdict(x) for x in inventory.records];self.transport.save(data)
        request_id=self.current()
        runner=Runner(self.domain,self.workflow);tick=runner.tick()
        # Reuse this tick's validated projection under the same domain writer.
        # No intervening provider action or persisted cache supplies authority.
        handoff=tick.get('handoffs',{}).get(request_id)
        if (tick.get('errors') or tick.get('domain')!=self.domain.envelope or
                request_id!=self.current() or not isinstance(handoff,dict) or
                handoff!=self.domain.store.request(request_id)['handoff'] or
                handoff.get('identity',{}).get('issue_id')!=receipt['issue_id'] or
                handoff.get('human_done') is not False or handoff.get('mode')!='TEST_ONLY'):
            raise Rejected('Current validated mock handoff required')
        return {'mode':'TEST_ONLY','receipt':receipt,'execution':execution,'handoff':handoff,'live_effects':0,'mock_authors_only':True,'human_done':False}
    def close(self):self.domain.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
