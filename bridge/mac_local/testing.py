"""Persistent fake CLI for isolated protocol/process tests. Never a live provider."""
from __future__ import annotations
import uuid
from pathlib import Path
from .domain import OwnedTree
from .local import Rejected, strict_json, now
from .protocol.rendering import canonical_json_bytes

class FakeCLI:
    production = False
    def __init__(self, domain, root, *, fault=None):
        if domain.mode != 'TEST_ONLY' or not Path(root).is_relative_to(domain.deployment.path('scratch')):
            raise Rejected('Owned fake root required')
        self.domain, self.cwd, self.fault = domain,OwnedTree(Path(root)),fault
        self.calls = []
        self.domain = domain
        self.actor = {'id':domain.deployment.binding('builder'),'type':'agent'}
        if not self.cwd.path('remote.json').exists():
            self.cwd.write('remote.json',canonical_json_bytes({'projects':{},'resources':{},'issues':{},'runs':{},'comments':{},'effects':{'create':0,'assign':0,'execute':0}}))

    def _execution_intent(self, issue_id):
        row = self.domain.store.db.execute('SELECT id FROM requests WHERE issue_id=?',(issue_id,)).fetchone()
        return self.domain.store.effect(row['id']+':execute')['target']['intent_id']

    def execution_caused_by(self, run, intent):
        return run.get('attribution',{}).get('evidence') == {'kind':'fixture_effect','ref_id':intent['intent_id']}

    def read(self):
        return strict_json(self.cwd.read('remote.json'))

    def save(self, data):
        self.cwd.write('remote.json',canonical_json_bytes(data),replace=True)

    def call(self, args):
        self.domain.check()
        self.calls.append(args)
        data = self.read()
        def flag(name):
            return args[args.index(name)+1]
        if args[:2] == ['squad','get']:
            return {'id':self.domain.deployment.binding('squad'),'workspace_id':self.domain.deployment.binding('workspace'),'leader_id':self.domain.deployment.binding('lead')},''
        if args[:3] == ['squad','member','list']:
            return [{'member_id':x,'member_type':'agent'} for x in (self.domain.deployment.binding('lead'),self.domain.deployment.binding('architect'),self.domain.deployment.binding('builder'),self.domain.deployment.binding('reviewer'))],''
        if args[:2] == ['agent','get']:
            return {'id':args[2],'workspace_id':self.domain.deployment.binding('workspace'),'runtime_id':self.domain.deployment.binding('runtime')},''
        if args[:3] == ['project','resource','list']:
            rows = [self.domain.store.project(x[0]) for x in self.domain.store.db.execute('SELECT key FROM projects')]
            row = next(x for x in rows if x['project_id']==args[3])
            if row['project_id'] in data['projects']:
                return data['resources'].get(row['project_id'],[]),''
            return [{'id':row['resource_id'],'project_id':row['project_id'],'type':'local_directory','workspace_id':self.domain.deployment.binding('workspace'),
                     'resource_ref':{'local_path':row['data']['root'],'daemon_id':self.domain.deployment.binding('daemon'),'execution_mode':'in_place'}}],''
        if args[:2] == ['project','create']:
            data['effects']['project']=data['effects'].get('project',0)+1
            pid=str(uuid.uuid4())
            value={'id':pid,'workspace_id':self.domain.deployment.binding('workspace'),'title':flag('--title'),'description':flag('--description')}
            data['projects'][pid]=value
            self.save(data)
            if self.fault=='project_lost':raise TimeoutError('Fake project response loss')
            return value,''
        if args[:2] == ['project','get']:
            return data['projects'][args[2]],''
        if args[:3] == ['project','resource','add']:
            data['effects']['resource']=data['effects'].get('resource',0)+1
            value={'id':str(uuid.uuid4()),'workspace_id':self.domain.deployment.binding('workspace'),'project_id':args[3],
                   'resource_type':'local_directory','resource_ref':{'local_path':flag('--local-path'),
                   'daemon_id':self.domain.deployment.binding('daemon'),'execution_mode':'in_place'}}
            data['resources'].setdefault(args[3],[]).append(value)
            self.save(data)
            if self.fault=='resource_lost':raise TimeoutError('Fake resource response loss')
            return value,''
        if args[:2] == ['issue','create']:
            data['effects']['create'] += 1
            iid = str(uuid.uuid4())
            value = {'id':iid,'identifier':'FAKE-1','title':flag('--title'),'workspace_id':self.domain.deployment.binding('workspace'),
                     'project_id':flag('--project'),'status':'backlog','status_category':'unstarted',
                     'assignee_id':None,'assignee_type':None,
                     'description':Path(flag('--description-file')).read_text(),'creator_id':self.actor['id'],'creator_type':self.actor['type']}
            data['issues'][iid] = value
            data['runs'][iid] = []
            self.save(data)
            if self.fault == 'create_lost':
                raise TimeoutError('Fake response loss')
            if self.fault == 'wrong_project':
                value = dict(value,project_id=str(uuid.uuid4()))
            return value,'Warning: successful fake create\n'
        if args[:2] == ['issue','assign']:
            data['effects']['assign'] += 1
            value = data['issues'][args[2]]
            value.update(assignee_id=self.domain.deployment.binding('squad'),assignee_type='squad')
            self.save(data)
            if self.fault == 'assign_lost':
                raise TimeoutError('Fake response loss')
            return value,''
        if args[:2] == ['issue','status']:
            data['effects']['execute'] += 1
            value = data['issues'][args[2]]
            value['status'] = 'todo'
            data['runs'][args[2]] = [{'id':str(uuid.uuid4()),'issue_id':args[2],
                                     'agent_id':self.domain.deployment.binding('lead'),'runtime_id':self.domain.deployment.binding('runtime'),'status':'completed','created_at':now(),
                                     'attribution':{'precise':True,'initiator':dict(self.actor),
                                     'evidence':{'kind':'fixture_effect','ref_id':self._execution_intent(args[2])}}}]
            self.save(data)
            if self.fault == 'execute_lost':
                raise TimeoutError('Fake response loss')
            return value,''
        if args[:2] == ['issue','get']:
            return data['issues'][args[2]],''
        if args[:2] == ['issue','runs']:
            return data['runs'][args[2]],''
        if args[:2] == ['issue','list']:
            rows = [x for x in data['issues'].values() if x['project_id']==flag('--project')]
            offset = int(flag('--offset'))
            return {'issues':rows[offset:offset+100],'has_more':offset+100<len(rows)},''
        if args[:3] == ['issue','comment','list']:
            return data['comments'].get(args[3],[]),''
        raise Rejected('Fake received unsupported fixed command')


from .provider import ScopedProvider


class FakePromotionProvider(ScopedProvider):
    """Test-only exact lookup unavailable from the installed real CLI."""
    def lookup_project_reservation(self, project_key):
        self.domain.check()
        row=self.store.project(project_key)
        return [x for x in self.transport.read()['projects'].values()
                if ('request_id='+project_key) in x['description']]
