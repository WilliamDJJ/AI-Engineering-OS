"""Create-only approved-project scaffold and semantic onboarding for one admitted idea."""
from __future__ import annotations
import ctypes
import os
import re
import sys
import json
from pathlib import Path
from .domain import OwnedTree,checked_path,identity,path_key
from .local import Rejected, fields, text, strings, canonical_uuid, validate_packet, TRIGGER
from .store import encode
from .protocol.rendering import canonical_json_bytes, content_sha256, project_marker, render_project_description


def rename_exclusive(source, destination):
    """Mac renamex_np(RENAME_EXCL); no unsafe POSIX rename fallback."""
    libc = ctypes.CDLL(None,use_errno=True)
    if sys.platform == 'darwin':
        rename = libc.renamex_np;rename.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
        result=rename(os.fsencode(source),os.fsencode(destination),4)
    elif sys.platform == 'linux':
        rename=getattr(libc,'renameat2',None)
        if rename is None:raise Rejected('Linux renameat2 required; no replacing fallback')
        rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
        result=rename(-100,os.fsencode(source),-100,os.fsencode(destination),1)
    else:raise Rejected('Exclusive directory publication requires macOS or Linux')
    if result:
        err=ctypes.get_errno()
        raise OSError(err,os.strerror(err),str(destination))



def validate_promotion(packet):
    fields(packet,{'schema_version','request_id','action','human_trigger','created_at',
                   'formal_project','initial_issue','bundle'})
    if packet['action'] != 'promote_idea':
        raise Rejected('Promotion action required')
    canonical_uuid(packet['request_id'])
    fields(packet['formal_project'],{'title','folder_name'})
    text(packet['formal_project']['title'],200)
    name = text(packet['formal_project']['folder_name'],100)
    if name in ('.','..') or name[-1] in '. ' or re.search(r'[<>:"/\\|?*\x00-\x1f]',name):
        raise Rejected('Unsafe formal folder name')
    # Reuse publication grammar for timestamp/initial issue; v1 bytes unchanged.
    validate_packet({'schema_version':packet['schema_version'],'request_id':packet['request_id'],
        'action':'publish_to_planning','human_trigger':packet['human_trigger'],'created_at':packet['created_at'],
        'project':{'multica_project_id':packet['request_id']},'issue':packet['initial_issue'],
        'spec_relative_path':'.ai/specs/initial.md'},packet['request_id'])
    fields(packet['bundle'],{'origin_handoff_relative_path','initial_spec_relative_path'})
    for rel in packet['bundle'].values():
        if not isinstance(rel,str) or len(rel)>240 or not re.fullmatch(r'materials/[A-Za-z0-9][A-Za-z0-9._/-]*\.md',rel) or any(x in ('','.','..') for x in rel.split('/')):
            raise Rejected('Only exact materials Markdown paths are admitted')
    if len(set(packet['bundle'].values())) != 2:
        raise Rejected('Origin and spec must be distinct')


class Initializer:
    def __init__(self, domain, *, checkpoint=None):
        self.domain, self.store = domain,domain.store
        self.checkpoint = checkpoint or (lambda _:None)

    def initialize(self, packet, *, idea_root, desktop, envelope, approval):
        if envelope != self.domain.envelope:
            raise Rejected('Exact domain/generation envelope required')
        self.domain.check(envelope)
        validate_promotion(packet)
        idea = OwnedTree(Path(idea_root))
        desktop = checked_path(Path(desktop))
        if self.domain.admission:
            lane=self.domain.admission.lane(packet['request_id'])
            if lane['kind'] not in ('M3','ORDINARY') or str(idea.root)!=lane['idea_root'] or desktop!=self.domain.admission.layout.desktop:
                raise Rejected('Unadmitted idea lane')
        elif self.domain.mode != 'TEST_ONLY' or not idea.root.is_relative_to(self.domain.deployment.path('scratch')) or not desktop.is_relative_to(self.domain.deployment.path('scratch')):
            raise Rejected('Owned isolated initialization required')
        # No discovery of sibling ideas or arbitrary files: two exact material reads.
        raw = canonical_json_bytes(packet)
        materials = {k:idea.read(v) for k,v in packet['bundle'].items()}
        for value in materials.values():
            text(value.decode('utf-8'))
        destination = checked_path(desktop / packet['formal_project']['folder_name'],exists=False)
        fingerprint = {'mode':'SOURCE_PROMOTION_INPUT' if self.domain.admission else 'TEST_AUTHORITY','action':'promote','envelope':envelope,
                       'request_id':packet['request_id'],'packet_sha256':content_sha256(raw),
                       'origin_sha256':content_sha256(materials['origin_handoff_relative_path']),
                       'spec_sha256':content_sha256(materials['initial_spec_relative_path']),
                       'idea_root':str(idea.root),'idea_identity':self.domain.deployment.identity(idea.root),
                       'destination':str(destination)}
        prior=self.store.project(packet['request_id'],required=False)
        if prior and prior['data'].get('promotion'):
            old=prior['data']['promotion']['idea_identity']
            if not self.domain.matches(idea.root,old):raise Rejected('Idea identity changed')
            fingerprint['idea_identity']=old
        if self.domain.admission:
            binding={k:v for k,v in fingerprint.items() if k not in ('mode','action')}
            binding['project_key']=packet['request_id']
            self.domain.admission.validate_authority('promote',binding,approval)
            if lane['kind']=='M3':self.domain.admission.verify_milestones(self.store,approval['decision']['milestones'],kinds={'M2'})
        elif approval != fingerprint:
            raise Rejected('Exact promotion authority required')
        key = packet['request_id']
        row = self.store.project(key,required=False)
        if row:
            if row['data'].get('promotion') != fingerprint:
                raise Rejected('Promotion identity conflict')
        else:
            if destination.exists():
                raise Rejected('Unknown destination collision')
            data = {'root':str(destination),'root_identity':None,'destination_key':path_key(destination),
                    'promotion':fingerprint, 'remote_title':packet['formal_project']['title'],
                    'remote_description':render_project_description(marker=project_marker(
                        request_id=key,packet_sha256=fingerprint['packet_sha256'],
                        workspace_id=self.domain.document['workspace_id'],
                        destination_key_sha256=content_sha256(path_key(destination).encode()))).decode()}
            if self.domain.admission:
                data.update(lane=key,admission_sha256=self.domain.admission.sha)
            row = self.store.reserve_project(key,data)
        staging = desktop / ('.aieb-stage-' + key)
        owner = canonical_json_bytes({'request_id':key,'packet_sha256':fingerprint['packet_sha256'],
                                      'domain':envelope})
        if destination.exists():
            tree = OwnedTree(destination)
            if tree.read('.ai/promotion-owner.json') != owner:
                raise Rejected('Destination ownership conflict')
        else:
            if not staging.exists():
                # Persist ownership intent before mkdir. Crash before owner file
                # is conservative UNKNOWN; never claim an unowned directory.
                op = key + ':scaffold'
                from .conversation import check_effect
                check_effect(self.domain,op)
                fresh = self.store.intent(op,'scaffold',fingerprint)
                if not fresh:
                    raise Rejected('Missing staging after recorded intent; preserve uncertainty')
                from .conversation import effect_start
                with effect_start(self.domain,op):staging.mkdir(mode=0o700)
                tree = OwnedTree(staging)
                tree.write('.ai/promotion-owner.json',owner)
                self.checkpoint('promotion:staging')
            else:
                tree = OwnedTree(staging)
                if tree.read('.ai/promotion-owner.json') != owner:
                    raise Rejected('Unowned staging')
            title = packet['formal_project']['title']
            # Project-neutral guidance; approved materials own technology and constraints.
            agents = f'''# {title}

Read .ai/PROJECT.md, .ai/specs/initial.md, .ai/origin.md and .ai/DECISIONS.md before work.
Use the exact registered project directory. Preserve user files.
The exact approved specification and origin above define project scope and constraints.
Preserve their bytes and follow their explicit technology, dependency, network,
credential and validation decisions. Unspecified choices remain for authorized
engineering; this scaffold imposes no language, runtime or platform.
The assigned Builder implements and validates; a distinct independent Reviewer
checks the resulting work against those approved materials.
Multica owns issue/routing/run status. Backlog is not execution approval.
Publication, execution and human Done are separate decisions.
Return the reviewed result through .ai/bridge/outbox; do not mark Done.
'''
            tree.write('AGENTS.md',agents.encode('utf-8'))
            tree.write('.ai/specs/initial.md',materials['initial_spec_relative_path'])
            tree.write('.ai/origin.md',materials['origin_handoff_relative_path'])
            tree.write('.ai/PROJECT.md',(f'# {title}\n\nGoal and scope: see specs/initial.md.\n'
                f'Origin idea: {idea.root}\nFormal root: {destination}\n'
                'Approved materials: specs/initial.md and origin.md (preserved exact bytes).\n'
                'Technology, architecture, dependencies and validation: follow explicit approved decisions; otherwise pending authorized engineering.\n'
                'Business implementation/tests: NOT_RUN; assigned engineering must supply them.\n').encode())
            tree.write('.ai/ARCHITECTURE.md',b'# Architecture\n\nSee specs/initial.md and origin.md for approved architecture and constraints.\nUnspecified design and validation choices remain pending authorized engineering.\n')
            tree.write('.ai/IDEAS.md',b'# Ideas\n\nNo additional ideas admitted.\n')
            for folder in ('.ai/handoffs','.ai/rca','.ai/worklog'):
                tree.mkdir(folder)
            tree.write('.ai/DECISIONS.md',b'# Decisions\n\nPreserve exact approved specs/initial.md and origin.md; their explicit decisions and constraints govern.\nNo additional technology, platform, dependency or validation choice is made by this scaffold.\nPromotion, publication, execution and human Done require separate decisions.\nIndependent review and actual frontend readback are required.\n')
            # Inspect actual bytes before declaring semantic onboarding complete.
            for rel in ('AGENTS.md','.ai/PROJECT.md','.ai/specs/initial.md','.ai/origin.md','.ai/DECISIONS.md'):
                value = tree.read(rel)
                if not value.strip() or b'UNINITIALIZED' in value or b'{{' in value:
                    raise Rejected('Unresolved semantic scaffold')
            hashes = {rel:content_sha256(tree.read(rel)) for rel in
                      ('AGENTS.md','.ai/PROJECT.md','.ai/specs/initial.md','.ai/origin.md','.ai/DECISIONS.md')}
            tree.write('.ai/onboarding.json',canonical_json_bytes({'status':'LOCAL_SEMANTIC_ONBOARDING_COMPLETE',
                'files':hashes,'business_tests':'NOT_RUN','frontend_binding':'NOT_RUN'}))
            self.checkpoint('promotion:scaffold')
            if staging.stat().st_dev != desktop.stat().st_dev:
                raise Rejected('Staging is not on destination volume')
            rename_exclusive(staging,destination)
            self.checkpoint('promotion:rename')
            tree = OwnedTree(destination)
        onboarding = json.loads(tree.read('.ai/onboarding.json'))
        if self.domain.admission and self.domain.admission.evolved:
            from .operations import verify_onboarding
            verify_onboarding(self.domain,key,tree,onboarding)
        else:
            for rel,digest in onboarding['files'].items():
                if content_sha256(tree.read(rel)) != digest:
                    raise Rejected('Published scaffold changed')
        data = dict(row['data'])
        root_id = self.domain.deployment.identity(destination)
        if data['root_identity'] is not None and not self.domain.matches(destination,data['root_identity']):
            raise Rejected('Published root replaced')
        if data['root_identity'] is not None and self.domain.admission and self.domain.admission.evolved:
            return {'project_key':key,'root':str(destination),'root_identity':data['root_identity'],'remote_project':'NOT_CREATED','frontend_binding':'NOT_RUN'}
        data['root_identity'] = root_id
        with self.store.db:
            self.store.db.execute('UPDATE projects SET data=? WHERE key=?',(encode(data),key))
            self.store.event('LOCAL_PROJECT_READY',key,{'root_identity':root_id})
        self.store.disposition(key + ':scaffold','COMMITTED',{'root_identity':root_id})
        return {'project_key':key,'root':str(destination),'root_identity':root_id,
                'remote_project':'NOT_CREATED','frontend_binding':'NOT_RUN'}


class PromotionRegistration:
    """Remote continuation of one owned local promotion; no unsupported retries.

    Native applicability permits bounded summary reconciliation. Historical
    test adapters retain their explicit isolated lookup boundary.
    """
    def __init__(self, domain, provider, *, checkpoint=None):
        if provider.domain is not domain:
            raise Rejected('Foreign promotion provider')
        self.domain,self.store,self.provider=domain,domain.store,provider
        self.checkpoint=checkpoint or (lambda _:None)

    def register(self, project_key):
        from .domain import remote_id
        from .workflow import UnknownOutcome
        self.domain.check()
        row=self.store.project(project_key)
        registration=row['data'].get('promotion') or row['data'].get('registration')
        if not registration or not row['data']['root_identity']:
            raise Rejected('Owned, admitted local registration required')
        tree=OwnedTree(Path(row['data']['root']))
        if not self.domain.matches(tree.root,row['data']['root_identity']):
            raise Rejected('Promotion root changed')
        native=self.domain.admission is not None and self.domain.admission.native
        # Reentry after project commit must check its saved provenance/hold
        # before continuing to the separate resource effect.
        if native and row['project_id']:
            self.provider.get_reserved_project(project_key)
        for kind in ('project','resource'):
            row=self.store.project(project_key)
            field=kind+'_id'
            if row[field]:
                continue
            op=project_key+':'+kind
            effect=self.store.effect(op)
            if effect and effect['disposition']=='QUARANTINED':
                raise UnknownOutcome('Quarantined promotion effect')
            target={'project_key':project_key,'root':row['data']['root'],
                    'promotion':registration,'project_id':row['project_id']}
            if native and not effect:
                from .local import now
                target.update(creator=self.provider.authenticated_actor(),intent_at=now(),
                    description_sha256=content_sha256(row['data']['remote_description'].encode()),envelope=self.domain.envelope)
            if not effect:
                matches=(self.provider.lookup_project_reservation(project_key) if kind=='project'
                         else self.provider.resources(project_key))
                if matches:
                    raise Rejected('Unowned preexisting remote object')
                from .conversation import check_effect
                check_effect(self.domain,op)
                self.store.intent(op,kind,target)
                self.checkpoint(kind+':intent')
                from .conversation import effect_start
                with effect_start(self.domain,op):
                    value=(self.provider.create_reserved_project(project_key) if kind=='project'
                           else self.provider.add_resource(project_key))
                self.checkpoint(kind+':effect')
                self.store.response(op,value)
                self.checkpoint(kind+':response')
            else:
                value=effect['response']
                if value is None:
                    matches=(self.provider.lookup_project_reservation(project_key) if kind=='project'
                             else self.provider.resources(project_key))
                    if len(matches)!=1:
                        raise UnknownOutcome('No unique promotion effect observation')
                    value=matches[0]
                    self.store.response(op,value)
            try:
                remote_id(value.get('id'), deployment=self.domain.deployment)
                if value.get('workspace_id')!=self.domain.deployment.binding('workspace'):
                    raise Rejected('Promotion workspace mismatch')
                if kind=='project':
                    if native:
                        self.provider.validate_created_project(project_key,value)
                        # A saved response ID owns reconciliation; never replace it
                        # with another list result after a response was recorded.
                        exact=self.provider._call(['project','get',value['id']])[0]
                        verified=self.provider.validate_created_project(project_key,exact,source='exact_get',expected_id=value['id'])
                        with self.store.db:self.store.event('PROJECT_READBACK',project_key,verified)
                    if (value.get('title'),value.get('description')) != (row['data']['remote_title'],row['data']['remote_description']):
                        raise Rejected('Project marker/title differs')
                else:
                    if (value.get('project_id'),value.get('resource_type'),value.get('resource_ref')) != (
                        row['project_id'],'local_directory',{'local_path':row['data']['root'],'daemon_id':self.domain.deployment.binding('daemon'),'execution_mode':'in_place'}):
                        raise Rejected('Resource binding differs')
            except Rejected:
                self.store.disposition(op,'QUARANTINED',{'reason':'promotion response mismatch'})
                raise
            self.store.disposition(op,'COMMITTED',{'id':value['id']})
            self.store.bind_project(project_key,**{field:value['id']})
            self.checkpoint(kind+':commit')
        self.provider.get_reserved_project(project_key)
        self.provider.check_routing(project_key)
        row=self.store.project(project_key)
        return {'project_id':row['project_id'],'resource_id':row['resource_id'],'root':row['data']['root']}
