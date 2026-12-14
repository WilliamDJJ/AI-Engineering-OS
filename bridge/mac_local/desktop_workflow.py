"""Typed GUI preparation. Existing admission/provider/effect consumers remain authority."""
import argparse,json,re,sys,uuid,sqlite3,time
from pathlib import Path
from dataclasses import asdict
from .local import Rejected,strict_json,canonical_uuid,prepare_preview,TRIGGER
from .domain import OwnedTree,checked_path
from .protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha
from .admission import document_marker
from .desktop_decisions import operation_tree,confirm


def project(domain,root):
    domain.check();root=checked_path(Path(root))
    rows=[domain.store.project(r['key']) for r in domain.store.db.execute('SELECT key FROM projects')]
    matches=[r for r in rows if r['data']['root']==str(root)]
    if len(matches)!=1:raise Rejected('Select one registered project; registration remains a separate decision')
    row=matches[0]
    if not domain.matches(root,row['data']['root_identity']):raise Rejected('Selected project object changed')
    if not row['project_id'] or not row['resource_id']:raise Rejected('Project registration incomplete')
    return row


def status(domain,workflow,root):
    p=project(domain,root);result=[]
    rows=[domain.store.request(r['id']) for r in domain.store.db.execute('SELECT id FROM requests')]
    selected=[r for r in rows if r['data']['project_key']==p['key']]
    if len(selected)>100:raise Rejected('Project request bound exceeded')
    for r in selected:
        effects=[dict(e) for e in domain.store.db.execute('SELECT key,kind,disposition FROM effects WHERE key LIKE ?',(r['id']+':%',))]
        item={'request_id':r['id'],'publication':r['phase'],'issue_id':r['issue_id'],'effects':effects,'handoff':r['handoff'],'human_done':False}
        if r['issue_id']:
            issue=workflow.provider.get_issue(r['id']);item['issue_status']=issue.status;item['issue_title']=issue.title
            item['runs']=[{k:v.get(k) for k in ('id','status','agent_id')} for v in workflow.provider.runs(r['id'])]
        item['review']='INDEPENDENT_HANDOFF_CAPTURED' if r['handoff'] else 'NOT_CAPTURED'
        item['next_decision']='RECONCILE_UNKNOWN' if any(e['disposition']!='COMMITTED' for e in effects) else 'READ_HANDOFF' if r['handoff'] else 'SEPARATE_EXECUTION_DECISION_OR_CAPTURE'
        result.append(item)
    tree=OwnedTree(Path(root));drafts=[];directory=tree.path('.ai/drafts')
    if directory.exists():
        for d in sorted(directory.iterdir()):
            if d.name.startswith('.'):continue
            if len(drafts)>=100:raise Rejected('Draft bound exceeded')
            rid=canonical_uuid(d.name);receipt=strict_json(tree.read('.ai/drafts/'+rid+'/draft.json'))
            drafts.append({'request_id':rid,'title':receipt.get('title',rid),'publication':'NOT_PUBLISHED' if not any(r['id']==rid for r in selected) else 'TRACKED'})
    domain.check()
    return {'view':'READ_ONLY_SNAPSHOT','snapshot_at':getattr(domain.store,'snapshot_at',None),'observed_at':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),'runtime':runtime_status(domain),'root':str(root),'project_id':p['project_id'],'project_key':p['key'],'requests':result,'drafts':drafts,'business_effects':0}


def decision_choices(permit,action,binding):
    reader=permit.reader
    if not hasattr(reader,'decision_inventory'):raise Rejected('Scoped decision inventory unavailable')
    result=[]
    for row in reader.decision_inventory():
        if row.get('author_id')!=permit.deployment.binding('human') or row.get('author_type')!='member':continue
        content=row.get('content')
        if not isinstance(content,str) or 'AIEB-APPROVAL-V1' not in content:continue
        # Malformed claimed decisions remain errors, never guessed or partially accepted.
        if document_marker(content,'AIEB-APPROVAL-V1')!={'action':action,'binding':binding}:continue
        ref={'issue_id':permit.deployment.binding('coordination_issue'),'comment_id':canonical_uuid(row['id']),'sha256':sha(content.encode())}
        permit.authorize(action,binding,ref)
        result.append(ref)
    return result


def prepare(domain,workflow,root,rid,action,decision_sha=None):
    p=project(domain,root);rid=canonical_uuid(rid);store=domain.store;permit=domain.admission
    if permit.is_canary(rid):raise Rejected('GUI cannot execute reserved canaries')
    r=store.request(rid,required=False)
    if r and r['data']['project_key']!=p['key']:raise Rejected('Foreign project request')
    if action=='publish':
        prepare_preview(Path(root),rid,p['project_id'],human_trigger=TRIGGER,approval_ref='DESKTOP_INERT_PREVIEW')
        preview=strict_json(OwnedTree(Path(root)).read('.ai/drafts/'+rid+'/planning-preview.json'))
        binding={'envelope':domain.envelope,'request_id':rid,'project_key':p['key'],'project_id':p['project_id'],'resource_id':p['resource_id'],'packet_sha256':preview['packet_sha256'],'spec_sha256':preview['spec_sha256']}
    elif action=='bind-execution':
        if not r or r['phase']!='COMPLETED':raise Rejected('Confirmed publication required')
        workflow._validate_issue(rid,asdict(workflow.provider.get_issue(rid)),True)
        if workflow.provider.runs(rid):raise Rejected('New execution authority requires zero runs')
        binding={'envelope':domain.envelope,'request_id':rid,'issue_id':r['issue_id'],'project_key':p['key'],'project_id':p['project_id'],'resource_id':p['resource_id'],'packet_sha256':r['data']['packet_sha256'],'spec_sha256':r['data']['spec_sha256']}
    elif action in ('execute','capture'):
        if not r:raise Rejected('Tracked request required')
        binding={'request_id':rid}
    else:raise Rejected('Unsupported GUI action')
    business_action='execute' if action=='bind-execution' else action
    choices=decision_choices(permit,business_action,binding) if action in ('publish','bind-execution') else []
    marker='AIEB-APPROVAL-V1 '+json.dumps({'action':business_action,'binding':binding},sort_keys=True,separators=(',',':')) if choices or action in ('publish','bind-execution') else None
    result={'binding_sha256':sha(encode({'action':business_action,'binding':binding})),'action':action,'binding':binding,'decisions':choices,'decision_example_inert':marker,'business_effects':0}
    if action in ('publish','bind-execution') and decision_sha is None:return result
    op={'schema_version':1,'operation':action,'request_id':rid}
    if action in ('publish','bind-execution'):
        selected=[x for x in choices if x['sha256']==decision_sha]
        if len(selected)!=1:raise Rejected('Select one exact genuine decision')
        op['decision']=selected[0]
        if action=='publish':op['project_key']=p['key']
    if action=='execute':
        approvals=[]
        for row in store.db.execute("SELECT data FROM events WHERE kind='NATIVE_RESULT' ORDER BY seq DESC"):
            v=strict_json(store.read_blob(strict_json(row['data'].encode())['sha256']))
            if v.get('operation')=='bind-execution' and v.get('binding',{}).get('request_id')==rid:approvals.append(v['approval_sha256'])
        if not approvals:raise Rejected('Separate bound execution authority required')
        op['approval_sha256']=approvals[0]
    op['operation_id']=str(uuid.uuid5(uuid.UUID(domain.envelope['domain_id']),sha(encode(op))))
    result.update(save_operation(domain,op));return result


def save_operation(domain,op):
    tree,base=operation_tree(domain);rel=base+op['operation_id']+'.json'
    tree.write(rel,encode(op))
    return {'operation':op,'input_path':str(tree.path(rel)),'input_relative':rel,'input_sha256':sha(encode(op))}


def runtime_status(domain):
    from .health import assess
    from . import platform_service as platform
    from .lifecycle import process_identity
    try:
        sample=strict_json(domain.tree.read('runner-status.json'));failed=[]
        for name,value in [('domain',domain.envelope),('revision',domain.admission.config.get('revision',0)),('source_sha256',domain.admission.config['source_sha256']),('lock_identity',domain.lock_identity)]:
            if sample.get(name)!=value:failed.append(name)
        boot=platform.boot_identity()
        if not boot or sample.get('boot_identity')!=boot:failed.append('boot_identity')
        live=False
        try:live=process_identity(sample['pid'])==sample['process_identity']
        except (Rejected,OSError,KeyError,ValueError):pass
        if not live:failed.append('process_identity')
        health=assess(sample);health['failed_fields']+=failed;health['healthy']=not health['failed_fields']
        return {'sample_at':sample.get('at'),'liveness_confirmed':live and not failed,'health':health,'unresolved_effects':sample.get('unknown'),'held_requests':sample.get('held'),'qualification':'Single bounded sample; no elapsed health-window or new business authority'}
    except (Rejected,OSError,KeyError,ValueError,TypeError):
        return {'liveness_confirmed':False,'health':{'healthy':False,'failed_fields':['SAMPLE_UNAVAILABLE_OR_INVALID']},'qualification':'State snapshot is not proof of a running healthy service'}


def existing_choices(domain,workflow,root):
    root=checked_path(Path(root));permit=domain.admission
    if root.parent!=permit.layout.desktop or root in (permit.layout.system,permit.layout.incubator):raise Rejected('Independent Desktop root required')
    rows=[domain.store.project(x['key']) for x in domain.store.db.execute('SELECT key FROM projects')]
    for row in rows:
        if row['data']['root']==str(root):
            project(domain,root)
            return {'registered':True,'root':str(root),'project_id':row['project_id'],'project_key':row['key'],'choices':[],'business_effects':0}
    def scan():
        values,err=workflow.provider._call(['project','list'])
        if not isinstance(values,list) or len(values)>10000 or err.strip():raise Rejected('Complete bounded summaries required')
        result=[];seen=set()
        for v in values:
            pid=canonical_uuid(v.get('id'))
            if pid in seen or v.get('workspace_id')!=domain.deployment.binding('workspace') or not isinstance(v.get('title'),str) or not isinstance(v.get('status'),str):raise Rejected('Foreign/incomplete summaries')
            seen.add(pid)
            if pid not in [x['project_id'] for x in rows] and pid!=domain.deployment.binding('coordination_project'):result.append({'project_id':pid,'title':v['title'],'status':v['status']})
        return sorted(result,key=lambda v:v['project_id'])
    first=scan()
    if first!=scan():raise Rejected('Project inventory changed')
    return {'registered':False,'root':str(root),'choices':first,'business_effects':0}


def registration(domain,workflow,root,*,project_id=None,plan_id=None,revision=None,spec_sha256=None,folder=None,chat_request_id=None):
    from .local import now,render_spec
    from .desktop import Plans
    from .initializer import validate_promotion
    root=checked_path(Path(root));permit=domain.admission;tree=OwnedTree(root)
    if project_id:
        choices=existing_choices(domain,workflow,root)
        if choices['registered']:return choices
        if project_id not in [x['project_id'] for x in choices['choices']]:raise Rejected('Choose an observed project')
        def resources():
            values,err=workflow.provider._call(['project','resource','list',project_id])
            if not isinstance(values,list) or len(values)>1000 or err.strip():raise Rejected('Complete resources required')
            for x in values:
                canonical_uuid(x.get('id'))
                if x.get('project_id')!=project_id or x.get('workspace_id')!=domain.deployment.binding('workspace'):raise Rejected('Foreign resource')
            return values
        values=resources()
        if values!=resources():raise Rejected('Resource inventory changed')
        matches=[x for x in values if x.get('type',x.get('resource_type'))=='local_directory' and x.get('resource_ref',{}).get('local_path')==str(root) and x.get('resource_ref',{}).get('daemon_id')==domain.deployment.binding('daemon') and x.get('resource_ref',{}).get('execution_mode')=='in_place']
        if len(matches)!=1:raise Rejected('One existing exact root/daemon/Direct resource required; use separate setup if absent')
        identity=domain.deployment.identity(root);key=str(uuid.uuid5(uuid.UUID(domain.domain_id),sha(encode({'root':str(root),'identity':identity,'project_id':project_id}))))
        r={'mode':'existing_project','root':str(root),'root_identity':identity,'idea_root':None,'idea_identity':None,'packet':None,'materials':None,'project_id':project_id,'resource_id':matches[0]['id']}
        action='register'
    else:
        if root.parent!=permit.layout.incubator:raise Rejected('Choose one idea under the configured incubator')
        plans=Plans(root);view=plans.status(plan_id)
        if view['revision']!=revision or view['spec_sha256']!=spec_sha256 or (view['state']!='PLANNING_APPROVED' and chat_request_id is None):raise Rejected('Exact approved planning revision required; business decisions remain separate')
        key=canonical_uuid(chat_request_id) if chat_request_id is not None else str(uuid.uuid5(uuid.UUID(plan_id),spec_sha256));destination=checked_path(permit.layout.desktop/folder,exists=False)
        if destination.parent!=permit.layout.desktop or destination in (permit.layout.incubator,permit.layout.system):raise Rejected('Independent formal destination required')
        prior=domain.store.project(key,required=False)
        if destination.exists() and not prior:raise Rejected('Unknown destination cannot be adopted')
        rel='.ai/desktop-promotions/'+key
        with tree.lock('.ai/desktop-promotions/.lock'):
            meta={'plan_id':plan_id,'revision':revision,'spec_sha256':spec_sha256,'folder':folder,'idea_identity':domain.deployment.identity(root)}
            if tree.path(rel+'/intent.json').exists():
                saved=strict_json(tree.read(rel+'/intent.json'))
                if saved['input']!=meta:raise Rejected('Promotion input changed')
            else:
                saved={'input':meta,'created_at':now()};tree.write(rel+'/intent.json',encode(saved))
            origin=encode(view);spec=render_spec(view['discussion'])
            # Versioned exact approved materials; never overwrite historical idea knowledge.
            materials={'origin_handoff_relative_path':'materials/'+key+'/origin.md','initial_spec_relative_path':'materials/'+key+'/spec.md'}
            tree.write(materials['origin_handoff_relative_path'],b'# Planning origin (not business authority)\n\n'+origin);tree.write(materials['initial_spec_relative_path'],spec)
            packet={'schema_version':1,'request_id':key,'action':'promote_idea','human_trigger':TRIGGER,'created_at':saved['created_at'],'formal_project':{'title':view['discussion']['title'],'folder_name':folder},'initial_issue':{'title':view['discussion']['title'],'planning_summary':view['discussion']['goal']},'bundle':materials};validate_promotion(packet)
        r={'mode':'new_idea','root':str(destination),'root_identity':None,'idea_root':str(root),'idea_identity':meta['idea_identity'],'packet':packet,'materials':{k:sha(tree.read(v)) for k,v in materials.items()},'project_id':None,'resource_id':None};action='promote'
    r.update(project_key=key,domain=domain.envelope,revision=permit.config.get('revision',0),daemon_id=domain.deployment.binding('daemon'),execution_mode='in_place')
    domain.check()
    return {'action':action,'binding':r,'binding_sha256':sha(encode({'action':action,'binding':r})),'business_effects':0,'root':r['root']}


def decide(domain,workflow,root,action,rid,expected_sha,*,client=None,registration_args=None):
    value=registration(domain,workflow,root,**registration_args) if action in ('register','promote') else prepare(domain,workflow,root,rid,action)
    business_action='execute' if action=='bind-execution' else action
    result=confirm(domain,business_action,value['binding'],expected_sha,client=client)
    if result['disposition']=='CONFIRMED':
        if action in ('register','promote'):
            op={'schema_version':1,'operation':'register-project','registration':value['binding'],'decision':result['decision']}
            op['operation_id']=str(uuid.uuid5(uuid.UUID(domain.domain_id),sha(encode(op))));result.update(save_operation(domain,op));result['root']=value['root']
        else:result.update(prepare(domain,workflow,root,rid,action,result['decision']['sha256']))
    return result


def main(argv=None):
    p=argparse.ArgumentParser();p.add_argument('verb',choices=('status','prepare','decide','projects','registration'))
    p.add_argument('--config',type=Path,required=True);p.add_argument('--root',type=Path,required=True);p.add_argument('--request-id');p.add_argument('--action',choices=('publish','bind-execution','execute','capture','register','promote'));p.add_argument('--decision-sha256');p.add_argument('--confirm-binding-sha256');p.add_argument('--config-sha256');p.add_argument('--project-id');p.add_argument('--plan-id');p.add_argument('--revision',type=int);p.add_argument('--spec-sha256');p.add_argument('--folder');a=p.parse_args(argv)
    from .lifecycle import open_runtime
    from .health import budget,HealthFailure
    domain=None
    try:
        with budget(category='DESKTOP_VIEW',seconds=20):
            raw=OwnedTree(a.config.parent).read(a.config.name)
            if a.verb=='decide' and sha(raw)!=a.config_sha256:raise Rejected('Displayed config changed')
            domain,runner=open_runtime(a.config,create=False,read_only=True)
            kw={'project_id':a.project_id,'plan_id':a.plan_id,'revision':a.revision,'spec_sha256':a.spec_sha256,'folder':a.folder}
            if a.verb=='status':value=status(domain,runner.workflow,a.root)
            elif a.verb=='projects':value=existing_choices(domain,runner.workflow,a.root)
            elif a.verb=='registration':value=registration(domain,runner.workflow,a.root,**kw)
            elif a.verb=='decide':value=decide(domain,runner.workflow,a.root,a.action,a.request_id,a.confirm_binding_sha256,registration_args=kw)
            else:value=prepare(domain,runner.workflow,a.root,a.request_id,a.action,a.decision_sha256)
            domain.check()
            if OwnedTree(a.config.parent).read(a.config.name)!=raw:raise Rejected('Configuration changed during view')
            print(encode(value).decode(),end='');return 0
    except HealthFailure as error:
        code='DESKTOP_TIMEOUT' if error.code=='CHECK_TIMEOUT' else 'DESKTOP_INTERRUPTED'
        print(json.dumps({'result':'REJECTED','classification':code,'next_action':'No complete fresh view. Check provider availability, then refresh. Preserve any decision intent and reconcile that same operation before another submission; no authority or outcome is inferred.'}),file=sys.stderr);return 2
    except (Rejected,OSError,ValueError,KeyError,TypeError,sqlite3.DatabaseError):
        print(json.dumps({'result':'REJECTED','classification':'ADMISSION_OR_DECISION','next_action':'Use matching admitted core/configuration and the exact selected project. Preserve pending decision intents and unresolved effects.'}),file=sys.stderr);return 2
    finally:
        if domain:domain.close()
