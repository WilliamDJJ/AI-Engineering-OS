"""Explicit genuine-member decisions, separate from planning and business effects.

Only the configured coordination issue is writable. A durable intent precedes
one comment submission; lost responses are reconciled by exact content and author.
Absence is never permission to repeat a possibly launched write.
"""
from pathlib import Path
import json
import uuid
from .local import Rejected, strict_json, canonical_uuid
from .domain import OwnedTree
from .protocol.rendering import canonical_json_bytes as encode, content_sha256 as sha
from .scope import task_context


def operation_tree(domain):
    dep=domain.deployment
    return OwnedTree(dep.path('operation_root') if domain.admission.config.get('fresh_setup') else dep.path('system')), ('' if domain.admission.config.get('fresh_setup') else dep.value['operations_relative']+'/')


class MemberClient:
    def __init__(self,permit):
        # Reject before constructing any member-authenticated transport or reading a profile.
        if task_context():raise Rejected('Task context cannot author member decisions')
        from .admission import NativeEvidenceReader
        from .scope import evidence_profile
        if permit.test:raise Rejected('Synthetic admission requires an explicitly injected test client')
        s=permit.config['service'];self.permit=permit
        self.reader=NativeEvidenceReader(s['cli'],s['cli_sha256'],s['cwd'],deployment=permit.deployment,profile=evidence_profile(s,deployment=permit.deployment))
    def call(self,args):
        if task_context():raise Rejected('Task context cannot author member decisions')
        self.reader.check();d=self.permit.deployment
        argv=[str(self.reader.executable),*self.reader.profile_args,'--workspace-id',d.binding('workspace'),'--server-url',d.value['endpoint'],*args,'--output','json']
        rc,out,err=self.reader._read(argv,1_048_576)
        if rc or err.strip():raise Rejected('Member decision transport unconfirmed')
        return strict_json(out)
    def actor(self):
        me=self.call(['user','profile','get'])
        return {'id':me.get('id'),'type':'member'}
    def inventory(self):return self.reader.decision_inventory()
    def post(self,issue,body):
        # Submit the already-canonical bytes, not a differently hashed display file.
        # Exact authoritative readback is still mandatory; transport is not proof.
        name='desktop-decision-'+sha(body)+'.md';self.reader.cwd.write(name,body)
        self.call(['issue','comment','add',issue,'--content-file',str(self.reader.cwd.path(name))])


def confirm(domain, action, binding, expected_sha256, *, client=None, checkpoint=lambda _:None, chat_source=None, before_post=lambda:None):
    permit=domain.admission;domain.check()
    if action not in ('publish','execute','register','promote','submit','cancel','resume','parent-observation'):raise Rejected('Unsupported separate decision')
    wrapper={'action':action,'binding':binding}
    if expected_sha256!=sha(encode(wrapper)):raise Rejected('Exact displayed binding changed')
    if client is None:client=MemberClient(permit)
    elif not permit.test:raise Rejected('Production cannot inject decision author')
    actor={'id':domain.deployment.binding('human'),'type':'member'}
    if client.actor()!=actor:raise Rejected('Configured genuine member required')
    prefix=('AIEB-PARENT-OBSERVATION-V1' if action=='parent-observation' else 'AIEB-CHAT-SOURCE-V1' if action in ('submit','cancel','resume') else 'AIEB-PROJECT-APPROVAL-V1' if action in ('register','promote') else 'AIEB-APPROVAL-V1')
    key=str(uuid.uuid5(uuid.UUID(domain.domain_id),prefix+expected_sha256+(sha(encode(chat_source)) if chat_source is not None else '')))
    body=(prefix+' '+json.dumps(wrapper,sort_keys=True,separators=(',',':'))+'\nAIEB-DESKTOP-INTENT-V1 '+key).encode()
    if chat_source is not None:body+=('\nAIEB-CHAT-SOURCE-V1 '+json.dumps(chat_source,sort_keys=True,separators=(',',':'))).encode()
    tree,base=operation_tree(domain);rel=base+'desktop-decisions/'+key
    intent={'schema':2,'key':key,'domain':domain.envelope,'revision':permit.config.get('revision',0),'config_sha256':permit.sha,'body_sha256':sha(body),'actor':actor,'issue_id':domain.deployment.binding('coordination_issue')}
    # One explicit historical format, not whitespace-normalized evidence. Never
    # alter old intent/body/receipt bytes or extend a prior admission's authority.
    legacy_body=body+b'\n'
    legacy_intent={**intent,'schema':1,'body_sha256':sha(legacy_body)}
    accepted_bodies={body}
    def matches():
        rows=client.inventory();found=[]
        if not isinstance(rows,list) or len(rows)>10000:raise Rejected('Bounded decision inventory required')
        seen=set()
        for row in rows:
            cid=canonical_uuid(row.get('id'))
            if cid in seen or row.get('issue_id')!=intent['issue_id']:raise Rejected('Foreign/duplicate decision inventory')
            seen.add(cid);content=row.get('content')
            if not isinstance(content,str):raise Rejected('Full decision content required')
            if key not in content:continue
            if content.encode() not in accepted_bodies or {'id':row.get('author_id'),'type':row.get('author_type')}!=actor:raise Rejected('Conflicting decision intent observation')
            found.append({'issue_id':intent['issue_id'],'comment_id':cid,'sha256':sha(content.encode())})
        if len(found)>1:raise Rejected('Duplicate decision intent; hold')
        return found
    with tree.lock(base+'desktop-decisions/.lock'):
        prior=tree.path(rel+'/intent.json').exists()
        legacy=False
        if prior:
            saved=strict_json(tree.read(rel+'/intent.json'))
            legacy=saved==legacy_intent
            if saved!=intent and not legacy:raise Rejected('Same-operation reconciliation requires original exact admission and intent; preserve history, do not repost')
            if not tree.path(rel+'/body.md').exists():
                return {'disposition':'OUTCOME_UNKNOWN','decision_intent':key,'retry_policy':'READBACK_ONLY','reconciliation':'INCOMPLETE_DURABLE_BODY','business_effects':0}
            if tree.read(rel+'/body.md')!=(legacy_body if legacy else body):raise Rejected('Durable decision body changed; preserve history')
            if legacy:accepted_bodies.add(legacy_body)
        found=matches()
        if not prior:
            if found:raise Rejected('Unknown preexisting decision intent; no adoption')
            tree.write(rel+'/intent.json',encode(intent));tree.write(rel+'/body.md',body);checkpoint('intent')
            domain.check()
            if client.actor()!=actor:raise Rejected('Member changed before submission')
            # From here every failure is possibly launched. Never silently retry.
            before_post()
            try:client.post(intent['issue_id'],body);checkpoint('posted')
            except (OSError,Rejected,TimeoutError):pass
            found=matches()
        if not found:return {'disposition':'OUTCOME_UNKNOWN','decision_intent':key,'retry_policy':'READBACK_ONLY','reconciliation':'LEGACY_SAME_OPERATION_READBACK' if legacy else 'EXACT_CONTENT_READBACK','business_effects':0}
        ref=found[0]
        row=permit.reader.comment(ref)
        authoritative=row.get('content','').encode()
        if authoritative not in accepted_bodies or sha(authoritative)!=ref['sha256'] or row.get('author_id')!=actor['id'] or row.get('author_type')!='member' or row.get('id')!=ref['comment_id'] or row.get('issue_id')!=ref['issue_id']:raise Rejected('Exact member decision readback differs')
        if tree.path(rel+'/receipt.json').exists() and tree.read(rel+'/receipt.json')!=encode(ref):raise Rejected('Existing decision receipt conflicts; preserve history')
        if legacy:
            tree.write(rel+'/reconciliation.json',encode({'schema':1,'disposition':'LEGACY_SAME_OPERATION_RECONCILED','intent_sha256':sha(tree.read(rel+'/intent.json')),'submitted_body_sha256':sha(legacy_body),'authoritative_decision':ref,'boundary':'EXACT_ORIGINAL_OR_SINGLE_TERMINAL_LF_REMOVAL','reposted':False}))
        tree.write(rel+'/receipt.json',encode(ref));domain.check()
        return {'disposition':'CONFIRMED','decision':ref,'decision_intent':key,'reconciliation':'LEGACY_SAME_OPERATION_RECONCILED' if legacy else 'CANONICAL_EXACT_READBACK','business_effects':0}
