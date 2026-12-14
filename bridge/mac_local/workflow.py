"""Registered publication, one-time execution release and immutable handoff projection."""
from __future__ import annotations
from dataclasses import asdict
from pathlib import Path
import datetime as dt
import uuid
from .domain import OwnedTree,identity,remote_id
from .local import Rejected, strict_json, validate_packet, now
from .provider import issue_record
from .protocol.rendering import canonical_json_bytes, content_sha256, issue_marker, render_issue_description
from .protocol.handoff import HandoffPublicationIdentity, select_eligible_handoff

class UnknownOutcome(Rejected):
    pass


class DispatchStopped(Rejected):
    pass


class Workflow:
    def __init__(self, domain, provider, *, checkpoint=None):
        domain.check()
        if provider.domain is not domain:
            raise Rejected('Foreign provider')
        self.domain, self.store, self.provider = domain, domain.store, provider
        self.checkpoint = checkpoint or (lambda _:None)
        self.stop_requested = lambda: False
        self.stage = 'IDLE'

    def admit(self, project_key, preview, envelope, approval):
        if self.domain.read_only:self.domain.require_writer()
        if envelope != self.domain.envelope:
            raise Rejected('Exact domain/generation envelope required')
        self.domain.check(envelope)
        project = self.provider.project(project_key)
        packet = preview['packet']
        validate_packet(packet,project['project_id'])
        if preview.get('mode') != 'LOCAL_PREVIEW_ONLY' or preview.get('status') != 'NOT_PUBLISHED' or preview.get('execution_approved') is not False:
            raise Rejected('Unpublished preview required')
        raw, spec = canonical_json_bytes(packet), preview['spec_utf8'].encode('utf-8')
        if content_sha256(raw) != preview['packet_sha256'] or content_sha256(spec) != preview['spec_sha256']:
            raise Rejected('Input hashes changed')
        expected = {'mode':'TEST_AUTHORITY','action':'publish','envelope':envelope,
                    'request_id':packet['request_id'],'project_key':project_key,
                    'packet_sha256':preview['packet_sha256'],'spec_sha256':preview['spec_sha256']}
        if self.domain.admission:
            binding = {**expected, 'project_id':project['project_id'],'resource_id':project['resource_id']}
            binding.pop('mode'); binding.pop('action')
            self.domain.admission.validate_authority('publish',binding,approval)
        elif approval != expected or self.domain.mode != 'TEST_ONLY':
            raise Rejected('Exact publication authority missing; test authority never live')
        tree = OwnedTree(Path(project['data']['root']))
        # The actual producer's bytes, not caller-provided reconstructed frontend evidence.
        draft = '.ai/drafts/' + packet['request_id']
        if strict_json(tree.read(draft + '/planning-preview.json')) != preview or tree.read(draft + '/spec.md') != spec:
            raise Rejected('Frontend draft/preview differs')
        old=self.store.request(packet['request_id'],required=False)
        if old and self.domain.admission and self.domain.admission.evolved:
            self.domain.admission.check_request(self.store,packet['request_id'],old['data'])
            if (old['data']['project_key'],old['data']['packet_sha256'],old['data']['spec_sha256'],old['data']['approval'])!=(project_key,preview['packet_sha256'],preview['spec_sha256'],approval):raise Rejected('Existing request cannot change immutable input/decision')
            return packet['request_id']
        description = render_issue_description(marker=issue_marker(request_id=packet['request_id'],
            action=packet['action'],packet_sha256=preview['packet_sha256'],workspace_id=self.domain.deployment.binding('workspace'),
            project_id=project['project_id']), planning_summary=packet['issue']['planning_summary'],
            acceptance_criteria=packet['issue'].get('acceptance_criteria',[]),
            non_goals=packet['issue'].get('non_goals',[]),spec_relative_path=packet['spec_relative_path'],
            artifact_hashes={'packet':preview['packet_sha256'],'spec':preview['spec_sha256']})
        # Reject before any artifacts/state on changed request or invalid authority.
        data = {'envelope':envelope,'project_key':project_key,'packet_sha256':content_sha256(raw),
                'spec_sha256':content_sha256(spec),'description_sha256':content_sha256(description),
                'title':packet['issue']['title'],'approval':approval,'root_identity':self.domain.deployment.identity(tree.root),
                'creator':self.provider.authenticated_actor()}
        if self.domain.admission and self.domain.admission.native:
            from .local import validate_discussion,render_spec,fields
            receipt_raw=tree.read(draft+'/draft.json');receipt=strict_json(receipt_raw)
            fields(receipt,{'schema_version','request_id','created_at','status','publication_approved',
                            'execution_approved','source','discussion_sha256','spec_sha256'})
            discussion=tree.read(draft+'/discussion.json');value=strict_json(discussion)
            validate_discussion(value)
            if (receipt.get('request_id')!=packet['request_id'] or receipt.get('status')!='DRAFT_NOT_PUBLISHED'
                or receipt.get('discussion_sha256')!=content_sha256(discussion)
                or receipt.get('spec_sha256')!=content_sha256(spec) or render_spec(value)!=spec
                or receipt.get('publication_approved') is not False or receipt.get('execution_approved') is not False
                or dt.datetime.fromisoformat(receipt['created_at'].replace('Z','+00:00')) < dt.datetime.fromisoformat(self.domain.document['created_at'].replace('Z','+00:00'))):
                raise Rejected('New-domain frontend draft receipt required; no imported history')
            data['native_origin']={'envelope':envelope,'draft_receipt_sha256':content_sha256(receipt_raw),
                                   'discussion_sha256':content_sha256(discussion),'admission_sha256':self.domain.admission.sha}
        old = self.store.request(packet['request_id'],required=False)
        if old and old['data'] != data:
            raise Rejected('Request payload changed')
        if self.domain.admission:
            self.domain.admission.check_request(self.store,packet['request_id'],data)
        for value in (raw,spec,description,canonical_json_bytes(approval)):
            self.store.blob(value)
        self.store.admit_request(packet['request_id'],data)
        if self.domain.admission and self.domain.admission.native:
            tree.write(packet['spec_relative_path'],spec)
        return packet['request_id']

    def _validate_issue(self, request_id, value, assigned, *, allow_assigned=False):
        row = self.store.request(request_id)
        data = row['data']
        project = self.provider.project(data['project_key'])
        issue = issue_record(value, deployment=self.domain.deployment)
        if {'id':issue.creator_id,'type':issue.creator_type} != data['creator']:
            raise Rejected('Unexpected or missing creator identity')
        expected_assignee = (self.domain.deployment.binding('squad'),'squad') if assigned else (None,None)
        if allow_assigned and (issue.assignee_id,issue.assignee_type) == (self.domain.deployment.binding('squad'),'squad'):
            expected_assignee = (self.domain.deployment.binding('squad'),'squad')
        if (issue.project_id,issue.title,issue.description,issue.status,issue.assignee_id,issue.assignee_type) != (
            project['project_id'],data['title'],self.store.read_blob(data['description_sha256']).decode('utf-8'),
            'backlog',*expected_assignee):
            raise Rejected('Issue payload/status/assignment mismatch')
        if row['issue_id'] is not None and row['issue_id'] != issue.id:
            raise Rejected('Changed issue ID')
        return issue

    def _effect(self, request_id, kind, call, validate, reconcile):
        key = request_id + ':' + kind
        row = self.store.request(request_id)
        target = {'request_id':request_id,'issue_id':row['issue_id'],
                  'payload':row['data']['description_sha256']}
        old = self.store.effect(key)
        # Create target is reserved before an issue ID exists and must remain so.
        if kind == 'create':
            target['issue_id'] = None
        if old and old['disposition'] == 'QUARANTINED':
            raise UnknownOutcome('Quarantined operation needs investigation')
        self.stage = kind.upper()
        if old is None:
            self.before_effect(key)
        fresh = self.store.intent(key,kind,target)
        from .conversation import not_dispatched
        if fresh or not_dispatched(self.domain,key):
            self.checkpoint(kind + ':intent')
            self.before_effect(key)
            from .conversation import effect_start
            with effect_start(self.domain,key):response = call()
            self.checkpoint(kind + ':effect')
            self.store.response(key,response)
            self.checkpoint(kind + ':response')
        else:
            response = self.store.effect(key)['response']
            if response is None:
                response = reconcile()
                if response is None:
                    raise UnknownOutcome('No conclusive same-operation observation; never retry')
                self.store.response(key,response)
        try:
            result = validate(response)
        except Rejected:
            self.store.disposition(key,'QUARANTINED',{'reason':'response binding mismatch'})
            raise
        self.store.disposition(key,'COMMITTED',{'verified':True})
        self.checkpoint(kind + ':commit')
        return result

    def _reconcile_create(self, request_id):
        row = self.store.request(request_id)
        if row['issue_id']:
            return asdict(self.provider.get_issue(request_id))
        candidates = []
        expected = self.store.read_blob(row['data']['description_sha256']).decode('utf-8')
        for issue in self.provider.enumerate_issues(row['data']['project_key']):
            # A conflicting same marker is an ambiguity, never an absent match.
            if ('request_id=' + request_id) in issue.description:
                if issue.description != expected:
                    raise UnknownOutcome('Conflicting request marker')
                candidates.append(issue)
        if len(candidates) != 1:
            raise UnknownOutcome('Unknown create has zero/multiple matching objects')
        return asdict(candidates[0])

    def before_effect(self, scope=None):
        self.domain.require_writer()
        if self.domain.stopping or self.stop_requested():
            raise DispatchStopped('Shutdown: no new effect')
        control_guard=getattr(self.domain,'control_effect_guard',None)
        if control_guard:control_guard()
        guard=getattr(self.domain,'effect_guard',None)
        if guard:guard()
        if control_guard:control_guard()  # health polling may have committed preparation
        from .conversation import check_effect
        check_effect(self.domain,scope)
        self.store.check_effect_database()

    def _advance(self, request_id, phase):
        self.store.transition(request_id,phase)
        self.checkpoint('phase:' + phase)

    def _reconcile_assign(self,request_id):
        value=asdict(self.provider.get_issue(request_id))
        if (value['assignee_id'],value['assignee_type'])==(None,None):
            # Exact unchanged precondition is inconclusive, never nondispatch.
            self._validate_issue(request_id,value,False)
            return None
        return value

    def reconcile_publication_effect(self,request_id,kind):
        """Observe one original effect without dispatch or phase continuation.

        Used before credential renewal when uncertainty must first be resolved.
        Missing/ambiguous observations and quarantined or unsupported operations
        remain held; no readback authorizes another physical call.
        """
        from .conversation import active_guard
        active_guard(self.domain)
        if kind not in ('create','assign'):raise UnknownOutcome('Unsupported read-only publication reconciliation')
        row=self.provider.request(request_id);key=request_id+':'+kind
        effect=self.store.effect(key)
        target={'request_id':request_id,'issue_id':None if kind=='create' else row['issue_id'],
                'payload':row['data']['description_sha256']}
        if (not effect or effect['kind']!=kind or effect['target']!=target
                or effect['disposition']!='OUTCOME_UNKNOWN'):
            raise UnknownOutcome('Exact unresolved publication effect required')
        response=effect['response']
        if response is None:
            response=self._reconcile_create(request_id) if kind=='create' else self._reconcile_assign(request_id)
        if response is None:raise UnknownOutcome('Publication observation remains inconclusive')
        try:self._validate_issue(request_id,response,kind=='assign',allow_assigned=kind=='create')
        except Rejected as error:
            if kind=='assign':
                if effect['response'] is None:self.store.response(key,response)
                self.store.disposition(key,'QUARANTINED',{'reason':'assignment observation contradicts exact binding'})
                raise
            # A nonmatching observation cannot prove an earlier call will never
            # commit. Preserve its original unresolved identity and saved bytes.
            raise UnknownOutcome('Publication observation remains inconclusive') from error
        active_guard(self.domain)
        if effect['response'] is None:self.store.response(key,response)
        self.store.disposition(key,'COMMITTED',{'verified':True})
        self.checkpoint(kind+':commit')
        return {'effect_key':key,'disposition':'COMMITTED','read_only':True}

    def publish(self, request_id, *, yield_after_effect=False):
        if self.domain.read_only:self.domain.require_writer()
        admitted=self.provider.request(request_id)  # all paths, including replay, are scoped
        if self.domain.admission and self.domain.admission.native:
            # Recover the spec projection before remote publication if a crash
            # followed request admission but preceded the initial local write.
            project=self.provider.project(admitted['data']['project_key'])
            packet=strict_json(self.store.read_blob(admitted['data']['packet_sha256']))
            validate_packet(packet,project['project_id'])
            OwnedTree(Path(project['data']['root'])).write(packet['spec_relative_path'],self.store.read_blob(admitted['data']['spec_sha256']))
        while True:
            row = self.store.request(request_id)
            phase = row['phase']
            self.stage = phase
            if phase == 'DISCOVERED':
                self._advance(request_id,'VALIDATED')
            elif phase == 'VALIDATED':
                self.provider.check_routing(row['data']['project_key'])
                # Complete project-only pre-create check; any existing marker is
                # a conflict unless this journal owns its original intent.
                for issue in self.provider.enumerate_issues(row['data']['project_key']):
                    if ('request_id=' + request_id) in issue.description:
                        raise Rejected('Existing unowned request marker')
                self._advance(request_id,'ISSUE_CREATE_INTENT')
            elif phase == 'ISSUE_CREATE_INTENT':
                self.provider.check_routing(row['data']['project_key'])
                issue = self._effect(request_id,'create',lambda:self.provider.create_issue(request_id),
                    lambda v:self._validate_issue(request_id,v,False,allow_assigned=True),
                    lambda:self._reconcile_create(request_id))
                self.store.bind_issue(request_id,issue.id)
                self._advance(request_id,'ISSUE_CREATED')
            elif phase == 'ISSUE_CREATED':
                self._advance(request_id,'ASSIGN_INTENT')
            elif phase == 'ASSIGN_INTENT':
                self.provider.check_routing(row['data']['project_key'])
                issue = self._effect(request_id,'assign',lambda:self.provider.assign(request_id),
                    lambda v:self._validate_issue(request_id,v,True),
                    lambda:self._reconcile_assign(request_id))
                if self.provider.runs(request_id):
                    raise Rejected('Unexpected run during no-start publication')
                self._advance(request_id,'ASSIGNED')
            elif phase == 'ASSIGNED':
                self._advance(request_id,'BACKLOG_VERIFY_INTENT')
            elif phase == 'BACKLOG_VERIFY_INTENT':
                self._validate_issue(request_id,asdict(self.provider.get_issue(request_id)),True)
                if self.provider.runs(request_id):
                    raise Rejected('Backlog has runs')
                self._advance(request_id,'BACKLOG_VERIFIED')
            elif phase == 'BACKLOG_VERIFIED':
                self._advance(request_id,'LOCAL_COMMIT_INTENT')
            elif phase == 'LOCAL_COMMIT_INTENT':
                receipt = {'schema_version':1,'mode':self.domain.mode,'request_id':request_id,
                           'issue_id':row['issue_id'],'project_id':self.provider.project(row['data']['project_key'])['project_id'],
                           'workspace_id':self.domain.deployment.binding('workspace'),'squad_id':self.domain.deployment.binding('squad'),'packet_sha256':row['data']['packet_sha256'],
                           'spec_sha256':row['data']['spec_sha256'],'execution_authorized':False,'runs':0}
                digest = self.store.blob(canonical_json_bytes(receipt))
                self.checkpoint('receipt:artifact')
                self.store.commit_projection(request_id,'receipt',{'sha256':digest})
                self.checkpoint('receipt:store')
                self._advance(request_id,'COMPLETED')
            elif phase == 'COMPLETED':
                if not row['receipt']:
                    raise Rejected('Missing committed receipt')
                raw = self.store.read_blob(row['receipt']['sha256'])
                self._project_bytes(row,'receipts/' + request_id + '.json',raw)
                return strict_json(raw)
            else:
                raise Rejected('Publication suspended at ' + phase)
            if yield_after_effect and phase in ('ISSUE_CREATE_INTENT','ASSIGN_INTENT'):
                return None

    def _project_bytes(self, row, relative, raw, *, replace=False):
        project = self.provider.project(row['data']['project_key'])
        tree = OwnedTree(Path(project['data']['root']))
        tree.write('.ai/bridge/outbox/' + relative,raw,replace=replace)

    def capture_handoff(self, request_id):
        if self.domain.read_only:self.domain.require_writer()
        row = self.provider.request(request_id)
        if row['phase'] != 'COMPLETED' or not row['receipt']:
            raise Rejected('Publication not committed')
        self.store.read_blob(row['receipt']['sha256'])
        previous = None
        if row['handoff']:
            self.store.read_blob(row['handoff']['sha256'])
            previous = HandoffPublicationIdentity(**row['handoff']['identity'])
        issue = self.provider.get_issue(request_id)
        inventory = self.provider.comments(request_id)
        if self.provider.get_issue(request_id) != issue:
            raise Rejected('Issue drift during handoff')
        selected = select_eligible_handoff(issue=issue,inventory=inventory,
            reviewer_agent_ids=(self.domain.deployment.binding('reviewer'),),handoff_author_agent_ids=(self.domain.deployment.binding('lead'),),previous=previous)
        if selected:
            validate_handoff_body(selected.content)
            digest = self.store.blob(selected.content_utf8)
            self.checkpoint('handoff:artifact')
            value = {'sha256':digest,'identity':asdict(selected.publication_identity),
                     'review_author_id':selected.review_author_id,'handoff_author_id':selected.handoff_author_id,
                     'human_done':False,'mode':self.domain.mode}
            self.store.commit_projection(request_id,'handoff',value)
            self.checkpoint('handoff:store')
            row = self.store.request(request_id)
        if row['handoff']:
            value = row['handoff']
            raw = self.store.read_blob(value['sha256'])
            self._project_bytes(row,'handoffs/' + value['sha256'] + '.md',raw)
            self._project_bytes(row,'handoffs/' + row['issue_id'] + '-latest.json',canonical_json_bytes(value),replace=True)
            return value
        return None


NATIVE_SECTIONS = ('1. Executive Summary','2. Requirement-by-Requirement Result',
    '3. What Changed','4. Why It Changed','5. Validation and Evidence','6. Reviewer Outcome',
    '7. Final Deliverables','8. Remaining Risks / Known Limitations',
    '9. Human Review Checklist','10. Recommended Next Step','Final Status')

def validate_handoff_body(content):
    native = '# Human Review Handoff' in content
    sections = NATIVE_SECTIONS if native else ('Summary','Changes','Validation','Deliverables','Risks','Human Review')
    for section in sections:
        prefix = '## ' + section + '\n'
        if content.count(prefix) != 1 or not content.split(prefix)[1].split('\n## ')[0].strip():
            raise Rejected('Handoff missing substantive section: ' + section)
    if native and content.rstrip().splitlines()[-1] != 'READY_FOR_HUMAN_REVIEW':
        raise Rejected('Native handoff must end READY_FOR_HUMAN_REVIEW')


class ExecutionRelease:
    """Separate execution decision, journal and single narrow todo trigger."""
    def __init__(self, workflow):
        self.workflow = workflow

    def release(self, request_id, approval):
        w = self.workflow
        row = w.provider.request(request_id)
        project = w.provider.project(row['data']['project_key'])
        expected = {'mode':'TEST_AUTHORITY','action':'execute','envelope':w.domain.envelope,
                    'request_id':request_id,'issue_id':row['issue_id'],'project_id':project['project_id'],
                    'resource_id':project['resource_id'],'packet_sha256':row['data']['packet_sha256'],
                    'spec_sha256':row['data']['spec_sha256']}
        if w.domain.admission:
            binding={**expected,'project_key':row['data']['project_key']}
            binding.pop('mode'); binding.pop('action')
            w.domain.admission.validate_authority('execute',binding,approval)
            w.domain.admission.check_execution(row,approval)
        elif approval != expected:
            raise Rejected('Execution authority mismatch')
        if row['phase'] != 'COMPLETED' or not row['receipt']:
            raise Rejected('Exact separate execution authority required after publication')
        w.store.read_blob(row['receipt']['sha256'])
        key = request_id + ':execute'
        effect = w.store.effect(key)
        if effect:
            if effect['target']['approval'] != approval:
                raise Rejected('Execution authority changed')
            if effect['disposition'] == 'QUARANTINED':
                raise UnknownOutcome('Quarantined execution')
            if effect['disposition'] == 'COMMITTED':
                if w.domain.admission and w.domain.admission.native:w.provider.runs(request_id)
                return effect['response']
            if effect['response'] is not None and 'id' in effect['response']:
                observed = issue_record(effect['response'], deployment=self.workflow.domain.deployment)
                if observed.id != row['issue_id'] or observed.project_id != project['project_id']:
                    w.store.disposition(key,'QUARANTINED',{'reason':'execution response identity mismatch'})
                    raise Rejected('Execution response identity mismatch')
            runs = w.provider.runs(request_id)
            issue = w.provider.get_issue(request_id)
            if issue.status in ('cancelled','blocked','backlog') or issue.assignee_id != self.workflow.domain.deployment.binding('squad') or issue.assignee_type != 'squad':
                raise UnknownOutcome('Execution lifecycle held; cancellation/failure is not success')
            proof = effect['target']
            accepted = []
            for run in runs:
                attribution = run.get('attribution', {})
                evidence = attribution.get('evidence', {})
                try:
                    fresh_time = dt.datetime.fromisoformat(run['created_at'].replace('Z','+00:00')) >= dt.datetime.fromisoformat(proof['intent_at'].replace('Z','+00:00'))
                except (KeyError,TypeError,ValueError):
                    fresh_time = False
                if (run['id'] not in proof['before_runs'] and fresh_time
                    and run.get('agent_id') in (self.workflow.domain.deployment.binding('lead'),self.workflow.domain.deployment.binding('architect'),self.workflow.domain.deployment.binding('builder'),self.workflow.domain.deployment.binding('reviewer'))
                    and run.get('runtime_id') == self.workflow.domain.deployment.binding('runtime')
                    and run.get('status') in ('queued','dispatched','running','waiting_local_directory','completed')
                    and attribution.get('precise') is True
                    and attribution.get('initiator',{}).get('id') == proof['actor']['id']
                    and attribution.get('initiator',{}).get('type',
                        'member' if attribution.get('source')=='direct_human' else None) == proof['actor']['type']
                    and w.provider.execution_caused_by(run, proof)):
                    accepted.append(run['id'])
            if not accepted:
                raise UnknownOutcome('No supported causal execution evidence; never retrigger')
            observation = {'issue_id':issue.id,'run_ids':accepted,'intent_id':proof['intent_id']}
            if effect['response'] is None:
                w.store.response(key,observation)
            w.store.disposition(key,'COMMITTED',observation)
            return w.store.effect(key)['response']
        w.provider.check_routing(row['data']['project_key'])
        w._validate_issue(request_id,asdict(w.provider.get_issue(request_id)),True)
        if w.provider.runs(request_id):
            raise Rejected('Execution requires Backlog zero-run readback')
        w.store.blob(canonical_json_bytes(approval))
        w.before_effect(key)
        target = {'approval':approval,'before_runs':[], 'issue_id':row['issue_id'],'request_id':request_id,
                  'actor':w.provider.authenticated_actor(),'intent_at':now(),'intent_id':str(uuid.uuid4())}
        w.store.intent(key,'execute',target)
        w.checkpoint('execute:intent')
        w.before_effect(key)
        from .conversation import effect_start
        with effect_start(w.domain,key):response = w.provider._release_once(request_id)
        w.checkpoint('execute:effect')
        w.store.response(key,response)
        w.checkpoint('execute:response')
        # Read-only reentry verifies actual runs, preserving the submitted response.
        return self.release(request_id,approval)



def bind_execution_authority(workflow, request_id, decision):
    """Real source-to-actual-ID binding after actual Backlog/no-start/zero-run readback."""
    w=workflow
    if not w.domain.admission:raise Rejected('Operational admission consumer required')
    row=w.provider.request(request_id)
    if row['phase']!='COMPLETED' or not row['receipt']:raise Rejected('Publication not verified')
    w._validate_issue(request_id,asdict(w.provider.get_issue(request_id)),True)
    if w.provider.runs(request_id):raise Rejected('Execution binding needs zero runs')
    p=w.provider.project(row['data']['project_key'])
    binding={'envelope':w.domain.envelope,'request_id':request_id,'issue_id':row['issue_id'],
             'project_key':row['data']['project_key'],'project_id':p['project_id'],'resource_id':p['resource_id'],
             'packet_sha256':row['data']['packet_sha256'],'spec_sha256':row['data']['spec_sha256']}
    approval=w.domain.admission.authorize('execute',binding,decision)
    w.domain.admission.check_execution(row,approval)
    return approval
