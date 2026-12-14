"""Select an author-bound, versioned handoff from a complete comment inventory."""
from dataclasses import dataclass
import calendar
import datetime as dt
import re
from .errors import IdentityConflictError
from .rendering import content_sha256

class HandoffConflictError(IdentityConflictError):
    pass

@dataclass(frozen=True)
class HandoffPublicationIdentity:
    issue_id: str
    comment_id: str
    handoff_id: str
    handoff_version: int
    content_sha256: str

@dataclass(frozen=True)
class EligibleHandoff:
    publication_identity: HandoffPublicationIdentity
    content: str
    content_utf8: bytes
    review_author_id: str
    handoff_author_id: str


def _time(value):
    from ..local import TIME
    if not isinstance(value,str) or not TIME.fullmatch(value):
        raise HandoffConflictError('Invalid handoff timestamp')
    parts=re.fullmatch(r'(.{19})(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)',value)
    base,fraction,zone=parts.groups()
    parsed=dt.datetime.fromisoformat(base+('+00:00' if zone=='Z' else zone)).astimezone(dt.timezone.utc)
    return calendar.timegm(parsed.timetuple())*10**9+int((fraction or '').ljust(9,'0'))


def select_eligible_handoff(*,issue,inventory,reviewer_agent_ids,handoff_author_agent_ids,previous=None):
    from ..local import canonical_uuid,strict_json,fields
    canonical_uuid(issue.id)
    if issue.status!='in_review':return None
    if not inventory.complete or not inventory.completeness_evidence:
        raise HandoffConflictError('Complete in-review readback required')
    reviewers=set(reviewer_agent_ids);authors=set(handoff_author_agent_ids)
    if not reviewers or not authors or reviewers & authors:
        raise HandoffConflictError('Independent author sets required')
    for value in reviewers|authors:canonical_uuid(value)
    records={}
    for row in inventory.records:
        canonical_uuid(row.id);canonical_uuid(row.author_id)
        if row.id in records or row.issue_id!=issue.id:
            raise HandoffConflictError('Duplicate or foreign comment')
        _time(row.created_at);records[row.id]=row
    candidates=[];versions={};handoff_ids=set()
    for row in records.values():
        if 'AIEB-HANDOFF-V1' not in row.content:continue
        if row.author_type!='agent' or row.author_id not in authors:
            raise HandoffConflictError('Unapproved handoff author')
        lines=[line for line in row.content.splitlines() if 'AIEB-HANDOFF-V1' in line]
        if len(lines)!=1 or not lines[0].startswith('<!-- AIEB-HANDOFF-V1 ') or not lines[0].endswith(' -->'):
            raise HandoffConflictError('Ambiguous handoff marker')
        m=strict_json(lines[0][len('<!-- AIEB-HANDOFF-V1 '):-len(' -->')].encode())
        fields(m,{'schema_version','issue_id','handoff_id','version','review_pass_comment_id','review_result','final_state','created_at'})
        for k in ('issue_id','handoff_id','review_pass_comment_id'):canonical_uuid(m[k])
        if m['schema_version']!=1 or m['issue_id']!=issue.id or type(m['version']) is not int or not 1<=m['version']<=2147483647 or m['review_result']!='REVIEW_PASS' or m['final_state']!='READY_FOR_HUMAN_REVIEW':
            raise HandoffConflictError('Invalid handoff binding')
        review=records.get(m['review_pass_comment_id'])
        if review is None or review.author_type!='agent' or review.author_id not in reviewers or not review.content.strip().splitlines() or review.content.strip().splitlines()[0]!='REVIEW_PASS':
            raise HandoffConflictError('Exact independent review unavailable')
        if not _time(review.created_at)<=_time(m['created_at'])<=_time(row.created_at):
            raise HandoffConflictError('Review/handoff chronology conflicts')
        if m['version'] in versions:
            raise HandoffConflictError('Conflicting handoff version')
        raw=row.content.encode('utf-8');v=HandoffPublicationIdentity(issue.id,row.id,m['handoff_id'],m['version'],content_sha256(raw))
        versions[m['version']]=v;handoff_ids.add(m['handoff_id'])
        candidates.append(EligibleHandoff(v,row.content,raw,review.author_id,row.author_id))
    if len(handoff_ids)>1:raise HandoffConflictError('Handoff identity changed')
    if not candidates:return None
    best=max(candidates,key=lambda v:v.publication_identity.handoff_version)
    if previous:
        if previous.issue_id!=issue.id or previous.handoff_id not in handoff_ids:
            raise HandoffConflictError('Foreign previous handoff')
        row=records.get(previous.comment_id)
        if row and content_sha256(row.content.encode())!=previous.content_sha256:
            raise HandoffConflictError('Published handoff content changed')
        equal=versions.get(previous.handoff_version)
        if equal and equal!=previous:raise HandoffConflictError('Published handoff identity changed')
        if row and any(v.comment_id==previous.comment_id and v!=previous for v in versions.values()):
            raise HandoffConflictError('Published comment version changed')
        if best.publication_identity.handoff_version<=previous.handoff_version:return None
    return best
