"""Version-1 wire serialization. Existing immutable payload bytes are preserved."""
import hashlib
import json
import re
import uuid
from .errors import InvariantBrokenError


def canonical_json_bytes(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)+'\n').encode('utf-8')


def content_sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _identifier(value):
    if not isinstance(value,str) or str(uuid.UUID(value)) != value:
        raise InvariantBrokenError('Noncanonical identifier')
    return value


def _hash(value):
    if not isinstance(value,str) or re.fullmatch('[0-9a-f]{64}',value) is None:
        raise InvariantBrokenError('Noncanonical content digest')
    return value


def _marker(kind, items):
    return '<!-- AIEB-V1 '+kind+' '+' '.join(k+'='+v for k,v in items)+' -->'


def issue_marker(*, request_id, action, packet_sha256, workspace_id, project_id):
    if action not in ('publish_to_planning','promote_idea'):
        raise InvariantBrokenError('Unsupported publication action')
    return _marker('ISSUE', [('request_id',_identifier(request_id)),('action',action),
        ('packet_sha256',_hash(packet_sha256)),('workspace_id',_identifier(workspace_id)),('project_id',_identifier(project_id))])


def project_marker(*,request_id,packet_sha256,workspace_id,destination_key_sha256):
    return _marker('PROJECT',[('request_id',_identifier(request_id)),('packet_sha256',_hash(packet_sha256)),
        ('workspace_id',_identifier(workspace_id)),('destination_key_sha256',_hash(destination_key_sha256))])


def _line(marker, kind):
    if not marker.startswith('<!-- AIEB-V1 '+kind+' ') or '\n' in marker or '\r' in marker:
        raise InvariantBrokenError('Invalid protocol marker line')


def render_issue_description(*,marker,planning_summary,acceptance_criteria,non_goals,spec_relative_path,artifact_hashes):
    _line(marker,'ISSUE')
    body = dict(planning_summary=planning_summary,acceptance_criteria=list(acceptance_criteria),
                non_goals=list(non_goals),spec_relative_path=spec_relative_path,
                artifact_hashes={k:_hash(v) for k,v in artifact_hashes.items()})
    # Literal envelope text is part of existing stored request identities.
    prefix = '\n\n## Planning Intake\n\nThis Backlog item was created by AI Engineering Bridge v1 and is not execution authorization.\n\n```json\n'
    return marker.encode()+prefix.encode()+canonical_json_bytes(body).rstrip(b'\n')+b'\n```'


def render_project_description(*,marker):
    _line(marker,'PROJECT')
    return (marker+'\n\nAI Engineering Bridge v1 formal-project promotion. Persistent activation is not implied.\n').encode()


def render_receipt(value):
    return canonical_json_bytes(dict(value))
