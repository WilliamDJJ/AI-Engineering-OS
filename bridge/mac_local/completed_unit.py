"""Shared completed request verification; this module has no publication branch."""
from pathlib import Path
from .domain import OwnedTree
from .local import Rejected
from .protocol.rendering import canonical_json_bytes


def subject(domain, workflow, request_id):
    row=domain.store.request(request_id)
    domain.admission.check_request(domain.store,row['id'],row['data'])
    project=workflow.provider.project(row['data']['project_key'])
    return row, OwnedTree(Path(project['data']['root']))


def validate(domain, row, tree):
    if row['phase']!='COMPLETED' or not (row['handoff'] or domain.admission.is_canary(row['id'])):
        raise Rejected('Completed-only predecessor validator cannot publish')
    receipt=domain.store.read_blob(row['receipt']['sha256'])
    if tree.read('.ai/bridge/outbox/receipts/'+row['id']+'.json')!=receipt:
        raise Rejected('Committed receipt projection changed')
    if row['handoff']:
        h=row['handoff'];raw=domain.store.read_blob(h['sha256'])
        if tree.read('.ai/bridge/outbox/handoffs/'+h['sha256']+'.md')!=raw or tree.read('.ai/bridge/outbox/handoffs/'+row['issue_id']+'-latest.json')!=canonical_json_bytes(h):
            raise Rejected('Committed handoff projection changed')


def inspect(domain, workflow, request_id):
    row,tree=subject(domain,workflow,request_id)
    validate(domain,row,tree)
