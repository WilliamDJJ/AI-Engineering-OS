"""MAC-D005 applicability and authentication context; no legacy state import."""
from pathlib import Path
import os
from .deployment import Deployment
from .domain import GateClosed,OwnedTree,checked_path
from .local import fields,strict_json
from .protocol.rendering import content_sha256

DEPLOYMENT='NATIVE_MAC_NEW_REQUESTS'
NOT_APPLICABLE='NOT_APPLICABLE_TO_CURRENT_MAC_DEPLOYMENT'

def validate_applicability(config, *, test=False, deployment):
    return _read_applicability(config, test, deployment, OwnedTree)

def _read_applicability(config, test, deployment, tree_for):
    if config['schema_version']==1:
        if not test:raise GateClosed('Historical v1 admission is test-only; native v2 required')
        return {}
    input_mode = deployment.mode if type(deployment) is Deployment else deployment.value['mode']
    linux = input_mode == 'NATIVE_LINUX'
    mode = 'NATIVE_LINUX_NEW_REQUESTS' if linux else DEPLOYMENT
    status = 'NOT_APPLICABLE_TO_CURRENT_LINUX_DEPLOYMENT' if linux else NOT_APPLICABLE
    if mode!=DEPLOYMENT and not config.get('fresh_setup'):raise GateClosed('Linux requires fresh reviewed admission, no Mac history import')
    if config['schema_version'] not in (2,3,4) or config.get('deployment_mode')!=mode or config.get('legacy_migration_status')!=status:
        raise GateClosed('Explicit native applicability required; imports are not authorized')
    if config.get('fresh_setup'):
        if config['scope_evidence']!={'source':deployment.authority('original')}:raise GateClosed('Fresh scope source changed')
        return {'deployment_mode':mode,'legacy_migration_status':status,'fresh_authority_sha256':config['authority']['sha256']}
    fields(config['scope_evidence'],{'amendment','preflight'})
    root=deployment.path('native_evidence_root')
    inputs=(('amendment','USER-SCOPE-AMENDMENT.txt'),('preflight','preflight.json'))
    for key,name in inputs:
        ref=config['scope_evidence'][key];fields(ref,{'path','sha256'})
        if ref['path']!=str(root/name):raise GateClosed('Exact current native evidence required')
    # Each read rechecks the full namespace and root identity.
    evidence=tree_for(root)
    for key,name in inputs:
        if content_sha256(evidence.read(name))!=config['scope_evidence'][key]['sha256']:
            raise GateClosed('Native evidence bytes changed')
    metadata=strict_json(evidence.read('authority.json'))
    amendment_sha = deployment.value["authorities"]["amendment"]["sha256"]
    if metadata.get('sha256')!=amendment_sha or metadata.get('source_kind')!='explicit_user_attachment' or config['scope_evidence']['amendment']['sha256']!=amendment_sha:
        raise GateClosed('Amendment provenance mismatch')
    current=evidence.read('preflight.json')
    if content_sha256(current)!=config['scope_evidence']['preflight']['sha256']:
        raise GateClosed('Native evidence bytes changed')
    preflight=strict_json(current)
    if preflight['shared_automation_check']['assessment']['concrete_conflict_found'] is not False:
        raise GateClosed('Concrete shared routing conflict')
    return {'deployment_mode':DEPLOYMENT,'legacy_migration_status':NOT_APPLICABLE,
            'amendment_sha256':deployment.value["authorities"]["amendment"]["sha256"],'preflight_sha256':config['scope_evidence']['preflight']['sha256']}

def service_profile_args(profile, *, deployment):
    """A fixed reference to existing member auth, never task impersonation."""
    if profile is None:return []
    if deployment.test or profile!=deployment.value['profile']:raise GateClosed('Unapproved service profile reference')
    if any(os.environ.get(x) for x in ('MULTICA_TASK_ID','MULTICA_AGENT_ID','MULTICA_TOKEN')):
        raise GateClosed('Task context cannot load member profile')
    return ['--profile',profile]


def task_context():
    return any(os.environ.get(x) for x in ('MULTICA_TASK_ID','MULTICA_AGENT_ID','MULTICA_TOKEN'))


def evidence_profile(service, *, deployment):
    if task_context():
        return None  # exact task environment; never member credentials
    profile=service.get('profile')
    if deployment.test or not isinstance(profile,str) or not profile or profile!=deployment.value['profile']:
        raise GateClosed('Explicit approved genuine evidence profile required')
    return profile
