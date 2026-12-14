"""Local lifecycle for explicitly reviewed GUI-upgrade maintenance only.

The existing owned fault-control journal is the trust/serialization boundary.
This module cannot validate native approval or admit a caller-supplied packet:
the private source-bound coordinator performs that validation and owns commit.
Public entrances expose only status and irreversible cancellation. No database,
service-control lock, process signal, provider call or remote comment is used.
"""
from contextlib import contextmanager, nullcontext
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import time

from bridge.mac_local import fs_identity as Identity
from bridge.mac_local import fault_control as FC
from bridge.mac_local.domain import OwnedTree, GateClosed
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.health import bounded, CURRENT, budget
from bridge.mac_local.local import Rejected, strict_json, canonical_uuid, fields
from bridge.mac_local.protocol.rendering import canonical_json_bytes, content_sha256

POLICY = 'GUI_UPGRADE_LOCAL_ADMISSION_WITH_LOCAL_CANCEL_AND_ORIGINAL_EXPIRY_V1'
KEY = 'gui_maintenance'
CANCEL = 'gui_maintenance_cancel'
RECEIPT = 'gui-maintenance-admission.json'
PREPARATION_LIMIT = 600
TRANSITIONS = {
    'PREPARING': {'ADMITTED', 'CANCELLED', 'HELD'},
    'ADMITTED': {'EFFECT_PENDING', 'CANCELLED'},
    'EFFECT_PENDING': {'CANCELLATION_REQUESTED', 'COMPLETED'},
    'CANCELLATION_REQUESTED': set(), 'CANCELLED': set(),
    'HELD': set(), 'COMPLETED': set(),
}

def poll():
    value = CURRENT.get()
    if value is None:
        raise Rejected('Maintenance entry budget required')
    value.poll()

def digest(value):
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()

def require(condition, message):
    if not condition:
        raise Rejected(message)

def clock_value(value):
    require(type(value) in (int, float) and 0 <= value <= 2**48,
            'Malformed maintenance clock')
    return value

def validate(record):
    require(isinstance(record, dict) and set(record) - {'collection', 'preparation_attempt', 'preparation_resolution'} == {
        'schema', 'policy', 'scope', 'objects', 'history', 'state', 'evidence',
        'prepared_wall', 'prepared_mono', 'boot', 'preparation_deadline', 'preparation_collected', 'receipt', 'original_control',
    }, 'Malformed maintenance record')
    require(type(record['schema']) is int and record['schema'] == 1 and
            record['policy'] == POLICY, 'Unsupported maintenance policy')
    require(type(record['preparation_collected']) is bool, 'Malformed preparation collection')
    scope = record['scope']
    require(isinstance(record['original_control'], str) and
            len(record['original_control'].encode()) <= 1048576,
            'Missing original control bytes')
    original = strict_json(record['original_control'].encode())
    require(isinstance(original, dict) and KEY not in original,
            'Original control already contains local admission')
    require(isinstance(scope, dict) and set(scope) == {
        'domain_id', 'generation', 'config_sha256', 'operation_id', 'root',
        'input_sha256', 'continuation', 'procedure', 'target_sha256', 'expires_at',
        'deployment_sha256', 'review', 'decision',
    }, 'Malformed maintenance scope')
    for key in ('domain_id', 'operation_id'):
        canonical_uuid(scope[key])
    require(type(scope['generation']) is int and scope['generation'] > 0 and
            type(scope['expires_at']) is int and scope['expires_at'] > 0,
            'Malformed maintenance generation/expiry')
    for key in ('config_sha256', 'input_sha256', 'target_sha256', 'deployment_sha256'):
        require(isinstance(scope[key], str) and len(scope[key]) == 64 and
                all(c in '0123456789abcdef' for c in scope[key]), 'Malformed maintenance binding')
    for key in ('prepared_wall', 'prepared_mono', 'preparation_deadline'):
        clock_value(record[key])
    require(record['preparation_deadline'] == record['prepared_mono'] + PREPARATION_LIMIT,
            'Changed maintenance preparation bound')
    history = record['history']
    require(isinstance(history, list) and 1 <= len(history) <= 6,
            'Malformed maintenance history')
    previous = None
    for event in history:
        require(isinstance(event, dict) and set(event) == {'state', 'wall', 'mono', 'previous'},
                'Malformed maintenance event')
        clock_value(event['wall']); clock_value(event['mono'])
        require(event['state'] in TRANSITIONS and event['previous'] == digest(previous),
                'Changed maintenance history')
        require((event['state'] == 'PREPARING' if previous is None else
                 event['state'] in TRANSITIONS[previous['state']]),
                'Invalid maintenance transition')
        if previous is not None:
            require(event['wall'] >= previous['wall'] and event['mono'] >= previous['mono'],
                    'Maintenance clock regressed')
        if event['state'] in ('ADMITTED', 'EFFECT_PENDING', 'COMPLETED'):
            require(event['wall'] * 1000 < scope['expires_at'], 'Late maintenance transition')
        previous = event
    require(previous['state'] == record['state'], 'Changed maintenance state')
    admitted = any(event['state'] == 'ADMITTED' for event in history)
    require((isinstance(record['receipt'], dict) and set(record['receipt']) == {'sha256', 'object'})
            if admitted else record['receipt'] is None, 'Missing or forged receipt binding')
    evidence = record['evidence']
    require((isinstance(evidence, dict) and set(evidence) == {
        'rows', 'review_tasks', 'inventory_sha256', 'inventory_count', 'predecessor_review',
        'binding_sha256', 'validated_at',
    }) if admitted else evidence is None, 'Missing/forged admission provenance')
    if admitted:
        require(record['preparation_collected'], 'Uncollected preparation cannot admit')
        require(isinstance(evidence['rows'], list) and len(evidence['rows']) > 0 and
                isinstance(evidence['review_tasks'], list) and len(evidence['review_tasks']) > 0 and
                type(evidence['inventory_count']) is int and evidence['inventory_count'] > 0 and
                evidence['binding_sha256'] == digest(scope), 'Incomplete admission provenance')
    if 'collection' in record:
        collection = record['collection']
        require(admitted and isinstance(collection, dict) and set(collection) == {
            'kind', 'operation_id', 'inputs_sha256', 'admission_sha256', 'proof',
            'observed_wall', 'observed_mono', 'observed_boot', 'upgrade_succeeded',
        }, 'Malformed maintenance collection')
        require(collection['kind'] in ('VERIFIED_SUCCESSOR_COLLECTION', 'UNVERIFIED_SUCCESSOR_COLLECTION') and
                collection['operation_id'] == scope['operation_id'] and
                collection['inputs_sha256'] == scope['input_sha256'] and
                collection['admission_sha256'] == record['receipt']['sha256'] and
                type(collection['upgrade_succeeded']) is bool and
                isinstance(collection['proof'], dict) and
                isinstance(collection['observed_boot'], str), 'Changed maintenance collection binding')
        clock_value(collection['observed_wall']); clock_value(collection['observed_mono'])
    validate_preparation_extensions(record)
    return record

PREPARATION_CONTRACT = 'AIEB-LOCAL-PREPARATION-DISPOSITION/1'


def preparation_reference(ref):
    require(isinstance(ref, dict) and set(ref) == {'path', 'sha256', 'object'} and
            isinstance(ref['path'], str) and Path(ref['path']).is_absolute() and
            isinstance(ref['object'], dict) and isinstance(ref['sha256'], str) and
            len(ref['sha256']) == 64 and all(c in '0123456789abcdef' for c in ref['sha256']),
            'Malformed preparation evidence reference')


def validate_preparation_extensions(record):
    attempt = record.get('preparation_attempt')
    if 'preparation_attempt' in record:
        require(isinstance(attempt, dict) and set(attempt) == {
            'schema', 'contract', 'intent', 'directory', 'operation_id'},
            'Malformed preparation attempt association')
        require(type(attempt['schema']) is int and attempt['schema'] == 1 and
                attempt['contract'] == PREPARATION_CONTRACT and
                attempt['operation_id'] == record['scope']['operation_id'] and
                isinstance(attempt['directory'], dict), 'Changed preparation association')
        preparation_reference(attempt['intent'])
    if 'preparation_resolution' not in record:
        return
    result = record['preparation_resolution']
    require(isinstance(result, dict) and set(result) == {
        'schema', 'contract', 'disposition', 'authority', 'original',
        'original_journal_sha256', 'proof', 'observed_wall', 'observed_mono', 'observed_boot'},
        'Malformed preparation resolution')
    require(type(result['schema']) is int and result['schema'] == 1 and
            result['contract'] == PREPARATION_CONTRACT and
            result['disposition'] == 'FAILED_BEFORE_ADMISSION_COLLECTED' and
            result['authority'] is False and isinstance(result['observed_boot'], str),
            'Unsupported preparation resolution')
    clock_value(result['observed_wall']); clock_value(result['observed_mono'])
    original = result['original']
    require(isinstance(original, dict) and 'preparation_resolution' not in original and
            original.get('preparation_attempt') is not None, 'Original preparation missing')
    validate(original)
    require(original['state'] in ('PREPARING', 'CANCELLED') and
            original['receipt'] is None and original['evidence'] is None and
            original['preparation_collected'] is False and 'collection' not in original,
            'Possible admission is not failed preparation')
    before, after = copy.deepcopy(original), copy.deepcopy(record)
    after.pop('preparation_resolution')
    # Later cancellation may append; it never rewrites this resolution or its clocks.
    if after['history'] != before['history']:
        require(after['history'][:len(before['history'])] == before['history'] and
                len(after['history']) == len(before['history']) + 1 and
                before['state'] == 'PREPARING' and after['state'] == 'CANCELLED',
                'Preparation resolution history changed')
        after['history'], after['state'] = before['history'], before['state']
    require(after == before, 'Preparation resolution original changed')
    proof = result['proof']
    require(isinstance(proof, dict) and set(proof) == {
        'intent', 'launch', 'receipt', 'stdout', 'stderr', 'failure', 'parent', 'binding_sha256'},
        'Incomplete preparation failure proof')
    for key in ('intent','launch','receipt','stdout','stderr','failure','parent'):
        preparation_reference(proof[key])
    require(proof['intent'] == attempt['intent'] and proof['binding_sha256'] == digest(attempt),
            'Preparation proof association changed')
    require(isinstance(result['original_journal_sha256'], str) and
            len(result['original_journal_sha256']) == 64 and
            all(c in '0123456789abcdef' for c in result['original_journal_sha256']),
            'Missing original journal digest')


class _VerifiedPreparationFailure:
    """Private loader supplies a fresh verifier, never a caller evidence dictionary.

    This object is not serialized authority and cannot survive process restart.
    The private entrance reconstructs it from exact owned command evidence.
    """
    def __init__(self, verify):
        require(callable(verify), 'Fresh preparation verifier required')
        self.verify = verify


def cancel_record(value, objects, config, deployment):
    require(isinstance(value, dict) and set(value) == {
        'schema', 'policy', 'objects', 'config_sha256', 'deployment_sha256',
        'domain_id', 'generation', 'root', 'wall', 'mono',
    }, 'Malformed maintenance cancellation')
    require(value['schema'] == 1 and value['policy'] == POLICY and
            value['objects'] == objects and value['config_sha256'] == digest(config) and
            value['deployment_sha256'] == deployment.sha and
            value['domain_id'] == config['domain_id'] and value['generation'] == config['generation'] and
            value['root'] == config['root'], 'Maintenance cancellation binding changed')
    clock_value(value['wall']); clock_value(value['mono'])
    return value

def cancelled_status():
    return {'state': 'CANCELLED', 'request_state': 'CANCELLED', 'authority': False,
            'cancellation_recorded': True, 'pending_reconciliation': False,
            'application_control_success': False}

def recovery_module():
    supplied = globals().get('PRIVATE_RECOVERY_MODULE')
    if supplied is not None:return supplied
    from bridge.mac_local import maintenance_recovery
    return maintenance_recovery

def original_control(value, *, allow_obligations=False):
    """Fresh append-only comparison to the immutable admission anchor.

    The installed Journal grammar has already validated current records. Unknown
    extension fields and immutable request fields remain exact. Only legal
    history suffixes may differ; effect/hold obligations never grant authority.
    """
    original = strict_json(value[KEY]['original_control'].encode())
    recovery = recovery_module()
    # Recovery has its own immutable receipt and typed append-only history,
    # validated under this same lock. It never changes the original fault rows
    # or imports cleanup permission into the forward receipt.
    if recovery.KEY in value:
        recovery.validate(value[recovery.KEY])
    require(recovery.KEY not in original, 'Original forward anchor already contains recovery')
    current = {k: v for k, v in value.items() if k not in (KEY, recovery.KEY)}
    require({k: v for k, v in current.items() if k != 'requests'} ==
            {k: v for k, v in original.items() if k != 'requests'},
            'Original fault-control extension or legacy bytes changed')
    before, after = original['requests'], current['requests']
    require(set(before) <= set(after) and len(after) <= 4096,
            'Original fault-control request missing or inventory too large')
    mutable = {'state', 'history', 'hold_committed', 'signal_committed',
               'signal_syscall_returned', 'exit_type'}
    for rid, record in after.items():
        history = record.get('history')
        require(isinstance(history, list) and 1 <= len(history) <= 128,
                'Legacy history bound')
        if rid in before:
            old = before[rid]
            require(history[:len(old['history'])] == old['history'] and
                    {k: v for k, v in record.items() if k not in mutable} ==
                    {k: v for k, v in old.items() if k not in mutable},
                    'Original fault-control prefix changed')
            if len(history) == len(old['history']):
                require(record == old, 'Legacy record changed without a transition')
        # The old reader checks identity/deadline and final state only. It does
        # not itself prove a lawful suffix. Preserve that grammar and additionally
        # check the actual original transition graph before accepting changes.
        edges = {'REQUESTED': {'PREPARING','READY','CANCELLED','EXPIRED','INVALIDATED'},
                 'PREPARING': {'READY','CANCELLED','EXPIRED','INVALIDATED'},
                 'READY': {'READY','SIGNAL_COMMITTED','CANCELLED','EXPIRED','INVALIDATED'},
                 'SIGNAL_COMMITTED': {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'},
                 'OUTCOME_UNKNOWN': {'OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'},
                 'CANCELLED': set(), 'EXPIRED': set(), 'INVALIDATED': set(),
                 'TERMINATED_ABNORMAL': set()}
        require(history[0].get('state') == 'REQUESTED', 'Legacy original request missing')
        for event in history:
            require(isinstance(event, dict) and event.get('state') in edges and
                    type(event.get('mono')) in (int,float) and
                    0 <= event['mono'] <= 2**48 and isinstance(event.get('at'), str),
                    'Malformed legacy event')
        require(all(b['mono'] >= a['mono'] and b['state'] in edges[a['state']]
                    for a, b in zip(history, history[1:])), 'Legacy history suffix is not lawful')
        signalled = any(e['state'] == 'SIGNAL_COMMITTED' for e in history)
        held = any(e['state'] == 'PREPARING' for e in history)
        returned = any(e.get('syscall_returned') is True for e in history)
        require(record.get('signal_committed') is signalled and
                bool(record.get('hold_committed',False)) == held and
                record.get('signal_syscall_returned') is returned,
                'Legacy commitment flags changed')
        if not allow_obligations:
            require(record['state'] not in FC.UNRESOLVED and
                    not record.get('hold_committed') and not record.get('signal_committed'),
                    'Legacy control obligation requires reconciliation')


def receipt_payload(record):
    # The immutable admission witness is correlated with the original held file
    # by the existing control journal. Cancellation appends there; it never edits
    # this witness or adopts a same-content replacement.
    value = copy.deepcopy(record)
    value.pop('receipt')
    value.pop('collection', None)
    value['history'] = value['history'][:2]
    value['state'] = 'ADMITTED'
    return value

# Explicit fresh reader dispatch, never an installed global patch. These are the
# existing Deployment load/from_config/authority checks with only Tree dispatch
# supplied by the source-bound private caller. Public callers keep OwnedTree.
def local_authority(deployment, key, tree_type):
    ref = deployment.value['authorities'][key]
    path = Path(ref['path'])
    if hashlib.sha256(tree_type(path.parent).read(path.name)).hexdigest() != ref['sha256']:
        raise Rejected('Authority source changed: ' + key)
    return ref

def current_deployment(config, supplied, tree_type):
    ref = config.get('deployment')
    if ref:
        path = Path(ref['path'])
        result = Deployment(tree_type(path.parent).read(path.name))
        if result.sha != ref['sha256'] or (supplied and supplied != result):
            raise Rejected('Deployment binding differs')
        if not result.test:
            for key in result.value['authorities']:
                local_authority(result, key, tree_type)
        return result
    if not isinstance(supplied, Deployment):
        raise Rejected('Historical configuration needs an explicit compatibility deployment')
    return supplied

from bridge.mac_local.scope import DEPLOYMENT, NOT_APPLICABLE

def current_applicability(config, *, test=False, deployment, tree_type):
    if config['schema_version']==1:
        if not test:raise GateClosed('Historical v1 admission is test-only; native v2 required')
        return {}
    mode='NATIVE_LINUX_NEW_REQUESTS' if deployment.value['mode']=='NATIVE_LINUX' else DEPLOYMENT
    status='NOT_APPLICABLE_TO_CURRENT_LINUX_DEPLOYMENT' if deployment.value['mode']=='NATIVE_LINUX' else NOT_APPLICABLE
    if mode!=DEPLOYMENT and not config.get('fresh_setup'):raise GateClosed('Linux requires fresh reviewed admission, no Mac history import')
    if config['schema_version'] not in (2,3,4) or config.get('deployment_mode')!=mode or config.get('legacy_migration_status')!=status:
        raise GateClosed('Explicit native applicability required; imports are not authorized')
    if config.get('fresh_setup'):
        if config['scope_evidence']!={'source':local_authority(deployment, 'original', tree_type)}:raise GateClosed('Fresh scope source changed')
        return {'deployment_mode':mode,'legacy_migration_status':status,'fresh_authority_sha256':config['authority']['sha256']}
    fields(config['scope_evidence'],{'amendment','preflight'})
    for key,name in (('amendment','USER-SCOPE-AMENDMENT.txt'),('preflight','preflight.json')):
        ref=config['scope_evidence'][key];fields(ref,{'path','sha256'})
        if ref['path']!=str(deployment.path('native_evidence_root')/name):raise GateClosed('Exact current native evidence required')
        raw=tree_type(deployment.path('native_evidence_root')).read(name)
        if content_sha256(raw)!=ref['sha256']:raise GateClosed('Native evidence bytes changed')
    metadata=strict_json(tree_type(deployment.path('native_evidence_root')).read('authority.json'))
    if metadata.get('sha256')!=deployment.value["authorities"]["amendment"]["sha256"] or metadata.get('source_kind')!='explicit_user_attachment' or config['scope_evidence']['amendment']['sha256']!=deployment.value["authorities"]["amendment"]["sha256"]:
        raise GateClosed('Amendment provenance mismatch')
    preflight=strict_json(tree_type(deployment.path('native_evidence_root')).read('preflight.json'))
    if preflight['shared_automation_check']['assessment']['concrete_conflict_found'] is not False:
        raise GateClosed('Concrete shared routing conflict')
    return {'deployment_mode':DEPLOYMENT,'legacy_migration_status':NOT_APPLICABLE,
            'amendment_sha256':deployment.value["authorities"]["amendment"]["sha256"],'preflight_sha256':config['scope_evidence']['preflight']['sha256']}

class ControlBusy(Rejected):
    """Known refusal before maintenance lock entry; cancellation was not saved."""


class Journal:
    """Existing fault-journal lock; never recreate a missing control lock.

    Other journal users may hold this lock across provider dispatch. Busy
    cancellation is unrecorded, with no promised release duration.
    """
    def __init__(self, config, deployment=None, *, identity=Identity, tree_type=OwnedTree,
                 wall=time.time, clock=time.monotonic, construction_tree_type=None):
        poll()
        # A private caller may supply a synchronous construction acquisition.
        # It is never retained by this Journal or used for later locked reads.
        construction = construction_tree_type or tree_type
        self.config = config
        self.dep = current_deployment(config, deployment, construction)
        self.root = Path(config['root'])
        if not self.dep.test:
            require(self.dep.value['mode'] == 'NATIVE_MAC' and config.get('schema_version') == 4,
                    'Installed Mac maintenance configuration required')
            current_applicability(config, deployment=self.dep, tree_type=construction)
            require(self.root == self.dep.path('state'), 'Exact maintenance domain required')
            config_path = Path(config['config_path'])
            require(any(config_path.is_relative_to(self.dep.path(name)) for name in ('config_root','legacy_config_root')),
                    'Registered maintenance configuration required')
            require(strict_json(construction(config_path.parent).read(config_path.name)) == config,
                    'Maintenance configuration changed')
        self.identity = identity
        self.tree = tree_type(self.root)
        self.wall, self.clock = wall, clock
        self._locked_acquisition = None

    @contextmanager
    def locked(self):
        require(self._locked_acquisition is None, "Maintenance acquisition reentry")
        poll(); f = self.identity
        require(f.matches(self.root, self.config['genesis']['root_identity'],
                          self.config.get('identity_contract')), 'Maintenance root changed')
        lock = self.tree.path('fault-control.lock')
        with f.opened(self.root) as root_fd, f.opened(lock) as lock_fd:
            objects = {'root': f.persistent_fd(root_fd, self.root),
                       'lock': f.persistent_fd(lock_fd, lock)}
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ControlBusy('Maintenance control busy; cancellation not recorded') from error
            try:
                # Read the locked value before health can poll this same lock.
                value = (strict_json(self.tree.read('fault-control.json'))
                         if self.tree.path('fault-control.json').exists() else
                         {'schema': 1, 'legacy': None, 'requests': {}})
                def verify_owned():
                    require(objects == {'root': f.persistent_fd(root_fd, self.root),
                                        'lock': f.persistent_fd(lock_fd, lock)},
                            'Maintenance ownership changed during control')
                    for path,fd in ((self.root,root_fd),(lock,lock_fd)):
                        named=os.stat(path,follow_symlinks=False);held=os.fstat(fd)
                        require((named.st_dev,named.st_ino,named.st_mode,named.st_uid,named.st_nlink)==
                                (held.st_dev,held.st_ino,held.st_mode,held.st_uid,held.st_nlink),
                                'Held control namespace changed')
                # The immutable 1.1.1 consumer has no held-poll API and retains
                # its own behavior; only the new Runner consumes this scope.
                scope=(FC.owned_control_scope(self.tree,value,verify_owned)
                       if hasattr(FC,'owned_control_scope') else nullcontext())
                with scope:
                    import threading
                    self._locked_acquisition = (value, objects, verify_owned, os.getpid(), threading.get_ident())
                    try:
                        self.validate_locked_value(value, objects)
                        poll()
                        yield value, objects
                        poll();verify_owned()
                    finally:
                        self._locked_acquisition = None
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        # No held value survives release. A fresh normal control poll may now
        # commit a newly requested pause before any caller's next external call.
        poll()

    def verify_locked_acquisition(self, value, objects):
        """Require this actual synchronous acquisition, never a detached value."""
        import threading
        frame = self._locked_acquisition
        require(frame is not None and frame[0] is value and frame[1] is objects and
                frame[3:] == (os.getpid(), threading.get_ident()), 'Maintenance acquisition not owned')
        frame[2]()
        return self.validate_locked_value(value, objects)

    def validate_locked_value(self, value, objects):
        """Validate under the caller-owned original lock; never acquire a second flock."""
        f = self.identity
        require(isinstance(value, dict) and type(value.get('schema')) is int and
                value['schema'] == 1 and isinstance(value.get('requests'), dict),
                'Malformed control journal')
        # Call this consumer's actual installed journal grammar while
        # retaining the original lock descriptor above. 1.1.1 exposes
        # that grammar through Journal.locked, not validate_record.
        raw = canonical_json_bytes(value)
        tree = self.tree
        class Frozen:
            def lock(self, name):
                require(name == 'fault-control.lock', 'Unexpected journal lock')
                return nullcontext()
            def path(self, name):
                require(name == 'fault-control.json', 'Unexpected journal path')
                return tree.path(name)
            def read(self, name):
                require(name == 'fault-control.json', 'Unexpected journal read')
                return raw
        with FC.Journal(Frozen()).locked() as checked:
            require(checked == value, 'Control journal grammar changed')
        if CANCEL in value:
            require(KEY not in value, 'Conflicting local cancellation/admission')
            cancel_record(value[CANCEL], objects, self.config, self.dep)
        if KEY in value:
            record = validate(value[KEY])
            require(record['objects'] == objects and
                    record['scope']['root'] == str(self.root) and
                    record['scope']['domain_id'] == self.config['domain_id'] and
                    record['scope']['generation'] == self.config['generation'] and
                    record['scope']['config_sha256'] == digest(self.config) and
                    record['scope']['deployment_sha256'] == self.dep.sha,
                    'Maintenance ownership/scope changed')
            if record['receipt'] is not None:
                path = self.tree.path(RECEIPT)
                with f.opened(path) as receipt_fd:
                    raw = self.tree.read(RECEIPT)
                    require(f.persistent_fd(receipt_fd, path) == record['receipt']['object'] and
                            hashlib.sha256(raw).hexdigest() == record['receipt']['sha256'] and
                            strict_json(raw) == receipt_payload(record),
                            'Maintenance receipt object/content changed')
            else:
                require(not self.tree.path(RECEIPT).exists(), 'Uncommitted maintenance receipt retained')
        else:
            require(not self.tree.path(RECEIPT).exists(), 'Unbound maintenance receipt retained')
        if KEY in value:
            original_control(value, allow_obligations=True)
            resolution=value[KEY].get('preparation_resolution')
            if resolution is not None:
                for key,ref in resolution['proof'].items():
                    if key=='binding_sha256':continue
                    path=Path(ref['path']);raw=OwnedTree(path.parent).read(path.name)
                    require(hashlib.sha256(raw).hexdigest()==ref['sha256'] and f.persistent(path)==ref['object'],
                            'Preparation resolution evidence changed')
        recovery = recovery_module()
        if recovery.KEY in value:
            recovery.verify_record(value, self, objects)
        else:
            require(not self.tree.path(recovery.RECEIPT).exists(), 'Unbound recovery receipt retained')
        return value

    def save(self, value):
        poll()
        if KEY in value: validate(value[KEY])
        recovery = recovery_module()
        if recovery.KEY in value: recovery.validate(value[recovery.KEY])
        self.tree.write('fault-control.json', canonical_json_bytes(value), replace=True)
        poll()

    def transition(self, record, state):
        record['history'].append({'state': state, 'wall': self.wall(), 'mono': self.clock(),
                                  'previous': digest(record['history'][-1])})
        record['state'] = state

    def begin(self, scope, boot, *, attempt=None):
        with self.locked() as (value, objects):
            require(CANCEL not in value, 'Maintenance cancelled before preparation')
            if KEY in value:
                original_control(value)
                record = value[KEY]
                require(record['scope'] == scope, 'Conflicting maintenance admission')
                require('preparation_resolution' not in record, 'Consumed failed preparation cannot be admitted')
                # Interrupted preparation cannot become a second favorable try.
                require(record['state'] != 'PREPARING', 'Interrupted preparation requires reconciliation')
                return copy.deepcopy(record)
            wall, mono = self.wall(), self.clock()
            require(wall * 1000 < scope['expires_at'], 'Maintenance approval expired')
            record = {'schema': 1, 'policy': POLICY, 'scope': copy.deepcopy(scope),
                      'objects': objects, 'state': 'PREPARING', 'evidence': None, 'receipt': None,
                      'prepared_wall': wall, 'prepared_mono': mono, 'boot': boot,
                      'preparation_deadline': mono + PREPARATION_LIMIT, 'preparation_collected': False,
                      'history': [{'state': 'PREPARING', 'wall': wall, 'mono': mono,
                                   'previous': digest(None)}]}
            record['original_control'] = (self.tree.read('fault-control.json').decode()
                if self.tree.path('fault-control.json').exists() else canonical_json_bytes(value).decode())
            if attempt is not None:record['preparation_attempt'] = copy.deepcopy(attempt)
            value[KEY] = record; self.save(value)
            return copy.deepcopy(record)

    def commit(self, original, evidence, *, boot, precommit=None):
        with self.locked() as (value, objects):
            original_control(value)
            record = value.get(KEY)
            require(record == original and record['state'] == 'PREPARING' and 'preparation_resolution' not in record,
                    'Maintenance preparation changed or cancelled')
            require(boot == record['boot'] and self.clock() < record['preparation_deadline'] and
                    abs((self.wall() - record['prepared_wall']) -
                        (self.clock() - record['prepared_mono'])) <= 2,
                    'Maintenance preparation clock/boot changed')
            require(self.wall() * 1000 < record['scope']['expires_at'], 'Maintenance approval expired')
            if 'preparation_attempt' in record:
                require(callable(precommit), 'Claimed preparation requires restrictive commit validation')
            if precommit is not None:
                precommit(value, objects)
                self.verify_locked_acquisition(value, objects)
                require(value.get(KEY) == original, 'Preparation changed during precommit validation')
                poll()
            record['evidence'] = copy.deepcopy(evidence)
            record['preparation_collected'] = True
            self.transition(record, 'ADMITTED')
            raw = canonical_json_bytes(receipt_payload(record))
            self.tree.write(RECEIPT, raw)  # exclusive existing owned publisher
            path = self.tree.path(RECEIPT)
            with self.identity.opened(path) as fd:
                require(self.tree.read(RECEIPT) == raw, 'Maintenance receipt publication changed')
                record['receipt'] = {'sha256': hashlib.sha256(raw).hexdigest(),
                                     'object': self.identity.persistent_fd(fd, path)}
            # Only the matching journal transition admits. A crash between the
            # witness and this write leaves a retained, non-authoritative prefix.
            self.save(value)
            return copy.deepcopy(record)

    def reconcile_preparation(self, scope, original_sha256, verifier, *, boot):
        """Evidence-only append under the original lock, with no lease renewal."""
        require(type(verifier) is _VerifiedPreparationFailure, 'Private verified preparation evidence required')
        with self.locked() as (value, objects):
            record = value.get(KEY)
            require(record is not None and record['scope'] == scope,
                    'Exact original preparation scope required')
            prior = record.get('preparation_resolution')
            if prior is not None:
                require(prior['original_journal_sha256'] == original_sha256,
                        'Conflicting original preparation digest')
                proof = verifier.verify(value, objects, prior['original'])
                require(proof == prior['proof'], 'Conflicting preparation proof')
                return copy.deepcopy(prior)
            raw = self.tree.read('fault-control.json')
            require(hashlib.sha256(raw).hexdigest() == original_sha256,
                    'Original preparation journal changed')
            original_control(value)
            require(record['state'] in ('PREPARING', 'CANCELLED') and
                    record['receipt'] is None and record['evidence'] is None and
                    record['preparation_collected'] is False and
                    'collection' not in record and 'preparation_attempt' in record and
                    recovery_module().KEY not in value,
                    'Preparation outcome remains pending')
            proof = verifier.verify(value, objects, record)
            # Verification can wait/read. Compare the exact journal again; do not
            # adopt cancellation, partial publication or a changed named object.
            require(self.tree.read('fault-control.json') == raw,
                    'Preparation changed during evidence acquisition')
            require(proof == verifier.verify(value, objects, record),
                    'Preparation evidence changed before append')
            result = {'schema': 1, 'contract': PREPARATION_CONTRACT,
                'disposition': 'FAILED_BEFORE_ADMISSION_COLLECTED', 'authority': False,
                'original': copy.deepcopy(record), 'original_journal_sha256': original_sha256,
                'proof': copy.deepcopy(proof), 'observed_wall': self.wall(),
                'observed_mono': self.clock(), 'observed_boot': boot}
            require(objects=={'root':self.identity.persistent(self.root),
                              'lock':self.identity.persistent(self.tree.path('fault-control.lock'))},
                    'Preparation lock/root changed before append')
            self.validate_locked_value(strict_json(raw),objects)
            record['preparation_resolution'] = result
            self.save(value)
            return copy.deepcopy(result)

    def current(self, scope, boot, *, readback=False):
        with self.locked() as (value, _):
            record = value.get(KEY)
            require(record is not None and record['scope'] == scope, 'Exact local admission required')
            original_control(value)
            require(record['state'] in ('ADMITTED', 'EFFECT_PENDING', 'COMPLETED'),
                    'Maintenance cancelled, pending or not admitted')
            require(record['boot'] == boot, 'Maintenance admission boot changed')
            require(self.clock() >= record['prepared_mono'] and
                    abs((self.wall() - record['prepared_wall']) -
                        (self.clock() - record['prepared_mono'])) <= 2,
                    'Maintenance admission clock changed')
            if not readback:
                require('collection' not in record and record['state'] != 'COMPLETED', 'Maintenance collection is not new effect authority')
                require(self.wall() * 1000 < scope['expires_at'], 'Maintenance approval expired')
            return copy.deepcopy(record)

    def evidence(self, scope):
        """Historical admission only; never permission for a new effect.

        Current root/lock/receipt/config and immutable history are freshly read.
        Original boot/monotonic facts remain historical. A caller must validate
        actual observation generation before querying any process.
        """
        with self.locked() as (value, _):
            record = value.get(KEY)
            require(record is not None and record['scope'] == scope and
                    record['receipt'] is not None, 'Exact historical admission required')
            original_control(value, allow_obligations=True)
            return copy.deepcopy(record)

    def collect(self, scope, proof, *, boot):
        # Private source-bound collector validates actual installed chain and
        # stage evidence. This method is not a public CLI or packet-admission API.
        original = self.evidence(scope)
        with self.locked() as (value, _):
            record = value[KEY]
            require(record == original, 'Collection admission changed')
            prior = record.get('collection')
            if prior is not None:
                require(prior['proof'] == proof, 'Conflicting maintenance collection')
                return copy.deepcopy(prior)
            require(isinstance(proof, dict) and set(proof) == {
                'stages', 'final_review', 'successor_config_sha256', 'plan_sha256',
                'evolution', 'admission', 'preserved_obligations',
            }, 'Complete verified collection proof required')
            require(all(proof[k] for k in proof), 'Missing maintenance collection proof')
            # Storage cannot authenticate an arbitrary proof dictionary. Only
            # the private exact-source collector can validate the actual chain,
            # and its result is valid for that observation. Reloads remain
            # explicitly unverified until that entrance validates them again.
            collection = {'kind': 'UNVERIFIED_SUCCESSOR_COLLECTION',
                'operation_id': scope['operation_id'], 'inputs_sha256': scope['input_sha256'],
                'admission_sha256': record['receipt']['sha256'], 'proof': copy.deepcopy(proof),
                'observed_wall': self.wall(), 'observed_mono': self.clock(),
                'observed_boot': boot, 'upgrade_succeeded': False}
            record['collection'] = collection
            # Preserve request state: neither late proof nor cancellation becomes
            # a new active grant; no backdated state event enters its old lease.
            self.save(value)
            return copy.deepcopy(collection)

    def effect_pending(self, scope, boot):
        self.current(scope, boot)
        with self.locked() as (value, _):
            record = value.get(KEY)
            require(record is not None and record['scope'] == scope and
                    record['state'] in ('ADMITTED', 'EFFECT_PENDING') and 'collection' not in record and self.wall() * 1000 < scope['expires_at'],
                    'Maintenance effect already pending or cancelled')
            if record['state'] == 'ADMITTED':
                self.transition(record, 'EFFECT_PENDING'); self.save(value)

    def cancel(self):
        with self.locked() as (value, _):
            record = value.get(KEY)
            if record is None:
                if CANCEL not in value:
                    value[CANCEL] = {'schema': 1, 'policy': POLICY, 'objects': _,
                        'config_sha256': digest(self.config), 'deployment_sha256': self.dep.sha,
                        'domain_id': self.config['domain_id'], 'generation': self.config['generation'],
                        'root': str(self.root), 'wall': self.wall(), 'mono': self.clock()}
                    cancel_record(value[CANCEL], _, self.config, self.dep)
                    self.save(value)
                return cancelled_status()
            if record['state'] in ('PREPARING', 'ADMITTED', 'EFFECT_PENDING'):
                self.transition(record, 'CANCELLATION_REQUESTED' if
                                record['state'] == 'EFFECT_PENDING' else 'CANCELLED')
                self.save(value)
            return self.describe(record)

    def describe(self, record):
        if record is None:
            return {'state': 'NOT_ADMITTED', 'authority': False, 'cancellation_recorded': False,
                    'pending_reconciliation': False, 'application_control_success': False}
        collection = 'collection' in record
        state = record['state']; expired = self.wall() * 1000 >= record['scope']['expires_at']
        clock_changed = (self.clock() < record['prepared_mono'] or
                         abs((self.wall() - record['prepared_wall']) -
                             (self.clock() - record['prepared_mono'])) > 2)
        resolved = 'preparation_resolution' in record
        pending = state in ('EFFECT_PENDING', 'CANCELLATION_REQUESTED', 'HELD') or (state == 'CANCELLED' and not record['preparation_collected'] and not resolved) or (clock_changed and not resolved)
        # Cancellation/expiry never claims cleanup of an interrupted preparation.
        interrupted = state == 'PREPARING' and not resolved and self.clock() >= record['preparation_deadline']
        return {'preparation_disposition': 'FAILED_BEFORE_ADMISSION_COLLECTED' if resolved else None,
                'preparation_pending': not record['preparation_collected'] and not resolved,
                'observation_clock_changed': clock_changed,
                'collection_state': 'UNVERIFIED' if collection else 'PENDING',
                'upgrade_succeeded': False,
                'state': ('PENDING_RECONCILIATION' if collection or state == 'COMPLETED' else
                          'PENDING_RECONCILIATION' if pending or interrupted else
                          'EXPIRED' if expired and state not in ('CANCELLED', 'COMPLETED') else state),
                'request_state': state, 'expired': expired,
                'authority': state in ('ADMITTED', 'EFFECT_PENDING') and not resolved and not collection and not expired and not clock_changed,
                'expires_at': record['scope']['expires_at'],
                'cancellation_recorded': state in ('CANCELLED', 'CANCELLATION_REQUESTED'),
                'pending_reconciliation': pending or interrupted or collection or state == 'COMPLETED',
                'application_control_success': False}

    def status(self):
        with self.locked() as (value, _):
            if CANCEL in value: return cancelled_status()
            result = self.describe(value.get(KEY))
            if KEY in value and any(r['state'] in FC.UNRESOLVED or
                                    r.get('hold_committed') or r.get('signal_committed')
                                    for r in value['requests'].values()):
                result.update(state='PENDING_RECONCILIATION', authority=False,
                              pending_reconciliation=True, legacy_control_obligation=True)
            return result

def _main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Local GUI maintenance status and cancellation')
    parser.add_argument('action', choices=('status', 'cancel'))
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args(argv)
    # Existing configuration/authority and owned roots are checked, no Domain/DB.
    config = strict_json(OwnedTree(args.config.parent).read(args.config.name))
    journal = Journal(config)
    result = journal.status() if args.action == 'status' else journal.cancel()
    poll(); print(json.dumps(result, sort_keys=True)); poll()


def main(argv=None):
    # This separate local status/cancel entrance is at most fifteen seconds.
    # Narrow an inherited budget; never replace it or replenish its lifetime.
    try:
        with budget(category='LOCAL_MAINTENANCE_CONTROL', seconds=15) as value:
            value.deadline = min(value.deadline, time.monotonic() + 15)
            return _main(argv)
    except ControlBusy as error:
        # Only the known pre-entry refusal is an expected public disposition.
        # Cleanup uncertainty and unexpected programming failures stay visible.
        if getattr(error, '__notes__', ()) or getattr(error, 'secondary_failures', ()):
            raise
        import sys
        print(canonical_json_bytes({'result':'REJECTED','code':'MAINTENANCE_CONTROL_BUSY',
            'reason':'Maintenance control busy; cancellation not recorded',
            'cancellation_recorded':False,
            'next_action':'Read local maintenance status before deciding whether to cancel again.'}).decode(),end='',file=sys.stderr)
        return 2
