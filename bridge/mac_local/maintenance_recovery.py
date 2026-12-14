"""Separate, prospective recovery permission in the owned maintenance journal.

Plans and stored reports confer no authority. The private reviewed coordinator
authenticates native source/input/member evidence and the exact installed
predecessor/executor before admitting this record. Effects also require fresh
owned service/writer exclusion and actual transaction outcome classification.
"""
from contextlib import contextmanager, ExitStack
import copy
import fcntl
import hashlib
import os
from pathlib import Path
import time

if 'M' not in globals():
    from bridge.mac_local import maintenance_admission as M
from bridge.mac_local.local import canonical_uuid, fields, Rejected, strict_json
from bridge.mac_local.protocol.rendering import canonical_json_bytes

KEY = 'gui_recovery'
POLICY = 'GUI_MAINTENANCE_SEPARATE_FINITE_RECOVERY_V1'
RECEIPT = 'gui-maintenance-recovery.json'
TERMINAL = {'DISARMED', 'RECOVERED_PREDECESSOR', 'RECOVERED_SUCCESSOR', 'HELD', 'WITHDRAWN'}
EDGES = {
    'PREPARING': {'ARMED', 'DISARMED', 'HELD', 'WITHDRAWN'},
    'ARMED': {'RUN_REQUESTED', 'DISARMED', 'HELD', 'WITHDRAWN'},
    'RUN_REQUESTED': {'STOP_PENDING', 'DISARMED', 'HELD', 'WITHDRAWN'},
    'STOP_PENDING': {'STOPPED', 'HELD', 'WITHDRAWN'},
    'STOPPED': {'FINAL_REVIEW_WAIT', 'FORWARD_CLOSED', 'HELD', 'WITHDRAWN'},
    'FINAL_REVIEW_WAIT': {'COMMIT_PENDING', 'FORWARD_CLOSED', 'HELD', 'WITHDRAWN'},
    'COMMIT_PENDING': {'COMMITTED', 'FORWARD_CLOSED', 'HELD', 'WITHDRAWN'},
    'COMMITTED': {'SUCCESSOR_START_PENDING', 'HELD', 'WITHDRAWN'},
    'FORWARD_CLOSED': {'PREDECESSOR_START_PENDING', 'HELD', 'WITHDRAWN'},
    'PREDECESSOR_START_PENDING': {'RECOVERED_PREDECESSOR', 'HELD', 'WITHDRAWN'},
    'SUCCESSOR_START_PENDING': {'RECOVERED_SUCCESSOR', 'HELD', 'WITHDRAWN'},
    **{state: set() for state in TERMINAL},
    # Evidence-only closure of an already reserved start cannot reopen effects.
    'HELD': {'RECOVERED_PREDECESSOR','RECOVERED_SUCCESSOR'},
    'WITHDRAWN': {'RECOVERED_PREDECESSOR','RECOVERED_SUCCESSOR'},
}


def validate_scope(scope):
    fields(scope, {'policy', 'operation_id', 'domain_id', 'generation', 'root',
                   'forward_admission_sha256', 'annex_sha256', 'predecessor_sha256',
                   'successor_sha256', 'executor_sha256', 'ingress_sha256', 'eligibility_sha256',
                   'source_review', 'input_review', 'decision', 'cleanup_expires_at',
                   'review_wait_seconds', 'boot'}, {'stopped_policy', 'runtime_binding'})
    M.require(scope['policy'] == POLICY, 'Explicit recovery policy required')
    for key in ('operation_id', 'domain_id'):
        canonical_uuid(scope[key])
    M.require(type(scope['generation']) is int and scope['generation'] > 0,
              'Recovery generation invalid')
    for key in ('forward_admission_sha256', 'annex_sha256', 'predecessor_sha256',
                'successor_sha256', 'executor_sha256', 'ingress_sha256', 'eligibility_sha256'):
        M.require(isinstance(scope[key], str) and len(scope[key]) == 64 and
                  set(scope[key]) <= set('0123456789abcdef'), 'Recovery hash invalid')
    M.require(type(scope['cleanup_expires_at']) is int and scope['cleanup_expires_at'] > 0 and
              type(scope['review_wait_seconds']) is int and 0 < scope['review_wait_seconds'] <= 600,
              'Explicit finite cleanup/review policy required')
    M.require(isinstance(scope['boot'], str) and scope['boot'] and
              isinstance(scope['root'], str) and Path(scope['root']).is_absolute(),
              'Recovery boot/root required')
    for name in ('source_review', 'input_review', 'decision'):
        ref = scope[name]
        fields(ref, {'issue_id', 'comment_id', 'sha256', 'source_task_id'})
        canonical_uuid(ref['issue_id']); canonical_uuid(ref['comment_id'])
        M.require(isinstance(ref['sha256'], str) and len(ref['sha256']) == 64 and
                  set(ref['sha256']) <= set('0123456789abcdef'), 'Recovery reference hash invalid')
        if name == 'decision':
            M.require(ref['source_task_id'] is None, 'Actual member recovery decision required')
        else:
            canonical_uuid(ref['source_task_id'])
    M.require(scope['source_review']['source_task_id'] != scope['input_review']['source_task_id'],
              'Distinct source/input review required')
    if 'stopped_policy' in scope:
        stopped_policy(scope['stopped_policy'])
    if 'runtime_binding' in scope:
        fields(scope['runtime_binding'], {'schema','annex','annex_object'})
        require(type(scope['runtime_binding']['schema']) is int and scope['runtime_binding']['schema']==1, 'Recovery runtime binding version')
        fields(scope['runtime_binding']['annex'], {'path','sha256'})
        require(scope['runtime_binding']['annex']['sha256']==scope['annex_sha256'], 'Recovery runtime annex mismatch')
    return scope


def validate(record):
    fields(record, {'schema', 'scope', 'objects', 'forward_receipt', 'prepared_wall',
                    'prepared_mono', 'cleanup_deadline', 'state', 'history', 'receipt',
                    'readiness', 'intents', 'forward_closed', 'observations'})
    M.require(record['schema'] == 1 and type(record['schema']) is int,
              'Unsupported recovery record')
    scope = validate_scope(record['scope'])
    M.require(record['forward_receipt'] == scope['forward_admission_sha256'],
              'Recovery forward admission changed')
    for key in ('prepared_wall', 'prepared_mono', 'cleanup_deadline'):
        M.clock_value(record[key])
    M.require(record['cleanup_deadline'] == record['prepared_mono'] +
              (scope['cleanup_expires_at'] / 1000 - record['prepared_wall']),
              'Recovery deadline changed')
    M.require(type(record['forward_closed']) is bool and isinstance(record['intents'], dict) and
              set(record['intents']) <= {'stop', 'predecessor_start', 'successor_start', 'evolution'},
              'Recovery intent scope changed')
    M.require(not ({'predecessor_start', 'successor_start'} <= set(record['intents'])),
              'Contradictory recovery starts')
    previous = None
    closed = False
    committed = False
    M.require(isinstance(record['history'], list) and 1 <= len(record['history']) <= 16,
              'Recovery history bound')
    for event in record['history']:
        fields(event, {'state', 'wall', 'mono', 'previous', 'evidence_sha256'})
        M.clock_value(event['wall']); M.clock_value(event['mono'])
        M.require(event['state'] in EDGES and event['previous'] == M.digest(previous),
                  'Recovery history changed')
        M.require(event['state'] == 'PREPARING' if previous is None else
                  event['state'] in EDGES[previous['state']], 'Recovery transition invalid')
        if previous:
            M.require(event['wall'] >= previous['wall'] and event['mono'] >= previous['mono'],
                      'Recovery history clock regressed')
        closed |= event['state'] in {'FORWARD_CLOSED', 'PREDECESSOR_START_PENDING', 'RECOVERED_PREDECESSOR'}
        committed |= event['state'] == 'COMMITTED'
        M.require(not (closed and committed), 'Recovery branch contradicts committed successor')
        previous = event
    M.require(previous['state'] == record['state'] and record['forward_closed'] == closed,
              'Recovery projection changed')
    M.require(isinstance(record['observations'], list) and len(record['observations']) <= 32,
              'Recovery observation bound')
    if any(e['state'] == 'ARMED' for e in record['history']):
        M.require(isinstance(record['receipt'], dict) and isinstance(record['readiness'], dict),
                  'Recovery is not durably armed')
    return record


def receipt_payload(record):
    return {key: copy.deepcopy(record[key]) for key in
            ('schema', 'scope', 'objects', 'forward_receipt', 'prepared_wall',
             'prepared_mono', 'cleanup_deadline', 'readiness')}


def verify_record(value, journal, objects):
    record = validate(value[KEY])
    M.require(record['objects'] == objects and record['scope']['root'] == str(journal.root) and
              record['scope']['domain_id'] == journal.config['domain_id'] and
              record['scope']['generation'] == journal.config['generation'],
              'Recovery object/domain changed')
    forward = value.get(M.KEY)
    M.require(forward is not None and forward['receipt'] is not None and
              forward['receipt']['sha256'] == record['forward_receipt'] and
              forward['scope']['operation_id'] == record['scope']['operation_id'],
              'Recovery requires exact independently admitted forward subject')
    if record['receipt'] is not None:
        fields(record['receipt'], {'sha256', 'object'})
        path = journal.tree.path(RECEIPT)
        with journal.identity.opened(path) as fd:
            raw = journal.tree.read(RECEIPT)
            M.require(journal.identity.persistent_fd(fd, path) == record['receipt']['object'] and
                      hashlib.sha256(raw).hexdigest() == record['receipt']['sha256'] and
                      strict_json(raw) == receipt_payload(record), 'Recovery receipt replaced or changed')
    else:
        M.require(not journal.tree.path(RECEIPT).exists(), 'Uncommitted recovery witness retained')
    return record


class Journal:
    """No lifecycle/provider/DB effects; private controller owns native validation."""
    def __init__(self, maintenance):
        self.maintenance = maintenance

    def clock(self, record, boot):
        require('stopped_policy' in record['scope'], 'Historical recovery scope is observation-only')
        m = self.maintenance
        M.require(boot == record['scope']['boot'] and m.clock() >= record['prepared_mono'] and
                  abs((m.wall() - record['prepared_wall']) - (m.clock() - record['prepared_mono'])) <= 2,
                  'Recovery boot/clock changed')
        M.require(m.wall() * 1000 < record['scope']['cleanup_expires_at'] and
                  m.clock() < record['cleanup_deadline'], 'Separate cleanup authority expired')

    def transition(self, record, state, evidence):
        m = self.maintenance
        M.require(state in EDGES[record['state']], 'Recovery cannot reopen a consumed branch')
        record['history'].append({'state': state, 'wall': m.wall(), 'mono': m.clock(),
                                  'previous': M.digest(record['history'][-1]),
                                  'evidence_sha256': M.digest(evidence)})
        record['state'] = state
        record['forward_closed'] |= state == 'FORWARD_CLOSED'
        return record

    def begin(self, scope):
        """Only the reviewed private native validator may call this producer.

        Beginning is non-authoritative and cannot arm or launch an executor.
        Existing PREPARING remains pending; it is never automatically retried.
        """
        validate_scope(scope); stopped_policy(scope.get('stopped_policy')); m = self.maintenance
        with m.locked() as (value, objects):
            M.require(KEY not in value, 'Recovery attempt already exists; reconcile same subject')
            forward = value.get(M.KEY)
            M.require(forward and forward['receipt'] and forward['state'] == 'ADMITTED' and
                      forward['receipt']['sha256'] == scope['forward_admission_sha256'] and
                      forward['scope']['operation_id'] == scope['operation_id'],
                      'Current exact forward admission required before arming')
            M.require(scope['domain_id'] == m.config['domain_id'] and
                      scope['generation'] == m.config['generation'] and scope['root'] == str(m.root),
                      'Recovery subject changed')
            wall, mono = m.wall(), m.clock()
            M.require(wall * 1000 < min(scope['cleanup_expires_at'], forward['scope']['expires_at']),
                      'Recovery must be prospectively prepared before expiry')
            record = {'schema': 1, 'scope': copy.deepcopy(scope), 'objects': objects,
                      'forward_receipt': scope['forward_admission_sha256'],
                      'prepared_wall': wall, 'prepared_mono': mono,
                      'cleanup_deadline': mono + (scope['cleanup_expires_at'] / 1000 - wall),
                      'state': 'PREPARING', 'receipt': None, 'readiness': None,
                      'intents': {}, 'forward_closed': False, 'observations': [],
                      'history': [{'state': 'PREPARING', 'wall': wall, 'mono': mono,
                                   'previous': M.digest(None), 'evidence_sha256': M.digest(scope)}]}
            value[KEY] = record; m.save(value)
            return copy.deepcopy(record)

    def arm(self, original, readiness, *, boot):
        m = self.maintenance
        with m.locked() as (value, _):
            record = value.get(KEY)
            M.require(record['state'] == 'PREPARING' and original['state'] == 'PREPARING' and
                      original['observations'] == [] and
                      {k:v for k,v in record.items() if k != 'observations'} ==
                      {k:v for k,v in original.items() if k != 'observations'},
                      'Recovery preparation changed; no automatic arming retry')
            M.require(len(record['observations']) == 1 and
                      record['observations'][0]['authority'] is False and
                      record['observations'][0]['proof'] == {
                          'kind':'WORKER_ENTERED', 'pid':readiness['pid'],
                          'process_identity':readiness['process_identity'],
                          'same_supervisor_restart':False, 'effects':0},
                      'Exact initial supervised worker observation required')
            self.clock(record, boot)
            M.require(value[M.KEY]['state'] == 'ADMITTED' and
                      m.wall() * 1000 < value[M.KEY]['scope']['expires_at'], 'Forward authority closed')
            # The private caller supplies authenticated owned executor readback,
            # not a launch-success boolean. Exact object/heartbeat checks occur
            # again in that controller immediately before every platform call.
            fields(readiness, {'executor_sha256', 'boot', 'pid', 'process_identity',
                               'receipt_sha256', 'objects', 'observed_mono', 'observed_wall'})
            M.require(readiness['executor_sha256'] == record['scope']['executor_sha256'] and
                      readiness['boot'] == boot and type(readiness['pid']) is int and
                      readiness['pid'] > 1 and isinstance(readiness['process_identity'], str) and
                      readiness['process_identity'] and readiness['objects'] and
                      0 <= m.clock() - readiness['observed_mono'] < 15 and
                      0 <= m.wall() - readiness['observed_wall'] < 15,
                      'Exact fresh executor readiness required')
            record['readiness'] = copy.deepcopy(readiness)
            raw = canonical_json_bytes(receipt_payload(record))
            m.tree.write(RECEIPT, raw)
            path = m.tree.path(RECEIPT)
            with m.identity.opened(path) as fd:
                M.require(m.tree.read(RECEIPT) == raw, 'Recovery receipt publication changed')
                record['receipt'] = {'sha256': hashlib.sha256(raw).hexdigest(),
                                     'object': m.identity.persistent_fd(fd, path)}
            self.transition(record, 'ARMED', readiness)
            m.save(value)
            return copy.deepcopy(record)

    @contextmanager
    def admission(self, *, boot, state, next_state, evidence, forward=False):
        """Brief commit serialization; caller MUST NOT wait/read native here."""
        m = self.maintenance
        with m.locked() as (value, _):
            record = value.get(KEY)
            M.require(record is not None and record['state'] == state, 'Recovery state not admitted')
            self.clock(record, boot)
            if forward:
                M.require(not record['forward_closed'] and value[M.KEY]['state'] in ('ADMITTED', 'EFFECT_PENDING') and
                          m.wall() * 1000 < value[M.KEY]['scope']['expires_at'],
                          'Forward cancellation/expiry is irreversible')
            self.transition(record, next_state, evidence)
            m.save(value)  # durable intent precedes the admitted commit/call
            yield copy.deepcopy(record)
            M.poll()

    def close_forward(self, evidence):
        m = self.maintenance
        with m.locked() as (value, _):
            record = value[KEY]
            self.transition(record, 'FORWARD_CLOSED', evidence)
            forward = value[M.KEY]
            if forward['state'] in ('ADMITTED', 'EFFECT_PENDING'):
                m.transition(forward, 'CANCELLED' if forward['state'] == 'ADMITTED' else 'CANCELLATION_REQUESTED')
            m.save(value)
            return copy.deepcopy(record)

    def withdraw(self):
        m = self.maintenance
        with m.locked() as (value, _):
            if KEY not in value:
                return {'state': 'NOT_RECORDED', 'authority': False}
            record = value[KEY]
            if record['state'] not in TERMINAL:
                self.transition(record, 'WITHDRAWN', {'remaining_cleanup': 'WITHDRAWN'})
                m.save(value)
            return {'state': record['state'], 'authority': False,
                    'service_may_remain_held': True}

    def status(self):
        with self.maintenance.locked() as (value, _):
            if KEY not in value:
                return {'state': 'NOT_RECORDED', 'authority': False}
            record = value[KEY]
            return {'state': record['state'], 'authority': False,
                    'forward_closed': record['forward_closed'],
                    'cleanup_expires_at': record['scope']['cleanup_expires_at'],
                    'service_readiness': 'STORED_COMPLETION_REQUIRES_CURRENT_VERIFICATION' if record['state'].startswith('RECOVERED_') else 'REQUIRES_FRESH_INDEPENDENT_VERIFICATION',
                    'last_observation': copy.deepcopy(record['observations'][-1]) if record['observations'] else None,
                    'intents': copy.deepcopy(record['intents'])}

    def current(self, *, boot, states, forward=False):
        m = self.maintenance
        with m.locked() as (value, _):
            record = value.get(KEY)
            M.require(record is not None and record['receipt'] is not None and
                      record['state'] in states, 'Current armed recovery obligation required')
            self.clock(record, boot)
            if forward:
                M.require(not record['forward_closed'] and value[M.KEY]['state'] in ('ADMITTED', 'EFFECT_PENDING') and
                          m.wall() * 1000 < value[M.KEY]['scope']['expires_at'],
                          'Forward cancellation/expiry is irreversible')
            return copy.deepcopy(record)

    def reserve_native(self, kind, intent, *, boot, state, next_state, evidence, forward=False):
        """Bind the existing lifecycle sequence before launching its consumer.

        This never writes a native control intent itself. The old native
        consumer owns that write. If its handoff becomes uncertain, only its
        exact sequence can be reconciled; absence never authorizes another call.
        """
        M.require(kind in ('stop', 'predecessor_start', 'successor_start'), 'Recovery native kind invalid')
        fields(intent, {'sequence', 'operation', 'label', 'config_sha256', 'revision'})
        M.require(type(intent['sequence']) is int and intent['sequence'] > 0 and
                  type(intent['revision']) is int and intent['revision'] >= 0 and
                  intent['operation'] == ('bootout' if kind == 'stop' else 'bootstrap'),
                  'Recovery native intent invalid')
        m = self.maintenance
        with m.locked() as (value, _):
            record = value[KEY]
            self.clock(record, boot)
            M.require(record['receipt'] is not None and record['state'] == state and
                      kind not in record['intents'], 'Recovery native attempt already reserved or not admitted')
            if kind.endswith('_start'):
                M.require(not ({'predecessor_start', 'successor_start'} & set(record['intents'])),
                          'One recovery branch/start only')
            if forward:
                M.require(not record['forward_closed'] and value[M.KEY]['state'] in ('ADMITTED', 'EFFECT_PENDING') and
                          m.wall() * 1000 < value[M.KEY]['scope']['expires_at'], 'Forward authority closed')
            record['intents'][kind] = copy.deepcopy(intent)
            self.transition(record, next_state, evidence)
            m.save(value)
            return copy.deepcopy(record)

    def complete_observation(self, proof, *, boot):
        """Record exact late readiness without reviving any effect admission."""
        require(proof.get('schema')==2,'Complete versioned terminal observation required')
        require(proof['kind']=='VERIFIED_TERMINAL' and proof['effects']==0,
                'Evidence-only terminal proof required')
        kind=proof['start_kind'];ready=proof['readiness']
        require(kind in ('predecessor_start','successor_start') and
                ready.get('kind')=='FRESH_RECOVERY_INSTANCE' and ready.get('writer_owned') is True and
                ready.get('dependency_success') is True and ready.get('authority') is False and
                ready['target']['boot_identity']==boot, 'Fresh owned terminal readiness required')
        with self.maintenance.locked() as (value,objects):
            record=value[KEY]
            config=strict_json(reference(proof['config'],objects={proof['config']['path']:proof['config_object']}))
            common_locked(self.maintenance.tree,value,self.maintenance,objects,config)
            verify_terminal_proof(self.maintenance.tree,record,proof,config)
            require(record['receipt'] and proof['original_receipt']==record['receipt']['sha256'] and
                    record['scope']['boot']==boot and record['intents'].get(kind)==proof['intent'],
                    'Terminal observation differs from original receipt/boot/start')
            pending='PREDECESSOR_START_PENDING' if kind=='predecessor_start' else 'SUCCESSOR_START_PENDING'
            terminal='RECOVERED_PREDECESSOR' if kind=='predecessor_start' else 'RECOVERED_SUCCESSOR'
            require(any(e['state']==pending for e in record['history']) and
                    record['state'] in (pending,'HELD','WITHDRAWN',terminal),
                    'No original pending start to observe')
            require(ready['target']['revision']==proof['intent']['revision'] and
                    ready['target']['domain']=={'domain_id':record['scope']['domain_id'],
                                               'generation':record['scope']['generation']},
                    'Terminal target generation differs')
            existing=[e['proof'] for e in record['observations'] if e['proof'].get('kind')=='VERIFIED_TERMINAL']
            if existing:
                require(existing[-1]==proof,'Terminal response-loss reconstruction changed proof')
                return {'state':terminal,'authority':False,'effects':0,'helper_cleanup':'COLLECTED','reconstructed':True}
            require(len(record['observations'])<32, 'Recovery observation limit')
            record['observations'].append({'wall':self.maintenance.wall(),'mono':self.maintenance.clock(),
                                          'proof':copy.deepcopy(proof),'authority':False})
            if record['state']!=terminal:self.transition(record,terminal,proof)
            self.maintenance.save(value)
            return {'state':terminal,'authority':False,'effects':0,
                    'helper_cleanup':'COLLECTED'}

    def evidence(self):
        """Owned receipt/history verification without interpreting it as permission.

        This deliberately omits clock/state admission. Existing boot, deadlines,
        intents and history remain unchanged; only observe may append evidence.
        """
        with self.maintenance.locked() as (value, _):
            return copy.deepcopy(value.get(KEY))

    def observe(self, proof):
        """Append evidence only. Caller-visible completion still needs verification."""
        m = self.maintenance
        with m.locked() as (value, _):
            record = value[KEY]
            M.require(len(record['observations']) < 32, 'Recovery observation limit')
            record['observations'].append({'wall': m.wall(), 'mono': m.clock(),
                                           'proof': copy.deepcopy(proof), 'authority': False})
            m.save(value)
            return copy.deepcopy(record['observations'][-1])


def bound_annex(record):
    """Fresh immutable locator, bound by the original recovery receipt."""
    validate(record)
    locator=record['scope'].get('runtime_binding')
    require(locator is not None, 'Historical recovery lacks reviewed runtime binding')
    annex=shape(strict_json(reference(locator['annex'],objects={locator['annex']['path']:locator['annex_object']})))
    require(digest(annex)==record['scope']['annex_sha256'] and
            annex['operation_id']==record['scope']['operation_id'], 'Recovery annex scope changed')
    return annex


def bound_maintenance(tree, value):
    record=validate(value[KEY]);annex=bound_annex(record)
    predecessor=strict_json(reference(annex['predecessor'],objects=annex['objects']))
    require(predecessor['root']==str(tree.root) and
            digest(predecessor)==record['scope']['predecessor_sha256'], 'Recovery predecessor role changed')
    return M.Journal(predecessor)


def common_locked(tree,value,maintenance,objects,config):
    """One fresh common contract under the original, already held fault lock.

    No transport or extra flock. Return values are local observation inputs;
    callers repeat this whole contract after each external wait.
    """
    from . import fs_identity as F
    record=verify_record(value,maintenance,objects);annex=bound_annex(record)
    require(record['receipt'] is not None and digest(annex['successor'])==record['scope']['successor_sha256'] and
            digest(annex['executor'])==record['scope']['executor_sha256'], 'Recovery receipt/source tuple changed')
    require(config['root']==str(tree.root) and config['domain_id']==record['scope']['domain_id'] and
            config['generation']==record['scope']['generation'], 'Recovery current domain changed')
    path=Path(config['config_path'])
    require(strict_json(OwnedTree(path.parent).read(path.name))==config, 'Recovery current config changed')
    for source in annex['source_binding']['sources']:reference(source,objects=annex['objects'])
    predecessor=strict_json(reference(annex['predecessor'],objects=annex['objects']))
    require(predecessor==maintenance.config and digest(predecessor)==record['scope']['predecessor_sha256'] and
            predecessor['source_sha256']==annex['source_binding']['predecessor_source'], 'Original recovery source role changed')
    if config==predecessor:kind='predecessor_start'
    else:
        installed=config.get('installation',{})
        require(config['source_sha256']==annex['successor']['source_sha256'] and
                installed.get('wheel_sha256')==annex['successor']['wheel']['sha256'] and
                installed.get('release_manifest')==annex['successor']['manifest'] and
                str(Path(installed.get('interpreter','')).parent.parent)==annex['successor']['venv'],
                'Recovery successor tuple changed')
        kind='successor_start'
    intent=record['intents'].get(kind)
    require(intent is not None and intent['config_sha256']==digest(config) and
            intent['revision']==config['revision'] and intent['operation']=='bootstrap',
            'Exact originally reserved recovery start required')
    if kind=='successor_start':
        require(any(e['state']=='COMMITTED' for e in record['history']) and
                'evolution' in record['intents'], 'No committed successor recovery branch')
    else:require(not any(e['state']=='COMMITTED' for e in record['history']), 'Predecessor would downgrade committed recovery')
    prefix='control/'+str(intent['sequence']).zfill(8)
    native=strict_json(tree.read(prefix+'-intent.json'))
    require(all(native.get(k)==v for k,v in intent.items()), 'Original recovery native start changed')
    require(F.persistent(tree.root)==objects['root'] and F.persistent(tree.path('fault-control.lock'))==objects['lock'],
            'Recovery control object changed')
    return record,annex,kind,intent


def routing_argv(domain,args):
    """Closed grammar for one real routing traversal, never generic read access."""
    require(type(args) is list and all(type(x) is str for x in args), 'Exact routing argv required')
    dep=domain.deployment
    allowed=[['squad','get',dep.binding('squad')],['squad','member','list',dep.binding('squad')]]
    allowed.extend(['agent','get',dep.binding(role)] for role in ('lead','architect','builder','reviewer'))
    for row in domain.store.db.execute('SELECT project_id FROM projects ORDER BY key').fetchall():
        allowed.append(['project','resource','list',row['project_id']])
    require(args in allowed, 'Operation is not the exact admitted routing dependency read')


def runtime_identity(domain):
    from . import lifecycle as L, platform_service as P, fs_identity as F
    # Identity is not an authority check. The caller follows these external
    # process/boot reads with the full original locked source/history contract.
    require(not domain.closed and not domain.read_only and domain.fd is not None and
            [os.fstat(domain.fd).st_dev,os.fstat(domain.fd).st_ino]==domain.lock_identity and
            F.runtime(domain.tree.path('runner.lock'))==domain.lock_identity,
            'Recovery identity needs the actual admitted writer descriptor')
    observed=getattr(domain,'recovery_instance',None)
    require(callable(observed), 'Current admitted Runner identity required')
    target=observed()
    require(target['pid']==os.getpid() and target['process_identity']==L.process_identity(os.getpid()) and
            target['boot_identity']==P.boot_identity(), 'Current Runner process/boot changed')
    return target


def dependency_locked(domain,value,maintenance,objects,target):
    from . import evolution as E, fs_identity as F
    from .fault_control import Journal as FaultJournal
    config=domain.admission.config
    require(F.persistent(Path(config['config_path']))==getattr(domain,'recovery_config_object',None),
            'Recovery Runner configuration object replaced')
    record,annex,kind,intent=common_locked(domain.tree,value,maintenance,objects,config)
    pending='PREDECESSOR_START_PENDING' if kind=='predecessor_start' else 'SUCCESSOR_START_PENDING'
    require(record['state'] in (pending,'HELD','WITHDRAWN') and
            any(e['state']==pending for e in record['history']), 'Recovery is not observing an originally pending start')
    require(target['domain']=={'domain_id':config['domain_id'],'generation':config['generation']} and
            target['revision']==config['revision'] and target['source_sha256']==config['source_sha256'] and
            target['boot_identity']==record['scope']['boot'], 'Recovery running target differs')
    FaultJournal(domain.tree).check_faults(value,target)
    require(not domain.stopping and not getattr(domain,'control_held',lambda:False)(), 'Recovery read interrupted by control')
    require(domain.fd is not None and not domain.read_only and
            [os.fstat(domain.fd).st_dev,os.fstat(domain.fd).st_ino]==domain.lock_identity,
            'Recovery needs actual current writer descriptor')
    domain.check();E.chain(domain.tree.root,config,domain.store.db)
    require(not domain.store.db.execute("SELECT 1 FROM effects WHERE disposition!='COMMITTED' LIMIT 1").fetchone(),
            'Recovery dependency observation has unresolved provider effect')
    # The producer's initial observation can precede a status publication. Its
    # actual opened writer plus admitted source and reserved native start bind
    # it; a stale status file is never used to manufacture readiness.
    return digest(value),digest(config),target


def dependency_read_check(domain,args):
    from .fault_control import Journal as FaultJournal
    routing_argv(domain,args)
    observation=ordinary_observation(domain.tree,domain)
    with FaultJournal(domain.tree).checked() as (value,verified):
        if KEY not in value:
            FaultJournal(domain.tree).check_faults(value,domain.recovery_instance());return None
        require(observation is not None,'Recovery appeared after identity observation')
        target=observation['target']
        if value[KEY]['state'].startswith('RECOVERED_'):
            ordinary_locked(domain.tree,value,*verified,domain=domain,observation=observation)
            return None
        result=dependency_locked(domain,value,*verified,target)
    # No external process wait after the final locked validation. The running
    # caller cannot replace its own process; recheck its exact live session/FD.
    require(domain.recovery_instance()==target and target['pid']==os.getpid() and
            not domain.closed and not domain.read_only and domain.fd is not None and
            [os.fstat(domain.fd).st_dev,os.fstat(domain.fd).st_ino]==domain.lock_identity,
            'Recovery read target changed after validation')
    return result


def pending_runtime(domain):
    """Fresh scheduling decision only, never a saved effect permission."""
    from .fault_control import Journal as FaultJournal
    observation=ordinary_observation(domain.tree,domain)
    with FaultJournal(domain.tree).checked() as (value,verified):
        if KEY not in value:return False
        if value[KEY]['state'].startswith('RECOVERED_'):
            ordinary_locked(domain.tree,value,*verified,domain=domain,observation=observation)
            return False
        # Pending records always exclude CORE. The dependency entry separately
        # establishes exact running start/receipt/ownership eligibility.
        return True


def obligation_snapshot(path):
    """One bounded read from the actual opened object and exact namespace.

    Directory inventories use the owned ancestor descriptors, not repeated
    absolute pathname opens. Nothing is retained across a poll, callback or
    transport. The descriptor and every namespace edge close before return.
    """
    from . import fs_identity as F
    from .local import MAX_BYTES
    import stat
    path=Path(path)
    require(path.is_absolute() and '..' not in path.parts and '\\' not in str(path) and ':' not in str(path),
            'Canonical absolute POSIX path required')
    # Exact immutable old consumer lacks the relative-name API. Its original
    # stricter OwnedTree path checks remain; this branch changes no source role.
    opening=(F.opened(path,exact_names=True) if getattr(F,'EXACT_OPEN_NAMES',False) else
             F.opened(OwnedTree(path.parent).path(path.name)))
    with opening as fd:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size<=MAX_BYTES,'Private ordinary bounded file required')
        identity=F.persistent_fd(fd,path)
        chunks=[];size=0
        while size<=MAX_BYTES:
            chunk=os.read(fd,min(65536,MAX_BYTES+1-size))
            if not chunk:break
            chunks.append(chunk);size+=len(chunk)
        raw=b''.join(chunks)
        require(len(raw)<=MAX_BYTES,'File grew beyond limit')
        after=os.fstat(fd)
        require(len(raw)==after.st_size and (before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                (after.st_size,after.st_mtime_ns,after.st_ctime_ns) and
                F.persistent_fd(fd,path)==identity,'Obligation object changed during read')
        result={'path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'object':identity}
    return result,raw


def file_obligation(path):
    return obligation_snapshot(path)[0]


def obligation_bytes(ref):
    fields(ref,{'path','sha256','object'})
    return reference({'path':ref['path'],'sha256':ref['sha256']},objects={ref['path']:ref['object']})


def collected_resources(receipt):
    require(receipt.get('state')=='COLLECTED' and receipt.get('reaped') is True and
            receipt.get('group_absent') is True and type(receipt.get('exit')) is int and
            receipt.get('streams_closed')=={'stdout':True,'stderr':True} and
            (receipt.get('selector_created') is False or receipt.get('selector_closed') is True),
            'Original process resources remain pending')


def terminal_command_snapshot(folder,expected_directory):
    """One finite, read-only segment for the five exact command obligations.

    No poll, callback, wait, write or external action occurs while values are
    combined. All file handles remain owned until every opened object and
    directory entry is rechecked; all close before the caller next polls.
    """
    from . import fs_identity as F
    from .local import MAX_BYTES
    import stat,unicodedata
    names=('command-intent.json','receipt.json','stdout','stderr','command-result.json')
    refs={};raws={};held=[];primary=None
    with F.opened(folder,exact_names=True) as directory:
        identity=F.persistent_fd(directory,folder)
        require(identity==expected_directory,'Terminal command directory replaced')
        def check_names():
            entries=os.listdir(directory)
            for name in names:
                key=unicodedata.normalize('NFC',name).casefold()
                require(not any(unicodedata.normalize('NFC',n).casefold()==key and n!=name for n in entries),
                        'Case/Unicode path alias')
        try:
            check_names()
            for name in names:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
                held.append((name,fd,None));before=os.fstat(fd);held[-1]=(name,fd,before)
                require(stat.S_ISREG(before.st_mode) and not F.unsafe(before) and before.st_size<=MAX_BYTES,
                        'Private ordinary bounded file required')
                path=folder/name;obj=F.persistent_fd(fd,path);chunks=[];size=0
                while size<=MAX_BYTES:
                    chunk=os.read(fd,min(65536,MAX_BYTES+1-size))
                    if not chunk:break
                    chunks.append(chunk);size+=len(chunk)
                raw=b''.join(chunks)
                require(len(raw)<=MAX_BYTES,'File grew beyond limit')
                refs[name]={'path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'object':obj};raws[name]=raw
            check_names()
            for name,fd,before in held:
                after=os.fstat(fd);named=os.stat(name,dir_fd=directory,follow_symlinks=False)
                require(not F.unsafe(after) and stat.S_ISREG(named.st_mode) and
                        (named.st_dev,named.st_ino)==(before.st_dev,before.st_ino) and
                        len(raws[name])==after.st_size and
                        (before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns) and
                        F.persistent_fd(fd,folder/name)==refs[name]['object'],'Terminal command object changed during read')
            require(F.persistent_fd(directory,folder)==identity,'Terminal command directory replaced')
        except BaseException as error:primary=error;raise
        finally:
            secondary=None
            for name,fd,before in reversed(held):
                try:os.close(fd)
                except BaseException as error:
                    if secondary is None:secondary=error
                    else:secondary.add_note('TERMINAL_SECONDARY_CLOSE '+repr(error))
            if secondary is not None:
                if primary is not None:primary.add_note('TERMINAL_CLOSE '+repr(secondary))
                else:raise secondary
    return identity,refs,raws


def terminal_commands(annex,record):
    """Authenticate the whole registered command namespace and original exits."""
    from . import fs_identity as F
    work=OwnedTree(Path(annex['executor']['ready']).parent);base=work.path('commands')
    registrations={}
    for event in record['observations']:
        p=event['proof']
        if p.get('kind')=='CHILD_INTENT_REGISTERED':
            require(p['name'] not in registrations,'Duplicate child registration')
            registrations[p['name']]=p
    folders=sorted(base.iterdir());require(len(folders)<=64,'Terminal command bound')
    require({p.name for p in folders}==set(registrations),'Terminal command registration/namespace differs')
    result={}
    for folder in folders:
        poll();require(folder.is_dir() and not folder.is_symlink(),'Terminal command alias')
        registration=registrations[folder.name]
        if getattr(F,'EXACT_OPEN_NAMES',False):
            directory,refs,raws=terminal_command_snapshot(folder,registration['directory'])
        else:
            # Exact immutable predecessor consumer keeps its original checks.
            tree=OwnedTree(folder);directory=F.persistent(folder)
            require(directory==registration['directory'],'Terminal command directory replaced')
            refs={n:file_obligation(tree.path(n)) for n in ('command-intent.json','receipt.json','stdout','stderr','command-result.json')}
            raws={n:obligation_bytes(refs[n]) for n in ('receipt.json','stdout','stderr','command-result.json')}
        require(refs['command-intent.json']['path']==registration['path'] and
                refs['command-intent.json']['sha256']==registration['sha256'] and
                refs['command-intent.json']['object']==registration['object'],'Original command identity changed')
        receipt=strict_json(raws['receipt.json']);collected_resources(receipt)
        out=raws['stdout'];err=raws['stderr']
        require(hashlib.sha256(out).hexdigest()==receipt['stdout_sha256'] and
                hashlib.sha256(err).hexdigest()==receipt['stderr_sha256'],'Command output changed')
        saved=strict_json(raws['command-result.json'])
        if receipt.get('ok') is True and receipt['exit']==0 and receipt.get('primary') is None and receipt.get('secondary')==[]:
            from .installation import native_diagnostics
            native_diagnostics(err,success=True,required=False)
            require(saved=={'receipt':receipt,'result':strict_json(out),'authority':False},'Durable command return changed')
            if annex['schema']==3 and (folder.name in ('old-eligibility','old-start','old-readiness') or
                                      folder.name.startswith('old-readiness-observation-')):
                from .predecessor_read import annex_descriptor
                selected=annex_descriptor(annex);value=saved['result']
                identities=value.get('read_identities',{})
                require(value.get('source_sha256')==selected['consumer']['source_sha256'] and
                        value.get('predecessor')==annex['predecessor'] and
                        identities.get('descriptor_sha256')==digest(selected) and
                        identities.get('consumer_installation_sha256')==selected['consumer']['installation_sha256'] and
                        identities.get('target_installation_sha256')==selected['target']['installation_sha256'],
                        'Collected compatibility read provenance changed')
        else:
            resolutions=[e['proof'] for e in record['observations'] if e['proof'].get('kind')=='OBLIGATION_RESOLUTION' and e['proof'].get('name')==folder.name]
            require(len(resolutions)==1,'Failed command requires specific independent obligation resolution')
            resolution=resolutions[0]
            require(resolution['receipt']==refs['receipt.json'] and resolution['intent']==refs['command-intent.json'] and
                    resolution.get('effects')==0 and resolution.get('authority') is False,'Resolution does not bind failed command')
            native=strict_json(obligation_bytes(resolution['native_result']))
            require(native.get('confirmed') is True and native.get('operation')=='bootstrap' and
                    native['sequence']==record['intents'][resolution['start_kind']]['sequence'],
                    'Resolution has no exact confirmed original native result')
            require(saved.get('failed_original')==receipt and saved.get('resolution_sha256')==digest(resolution),
                    'Failed original receipt must remain distinguishable')
        result[folder.name]={'directory':directory,'files':refs}
        poll()
    return result


def verify_helper_execution(helper,annex,proof):
    """A nonzero worker stays failed even when separate compensation is proved."""
    require(type(helper.get('exit')) is int,'Original helper exit is required')
    if helper['exit']==0:return
    require(helper.get('execution_outcome')=='FAILED' and helper.get('execution') is not None,
            'Original failed helper lacks a specific execution disposition')
    outcome=strict_json(obligation_bytes(helper['execution']))
    fields(outcome,{'schema','kind','operation_id','executor_sha256','ready','primary','notes',
                    'compensation_error','helper_close_error','disposition','authority'})
    require(outcome['schema']==1 and outcome['kind']=='FAILED_WORKER_DISPOSITION' and
            outcome['operation_id']==annex['operation_id'] and outcome['executor_sha256']==digest(annex['executor']) and
            outcome['ready']==helper['ready'] and outcome['authority'] is False and
            outcome['compensation_error'] is None and outcome['helper_close_error'] is None and
            isinstance(outcome['primary'],dict) and set(outcome['primary'])=={'type','message'} and
            all(isinstance(v,str) and v for v in outcome['primary'].values()),
            'Failed helper disposition/cleanup differs')
    result=outcome['disposition']
    require(isinstance(result,dict) and result.get('authority') is False and
            result.get('state')==('PREDECESSOR_START_PENDING' if proof['start_kind']=='predecessor_start' else 'SUCCESSOR_START_PENDING'),
            'Failed helper has no completed separate recovery observation')
    observed=result.get('fresh_readiness',{})
    require(observed.get('kind')=='FRESH_RECOVERY_INSTANCE' and observed.get('target')==proof['readiness']['target'] and
            observed.get('writer_owned') is True and observed.get('dependency_success') is True and
            observed.get('authority') is False,'Failed helper recovery identity is not the fresh terminal target')


def verify_terminal_proof(tree,record,proof,config,*,control_values=None):
    from . import fs_identity as F
    fields(proof,{'schema','kind','annex','config','config_object','original_receipt','start_kind',
        'intent','readiness','effects','helper_absent','helper_collection','commands','native_inventory'})
    require(type(proof['schema']) is int and proof['schema']==2 and proof['kind']=='VERIFIED_TERMINAL' and
            proof['effects']==0 and proof['helper_absent'] is True,'Complete versioned terminal proof required')
    if record['state'].startswith('RECOVERED_'):
        terminal=[e for e in record['history'] if e['state'].startswith('RECOVERED_')]
        require(len(terminal)==1 and terminal[0]['evidence_sha256']==digest(proof),
                'Stored terminal proof differs from original committed transition')
    annex=bound_annex(record)
    require(proof['annex']==record['scope']['runtime_binding']['annex'] and
            proof['original_receipt']==record['receipt']['sha256'] and
            proof['intent']==record['intents'].get(proof['start_kind']) and
            proof['config']['sha256']==digest(config),'Terminal receipt/start/config differs')
    ready=proof['readiness'];target=ready['target']
    require(ready.get('kind')=='FRESH_RECOVERY_INSTANCE' and ready.get('writer_owned') is True and
            ready.get('dependency_success') is True and ready.get('authority') is False and
            target['boot_identity']==record['scope']['boot'] and
            target['domain']=={'domain_id':config['domain_id'],'generation':config['generation']} and
            target['revision']==config['revision'] and target['source_sha256']==config['source_sha256'],
            'Terminal fresh readiness binding differs')
    require(terminal_commands(annex,record)==proof['commands'],'Terminal command evidence changed')
    helper=strict_json(obligation_bytes(proof['helper_collection']))
    ready_path=Path(annex['executor']['ready']);original=strict_json(OwnedTree(ready_path.parent).read(ready_path.name))
    require(helper.get('schema')==1 and helper.get('kind')=='OWNED_HELPER_COLLECTION' and
            helper.get('operation_id')==annex['operation_id'] and helper.get('executor_sha256')==digest(annex['executor']) and
            helper.get('ready')==file_obligation(ready_path) and helper.get('pid')==original['pid'] and
            helper.get('process_identity')==original['process_identity'] and helper.get('boot')==record['scope']['boot'] and
            helper.get('job_absent') is True and helper.get('helper_lock_released') is True,
            'Helper collection does not identify original owned helper')
    collected_resources(helper)
    require(helper.get('primary') is None and helper.get('secondary')==[] and
            helper.get('output_complete') is True,'Helper resource/reporting obligation remains unresolved')
    verify_helper_execution(helper,annex,proof)
    launch=strict_json(obligation_bytes(helper['launch_ownership']))
    require(launch.get('pid')==helper['pid'] and launch.get('pgid')==helper['pid'] and
            launch.get('start_new_session') is True, 'Helper group was not established by its original supervisor')
    with F.opened(Path(annex['executor']['lock'])) as fd:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as error:raise Rejected('Recovery helper still owns its lock') from error
        finally:fcntl.flock(fd,fcntl.LOCK_UN)
    inventory=command_inventory(tree,control_values=control_values)
    require(all(inventory.get(k)==v for k,v in proof['native_inventory'].items()),'Terminal native history changed')
    start_prefix='control/'+str(proof['intent']['sequence']).zfill(8)
    start_result=strict_json(tree.read(start_prefix+'-result.json'))
    require(start_result.get('confirmed') is True and start_result.get('operation')=='bootstrap' and
            start_result.get('sequence')==proof['intent']['sequence'], 'Original native start remains unresolved')
    require(str(start_result['status'].get('pid'))==str(target['pid']), 'Terminal native start PID differs')
    if tree.path(start_prefix+'-completion-required.json').exists():native_runner_lineage(tree,proof['intent'],target,config)
    require(helper['stdout_sha256']==hashlib.sha256(OwnedTree(ready_path.parent).read('helper-stdout')).hexdigest() and
            helper['stderr_sha256']==hashlib.sha256(OwnedTree(ready_path.parent).read('helper-stderr')).hexdigest(),
            'Original helper collected output changed')
    if proof['start_kind']=='successor_start':
        require('collect-maintenance' in proof['commands'] and 'evolution' in record['intents'],
                'Committed successor lacks preserving collection')
        evo=record['intents']['evolution']
        require(digest(config)==evo['config_sha256'] and
                digest(strict_json(OwnedTree(Path(config['evolution_plan']).parent).read(Path(config['evolution_plan']).name)))==evo['plan_sha256'],
                'Terminal plan/review/admission changed')
    return inventory


def native_runner_lineage(tree,intent,target,config):
    require(target is not None and target['domain']=={'domain_id':config['domain_id'],'generation':config['generation']} and
            target['revision']==config['revision'] and target['source_sha256']==config['source_sha256'],
            'Resumed Runner current source/generation differs')
    prefix='control/'+str(intent['sequence']).zfill(8)
    start=strict_json(tree.read(prefix+'-start-observation.json'))
    require((start['status']['pid'],start['process'])==(target['pid'],target['process_identity']),
            'Resumed Runner differs from confirmed native incarnation')
    if tree.path(prefix+'-runner-observation.json').exists():
        require(strict_json(tree.read(prefix+'-runner-observation.json'))==target,'Saved resumed instance changed')
    elif start.get('runner') is not None:
        require(start['runner']==target,'Original resumed instance changed')
    pending_path=prefix+'-completion-required.json'
    if start.get('identity_pending') or tree.path(pending_path).exists():
        pending=strict_json(tree.read(pending_path))
        require(pending.get('identity_pending') is True and pending.get('runner') is None and
                pending['status']==start['status'] and pending['process']==start['process'],
                'Resumed incomplete publication pin changed')
        require(tree.path(prefix+'-runner-observation.json').exists(),
                'Observed incomplete publication requires complete matching Runner')
    # A null first publication does not invent an instance. The caller supplies
    # its actual owned FD/session or a freshly checked complete status below.


def verify_ordinary_lineage(tree,record,proof,config,*,domain=None,observation=None,submission_key=None,inventory=None,control_values=None):
    """Exact append-only native lineage, with an actual writer for mutations."""
    from . import lifecycle as L,platform_service as P,evolution as E
    require(observation is not None and observation['boot']==record['scope']['boot'],'Terminal boot changed; no old process authority')
    baseline=proof['native_inventory']
    if inventory is None:inventory=command_inventory(tree)
    extras=set(inventory)-set(baseline)
    require(all(n.startswith(('control/','submissions/')) for n in extras),'Unaccounted post-recovery command')
    original=proof['intent']['sequence'];sequence=original;last=None;last_result=None;controls={}
    paths=sorted(tree.path('control').glob('*-intent.json'))
    if control_values is not None:
        # Values come only from the just-closed complete inventory, with no
        # intervening poll/guard/transport/lock release. Parse every historical
        # intent as before; never omit history by filename or use partial maps.
        require(set(control_values)=={str(p.relative_to(tree.root)) for p in paths},
                'Complete current control intent snapshot required')
    for path in paths:
        relative=str(path.relative_to(tree.root))
        if control_values is None:raw=tree.read(relative)
        else:
            raw=control_values[relative]
            require(hashlib.sha256(raw).hexdigest()==inventory[relative],'Control intent snapshot digest changed')
        intent=strict_json(raw)
        if intent['sequence']<=original:continue
        sequence+=1
        require(intent['sequence']==sequence and intent.get('recovery_origin')==digest(proof) and
                intent['operation'] in ('bootout','bootstrap') and intent['config_sha256']==digest(config) and
                intent['revision']==config['revision'],'Unbound intervening native control')
        prefix='control/'+str(sequence).zfill(8)
        result=strict_json(tree.read(prefix+'-result.json'))
        require(result.get('confirmed') is True and result['sequence']==sequence and
                result['operation']==intent['operation'],'Intervening native outcome remains pending')
        controls[sequence]=(intent,result);last,last_result=intent,result
    if control_values is not None:control_values.clear()
    control_values=None
    for rel in extras:
        parts=rel.split('/')
        if parts[0]=='control':
            require(len(parts)==2 and any(parts[1]==str(seq).zfill(8)+suffix for seq in controls for suffix in
                ('-intent.json','-effect.json','-result.json','-failure.json','-start-observation.json','-runner-observation.json','-completion-required.json')),
                'Unknown ordinary native-control obligation')
        else:
            require(len(parts)>=3,'Malformed ordinary submission namespace')
            canonical_uuid(parts[1])
            require(tree.path('submissions/'+parts[1]+'/intent.json').exists(),'Unregistered ordinary submission')
            require(parts[2] in ('intent.json','recovery-handoff.json','operation-result.json','result.json') and len(parts)==3 or
                len(parts)==4 and parts[2]=='observations' and len(parts[3])==69 and parts[3].endswith('.json'),
                'Unknown ordinary submission obligation')
    pending=[]
    for path in sorted(tree.path('submissions').glob('*/intent.json')):
        if str(path.relative_to(tree.root)) in baseline:continue
        intent=strict_json(tree.read(str(path.relative_to(tree.root))))
        require(intent.get('recovery_origin')==digest(proof) and intent.get('config_sha256')==digest(config),
                'Post-terminal submission binding changed')
        if not tree.path(str(path.parent.relative_to(tree.root))+'/result.json').exists():pending.append(path.parent.name)
    if domain is None:
        require(not pending or pending==[submission_key],'A different ordinary submission remains pending')
        from . import fs_identity as F
        require(observation.get('lock_identity')==F.runtime(tree.path('runner.lock')),'Terminal observed writer changed')
        if last is not None and last['operation']=='bootout':
            require(observation.get('mode')=='STOPPED' and
                    strict_json(obligation_bytes(observation['control_result']))==last_result,
                    'Stopped ordinary handoff changed')
        else:
            require(observation.get('mode')=='SERVICE','Ordinary service identity remains unproved')
            if last is None:require(observation['target']==proof['readiness']['target'],'Original recovered instance changed')
            else:native_runner_lineage(tree,last,observation['target'],config)
        E.chain(tree.root,config)
        return
    domain.require_writer();E.chain(tree.root,config,domain.store.db)
    target=observation['target']
    require(target==domain.recovery_instance() and target['pid']==os.getpid(),'Ordinary writer changed after external observation')
    require(target['boot_identity']==record['scope']['boot'],'Ordinary writer boot changed')
    for path in sorted(tree.path('submissions').glob('*/intent.json')):
        relative=str(path.relative_to(tree.root))
        if relative in baseline:continue
        intent=strict_json(tree.read(relative));key=path.parent.name;prefix='submissions/'+key
        require(intent.get('operation_id')==key and intent.get('config_sha256')==digest(config) and
                intent.get('recovery_origin')==digest(proof),'Post-terminal submission identity changed')
        if tree.path(prefix+'/result.json').exists():
            result=strict_json(tree.read(prefix+'/result.json'));raw=tree.read(prefix+'/operation-result.json');operation=strict_json(raw)
            if operation.get('operation') in ('capture', 'execute', 'inspect'):
                from .native import validate_operation
                command = strict_json(domain.store.read_blob(intent['input_sha256']))
                validate_operation(command)
                require(command['operation_id'] == key and command['operation'] == operation['operation'],
                        'Recovered observation input differs')
                _, _, hashes = L.verified_observation_history(tree, domain.store.db, key, intent, command,
                                                            config['revision'], digest(proof))
                for sha in set(hashes):
                    domain.store.read_blob(sha)
            else:
                require(result['operation_id']==key and result['operation_result_sha256']==hashlib.sha256(raw).hexdigest() and
                        result['result']==operation,'Ordinary submission durable result changed')
            rows=domain.store.db.execute("SELECT data FROM events WHERE kind='NATIVE_COMMAND' AND key=?",(key,)).fetchall()
            require(len(rows)==1 and strict_json(rows[0]['data'].encode())=={'input_sha256':intent['input_sha256'],'operation':operation['operation']},
                    'Ordinary submission has no exact native command history')
            result_rows=domain.store.db.execute("SELECT data FROM events WHERE kind='NATIVE_RESULT' AND key=?",(key,)).fetchall()
            require(any(strict_json(row['data'].encode())=={'sha256':hashlib.sha256(raw).hexdigest()} for row in result_rows),
                    'Ordinary submission native return association changed')
            if intent['was_running']:
                require(result['resumed'] is True and any(i.get('submission_id')==key and i['operation']=='bootstrap' for i,r in controls.values()),
                        'Ordinary submission resume lineage missing')
    if last is None:
        require(target==proof['readiness']['target'],'Initial ordinary writer differs from recovered instance')
        return
    if last['operation']=='bootstrap':
        require(not pending,'Ordinary submission return remains pending')
        native_runner_lineage(tree,last,target,config)
    else:
        require(last_result['status'].get('absent') is True,'Foreground predecessor service remains present')
        active=[]
        for path in sorted(tree.path('submissions').glob('*/intent.json')):
            rel=str(path.relative_to(tree.root))
            if rel in baseline:continue
            intent=strict_json(tree.read(rel))
            require(intent.get('recovery_origin')==digest(proof),'Submission lacks exact recovery lineage')
            if not tree.path(str(path.parent.relative_to(tree.root))+'/result.json').exists():
                handoff=strict_json(tree.read(str(path.parent.relative_to(tree.root))+'/recovery-handoff.json'))
                require(handoff['intent_sha256']==digest(intent) and handoff['recovery_origin']==digest(proof),
                        'Foreground intent/handoff changed')
                active.append(handoff)
        require(len(active)==1 and active[0].get('foreground')==target and
                active[0].get('stop_sequence')==last['sequence'],
                'Foreground writer lacks one exact admitted submission handoff')


def ordinary_locked(tree,value,maintenance,objects,*,domain=None,observation=None,submission_key=None):
    record=validate(value[KEY])
    require(record['state'] in ('RECOVERED_PREDECESSOR','RECOVERED_SUCCESSOR'),
            'Recovery subject retained; ordinary mutation needs reviewed terminal reconciliation')
    proofs=[e['proof'] for e in record['observations'] if e['proof'].get('kind')=='VERIFIED_TERMINAL']
    require(proofs and proofs[-1].get('schema')==2, 'Versioned complete terminal obligation proof required')
    proof=proofs[-1]
    config=strict_json(reference(proof['config'],objects={proof['config']['path']:proof['config_object']}))
    common_locked(tree,value,maintenance,objects,config)
    from . import fs_identity as F
    capture=({'values':None} if getattr(getattr(F,'_NamespaceRead',None),'CAPTURE_CONTROL_VALUES',0)==1 else None)
    inventory=verify_terminal_proof(tree,record,proof,config,control_values=capture)
    # verify_terminal_proof's tail contains only local pure checks. Consume the
    # complete raw intent comparison data before the next E.chain budget poll.
    verify_ordinary_lineage(tree,record,proof,config,domain=domain,observation=observation,submission_key=submission_key,inventory=inventory,control_values=None if capture is None else capture['values'])
    return digest(proof)


def ordinary_observation(tree,domain=None):
    """External identity reads precede the fault lock, never a saved PASS."""
    from . import platform_service as P,lifecycle as L,fs_identity as F,evolution as E
    from .fault_control import binding
    hint=strict_json(tree.read('fault-control.json')) if tree.path('fault-control.json').exists() else {}
    if KEY not in hint:return None
    if domain is not None:
        target=runtime_identity(domain)
        return {'target':target,'boot':target['boot_identity'],'mode':'OWNED_WRITER'}
    boot=P.boot_identity();record=validate(hint[KEY])
    require(boot==record['scope']['boot'],'Recovery boot changed before any process observation')
    if not record['state'].startswith('RECOVERED_'):return {'boot':boot,'target':None,'mode':'PENDING'}
    controls=sorted(tree.path('control').glob('*-intent.json'))
    require(controls,'Terminal native lineage missing')
    intent=strict_json(tree.read(str(controls[-1].relative_to(tree.root))))
    result_path=tree.path('control/'+str(intent['sequence']).zfill(8)+'-result.json')
    result=strict_json(tree.read(str(result_path.relative_to(tree.root))))
    if intent['operation']=='bootout' and result.get('confirmed') is True and result['status'].get('absent') is True:
        with E.writer_probe(tree.root):pass
        return {'boot':boot,'target':None,'mode':'STOPPED','control_result':file_obligation(result_path),
                'lock_identity':F.runtime(tree.path('runner.lock'))}
    sample=strict_json(tree.read('runner-status.json'));target=binding(sample)
    require(target['boot_identity']==boot,'Terminal sample boot changed before process observation')
    require(L.process_identity(target['pid'])==target['process_identity'],'Terminal process identity changed')
    require(sample['lock_identity']==F.runtime(tree.path('runner.lock')),'Terminal writer lock changed')
    with F.opened(tree.path('runner.lock')) as fd:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:pass
        else:
            fcntl.flock(fd,fcntl.LOCK_UN)
            raise Rejected('Terminal service does not own the writer')
    return {'boot':boot,'target':target,'mode':'SERVICE','lock_identity':sample['lock_identity']}


from .health import bounded as recovery_bounded


def check_preparation(value):
    if (M.KEY in value or M.CANCEL in value) and KEY not in value:
        raise Rejected('Maintenance preparation retained; reviewed disposition required')


@contextmanager
def ordinary_admission(tree, *, domain=None,submission_key=None):
    """Fresh fault admission held only across the dependent local boundary.

    External observations precede the lock. Call again after any untrusted wait;
    service-control/runner exclusion, when needed, must be acquired first.
    """
    from .fault_control import Journal as FaultJournal
    from .health import budget,poll
    with budget(category='ORDINARY_PUBLICATION_ADMISSION'):
        observation=ordinary_observation(tree,domain)
        poll()
        with FaultJournal(tree).checked() as (value,verified):
            FaultJournal(tree).check_faults(value,None)
            check_preparation(value)
            result=(ordinary_locked(tree,value,*verified,domain=domain,
                    observation=observation,submission_key=submission_key) if KEY in value else None)
            poll()
            yield result
            poll()


@recovery_bounded
def reject_ordinary(tree, *, domain=None,submission_key=None):
    with ordinary_admission(tree,domain=domain,submission_key=submission_key) as result:
        return result




class HeldControl:
    """Internal owned descriptors; no CLI skip-lock flag or inherited cache.

    The writer is optional while the old runner remains alive. Both exact
    descriptors are required for the evolution consumer. Release the writer
    before bootstrap and control before waiting for runner readiness.
    """
    def __init__(self, config, objects):
        from bridge.mac_local.domain import OwnedTree
        self.config = config
        self.objects = copy.deepcopy(objects)
        self.tree = OwnedTree(Path(config['root']))
        self.fds = {}
        self.identities = {}
        self.live = False

    def acquire(self, name):
        from bridge.mac_local import fs_identity as F
        M.poll()
        M.require(name not in self.fds and name in ('service-control.lock', 'runner.lock'),
                  'Invalid recovery lock acquisition')
        M.require(name != 'runner.lock' or 'service-control.lock' in self.fds,
                  'Recovery lock order must be control then writer')
        path = self.tree.path(name)
        # Never create a missing lock or accept a same-content replacement.
        expected = self.objects[str(path)]
        if name == 'runner.lock':
            M.require(expected == self.config['identity_contract']['objects'][str(path)]['persistent'],
                      'Recovery writer differs from enrolled object')
        M.require(F.persistent(path) == expected, 'Recovery lock object replaced')
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        # Retain the actual descriptor immediately, before any later operation.
        self.fds[name] = fd
        self.identities[name] = expected
        st = os.fstat(fd)
        M.require(st.st_uid == os.getuid() and st.st_nlink == 1 and not st.st_mode & 0o077,
                  'Recovery lock ownership changed')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        M.require(F.persistent_fd(fd, path) == expected and F.persistent(path) == expected,
                  'Recovery lock substituted during acquisition')
        M.poll()

    def verify(self, config, *, stopped=False):
        from bridge.mac_local import fs_identity as F
        M.poll()
        M.require(self.live and config['root'] == self.config['root'] and
                  config['domain_id'] == self.config['domain_id'] and
                  config['generation'] == self.config['generation'], 'Recovery held subject changed')
        required = {'service-control.lock', 'runner.lock'} if stopped else {'service-control.lock'}
        M.require(required <= set(self.fds), 'Required recovery exclusion absent')
        for name, fd in self.fds.items():
            path = self.tree.path(name)
            M.require(F.persistent_fd(fd, path) == self.identities[name] and
                      F.persistent(path) == self.identities[name], 'Held recovery lock replaced')
        M.require(F.matches(self.tree.root, config['genesis']['root_identity'], config['identity_contract']),
                  'Recovery root replaced')
        M.poll()

    def release_writer(self):
        self.verify(self.config)
        fd = self.fds.pop('runner.lock')
        self.identities.pop('runner.lock')
        os.close(fd)

    @contextmanager
    def stopped(self, config):
        self.verify(config, stopped=True)
        yield
        self.verify(config, stopped=True)

    def __enter__(self):
        self.live = True
        try:
            self.acquire('service-control.lock')
            return self
        except BaseException as error:
            self.__exit__(type(error), error, error.__traceback__)
            raise

    def __exit__(self, kind, primary, traceback):
        secondary = []
        for name, fd in reversed(list(self.fds.items())):
            try:
                os.close(fd)
            except BaseException as error:
                secondary.append(error)
            finally:
                self.fds.pop(name)
                self.identities.pop(name)
        self.live = False
        if secondary:
            if primary is not None:
                primary.add_note('Recovery resource-close errors: ' + repr(secondary))
                primary.recovery_close_errors = secondary
            else:
                first = secondary[0]
                first.recovery_close_errors = secondary[1:]
                raise first
        return False


# Prospective native authority consumer (no effect or receipt issuance).
import copy
import datetime as dt
import hashlib
import time
from pathlib import Path

from bridge.mac_local.admission import document_marker
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.health import CURRENT
from bridge.mac_local.local import Rejected, canonical_uuid, fields, strict_json
from bridge.mac_local.protocol.rendering import canonical_json_bytes

POLICY = 'GUI_MAINTENANCE_SEPARATE_FINITE_RECOVERY_V1'
SOURCE = 'AIEB-MAINTENANCE-RECOVERY-SOURCE-V1'
INPUT = 'AIEB-MAINTENANCE-RECOVERY-INPUT-V1'
DECISION = 'AIEB-MAINTENANCE-RECOVERY-DECISION-V1'


def require(ok, reason):
    if not ok:
        raise Rejected(reason)


def poll():
    scope = CURRENT.get()
    require(scope is not None, 'Inherited recovery budget required')
    scope.poll()


def digest(value):
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def sha(value):
    require(isinstance(value, str) and len(value) == 64 and set(value) <= set('0123456789abcdef'),
            'Recovery hash required')


def reference(ref, *, objects=None, acquisition=None, role="recovery-reference"):
    if acquisition is not None:
        from .verification_acquisition import Acquisition
        require(type(acquisition) is Acquisition,'Typed acquisition required')
    fields(ref, {'path', 'sha256'})
    sha(ref['sha256']); p = Path(ref['path'])
    require(p.is_absolute(), 'Absolute recovery input required')
    if acquisition is None:poll()
    else:acquisition.pulse()
    if acquisition is None:actual,raw=obligation_snapshot(p)
    else:
        import hashlib
        raw,identity=acquisition.consume(role=role,position=role+':'+str(p))
        actual={'object':identity,'sha256':hashlib.sha256(raw).hexdigest()}
    if objects is not None:
        require(isinstance(objects, dict) and str(p) in objects,
                'Recovery input object proof missing')
        require(objects[str(p)] == actual['object'], 'Recovery input object changed')
    require(actual['sha256']==ref['sha256'],'Recovery input changed')
    if acquisition is None:poll()
    else:acquisition.pulse()
    return raw


def shape(annex):
    fields(annex, {'schema', 'policy', 'operation_id', 'domain_id', 'generation', 'root',
                   'descriptor', 'predecessor', 'successor', 'source_binding', 'executor',
                   'objects', 'ingress', 'prepared_at', 'forward_expires_at',
                   'cleanup_expires_at', 'review_wait_seconds', 'boot', 'effects'}, {'stopped_policy','predecessor_read'})
    require(type(annex['schema']) is int and annex['schema'] in (1, 2, 3) and annex['policy'] == POLICY,
            'Prospective separate recovery annex required')
    for key in ('domain_id', 'operation_id'):
        canonical_uuid(annex[key])
    require(type(annex['generation']) is int and annex['generation'] > 0 and
            isinstance(annex['root'], str) and Path(annex['root']).is_absolute() and
            isinstance(annex['boot'], str) and annex['boot'], 'Recovery subject invalid')
    require(all(type(annex[key]) is int for key in
                ('prepared_at', 'forward_expires_at', 'cleanup_expires_at', 'review_wait_seconds')) and
            0 < annex['prepared_at'] < annex['forward_expires_at'] <= annex['cleanup_expires_at'] and
            0 < annex['review_wait_seconds'] <= 600, 'Finite prospective recovery intervals required')
    require(annex['effects'] == {
        'inert_staging': 'EXACT_REVIEWED_TUPLES_ONLY',
        'helper': 'EXACT_INSTALL_ARM_REMOVE', 'stop': 'AT_MOST_ONE_OWNED_STOP',
        'precommit': 'EXACT_UNCHANGED_PREDECESSOR_ONE_START_IF_ELIGIBLE',
        'postcommit': 'EXACT_SAME_REVISION_FORWARD_PROJECTION_AND_ONE_START',
        'ordinary_legacy_commands': 'SUSPENDED_UNTIL_RECONCILED',
        'rollback': 'FORBIDDEN', 'new_business': 'FORBIDDEN',
        'expiry_extension': 'FORBIDDEN', 'login_reboot': 'HUMAN_LATER'},
        'Recovery decision effect scope changed')
    fields(annex['source_binding'], {'sources', 'predecessor_source', 'successor_tuple',
                                   'executor', 'policy'}, {'predecessor_read'} if annex['schema']==3 else set())
    if annex['schema']==3:
        from .predecessor_read import annex_descriptor
        annex_descriptor(annex)
    else:
        require('predecessor_read' not in annex, 'Legacy annex cannot acquire read compatibility')
    require(annex['source_binding']['policy'] == POLICY and
            annex['source_binding']['successor_tuple'] == annex['successor'] and
            annex['source_binding']['executor'] == annex['executor'],
            'Recovery source acceptance differs from callable tuple')
    require(isinstance(annex['source_binding']['sources'], list) and
            1 <= len(annex['source_binding']['sources']) <= 32 and
            isinstance(annex['objects'], dict) and 1 <= len(annex['objects']) <= 256,
            'Recovery source/object inventory bound')
    if annex['schema'] in (2,3):
        policy = stopped_policy(annex.get('stopped_policy'))
        require(policy['total_seconds'] * 1000 <= annex['cleanup_expires_at'] - annex['prepared_at'],
                'Stopped policy exceeds separately consented interval')
    else:
        require('stopped_policy' not in annex, 'Historical recovery schema cannot acquire new policy')
    return annex


def native_row(ref, reader, dep, marker, expected, *, review):
    fields(ref, {'issue_id', 'comment_id', 'sha256', 'source_task_id'})
    canonical_uuid(ref['issue_id']); canonical_uuid(ref['comment_id']); sha(ref['sha256'])
    poll()
    row = reader.comment({key: ref[key] for key in ('issue_id', 'comment_id', 'sha256')})
    poll()
    require((row.get('id'), row.get('issue_id')) == (ref['comment_id'], dep.binding('coordination_issue')) and
            ref['issue_id'] == dep.binding('coordination_issue'), 'Recovery native association changed')
    content = row.get('content')
    require(isinstance(content, str) and not row.get('content_truncated') and
            hashlib.sha256(content.encode()).hexdigest() == ref['sha256'], 'Recovery native bytes changed')
    if review:
        canonical_uuid(ref['source_task_id'])
        require(row.get('author_type') == 'agent' and row.get('author_id') == dep.binding('reviewer') and
                row.get('source_task_id') == ref['source_task_id'] and content.startswith('REVIEW_PASS\n'),
                'Actual independent recovery Reviewer required')
        reader.verify_review_run(row)
        poll()
    else:
        require(ref['source_task_id'] is None and row.get('source_task_id') is None and
                row.get('author_type') == 'member' and row.get('author_id') == dep.binding('human'),
                'Actual member recovery decision required')
    require(document_marker(content, marker) == expected, 'Recovery native marker changed')
    stamp = dt.datetime.fromisoformat(row['created_at'].replace('Z', '+00:00'))
    require(stamp.tzinfo is not None, 'Recovery native chronology requires timezone')
    return row, int(stamp.timestamp() * 1000)


def authenticate(envelope, reader, dep, *, boot, forward=True, observation=False):
    """No state is written. Expired forward evidence cannot arm or commit."""
    from bridge.mac_local.installation import require_entry
    require_entry()
    now_ms = int(time.time() * 1000)
    fields(envelope, {'schema', 'annex', 'source_review', 'input_review', 'decision'})
    require(envelope['schema'] == 1, 'Recovery envelope version required')
    raw = reference(envelope['annex'])
    annex = shape(strict_json(raw))
    own = Path(__file__)
    require({'path': str(own), 'sha256': hashlib.sha256(own.read_bytes()).hexdigest()} in
            annex['source_binding']['sources'], 'Recovery source review does not bind this executing consumer')
    if not observation:
        require(annex['schema'] in (2,3), 'Historical recovery annex is observation-only')
        require(annex['boot'] == boot, 'Recovery boot changed')
        require(now_ms < annex['cleanup_expires_at'], 'Separate recovery decision expired')
    if forward and not observation:
        require(now_ms < annex['forward_expires_at'], 'Forward decision expired')
    # Every reference/object is freshly opened; executable verification belongs
    # to the executable-specific installed binding consumer, not this reader.
    for ref in annex['source_binding']['sources']:
        reference(ref, objects=annex['objects'])
    predecessor = strict_json(reference(annex['predecessor'], objects=annex['objects']))
    require((predecessor['domain_id'], predecessor['generation'], predecessor['root']) ==
            (annex['domain_id'], annex['generation'], annex['root']), 'Recovery predecessor changed')
    descriptor = strict_json(reference(annex['descriptor'], objects=annex['objects']))
    require(isinstance(descriptor,dict) and isinstance(descriptor.get('capture'),dict),
            'Exact recovery descriptor capture required')
    capture = descriptor['capture']
    require({'operation_id','expires_at','predecessor','successor'} <= set(capture),
            'Recovery capture operands missing')
    require(capture['operation_id'] == annex['operation_id'] and
            capture['expires_at'] == annex['forward_expires_at'] and
            capture['predecessor'] == annex['predecessor'] and
            capture['successor'] == annex['successor'], 'Recovery descriptor/artifact/expiry changed')
    source_expected = {'result': 'SOURCE_ONLY_PASS', **annex['source_binding']}
    source, source_at = native_row(envelope['source_review'], reader, dep, SOURCE,
                                   source_expected, review=True)
    input_expected = {'result': 'CURRENT_INPUT_PASS', 'annex': envelope['annex'],
                      'source_review': envelope['source_review'], 'operation_id': annex['operation_id']}
    inputs, input_at = native_row(envelope['input_review'], reader, dep, INPUT,
                                  input_expected, review=True)
    require(envelope['source_review']['source_task_id'] != envelope['input_review']['source_task_id'],
            'Distinct recovery source and input review required')
    expected_decision = {'policy': POLICY, 'annex': envelope['annex'],
                         'source_review': envelope['source_review'], 'input_review': envelope['input_review'],
                         'operation_id': annex['operation_id'], 'effects': annex['effects'],
                         'forward_expires_at': annex['forward_expires_at'],
                         'cleanup_expires_at': annex['cleanup_expires_at']}
    decision, decided_at = native_row(envelope['decision'], reader, dep, DECISION,
                                      expected_decision, review=False)
    require(source_at <= annex['prepared_at'] <= input_at <= decided_at <= now_ms and
            decided_at < annex['forward_expires_at'], 'Recovery decision was not prospective')
    # Actual reader performs the complete two-scan coordination inventory. A
    # prior/reissued/competing grant for this operation is never adopted.
    found = []
    for row in reader.decision_inventory():
        poll()
        if row.get('author_type') != 'member' or row.get('author_id') != dep.binding('human'):
            continue
        content = row.get('content')
        require(isinstance(content, str), 'Incomplete recovery member inventory')
        if DECISION not in content:
            continue
        payload = document_marker(content, DECISION)
        if payload.get('operation_id') == annex['operation_id']:
            found.append(row)
    require(found == [decision], 'Recovery decision duplicated, reissued or missing from full inventory')
    # Native waits cannot preserve a successful local mutable check.
    require(reference(envelope['annex']) == raw, 'Recovery annex changed after native wait')
    for ref in annex['source_binding']['sources']:
        reference(ref, objects=annex['objects'])
    reference(annex['predecessor'], objects=annex['objects'])
    reference(annex['descriptor'], objects=annex['objects'])
    current_ms = int(time.time() * 1000)
    require(observation or (current_ms < annex['cleanup_expires_at'] and
            (not forward or current_ms < annex['forward_expires_at'])),
            'Recovery authority expired during native wait')
    return {'annex': copy.deepcopy(annex), 'rows': [source, inputs, decision],
            'authority_kind': 'HISTORICAL_EVIDENCE_ONLY' if observation else 'SEPARATE_FINITE_RECOVERY',
            'effect_authority': not observation, 'observed_boot_matches': annex['boot'] == boot, 'effects_performed': 0}


ORDINARY_ROUTES = ('native submit', 'evolution apply', 'service install',
                   'service start', 'service stop', 'service reconcile',
                   'service safe-stop', 'service rollback', 'service fault-stop',
                   'service retire-legacy-control', 'GUI maintenance')


NAMESPACE_READ_API = 1


def _namespace_contract(tree):
    """Enter only the installed deadline-only or exact held Runner callbacks.

    No caller-supplied boolean can mark a callback safe. The scope identity is
    rechecked after every callback and is never an authority result.
    """
    from . import health as H, fault_control as FC, fs_identity as F
    from .domain import Domain
    from .runner import Runner
    import types, math, stat
    b=H.CURRENT.get()
    if b is None or type(b) is not H.Budget or getattr(b.poll,'__func__',None) is not H.Budget.poll:return None
    session=b.session;held=FC._HELD_CONTROL.get();deadline=b.deadline
    receipt=None;guard_mono=None
    def exact_method(value,owner,name):
        method=getattr(owner,name)
        return (getattr(value,'__func__',None) is method and
                method.__code__.co_filename==owner.__init__.__code__.co_filename)
    if session is not None:
        if type(session) is not H.Session or any(not exact_method(getattr(session,n),H.Session,n) for n in ('guard','pulse','_publish_checked')):return None
        domain=session.domain;callback=getattr(domain,'control_poll',None)
        runner=getattr(callback,'__self__',None)
        if type(domain) is not Domain or type(runner) is not Runner or not exact_method(callback,Runner,'poll_control') or not exact_method(runner._status,Runner,'_status') or runner.health is not session or runner.domain is not domain or domain.tree.root!=tree.root or getattr(domain,'recovery_session',None) is not session:return None
        codes=[code for code in Runner.__init__.__code__.co_consts if isinstance(code,types.CodeType)]
        for fn in (session.publish,session.stopped):
            if not isinstance(fn,types.FunctionType) or fn.__code__ not in codes or not fn.__closure__ or [cell.cell_contents for cell in fn.__closure__]!=[runner]:return None
        if held is None or held[0]!=tree.root:return None
        publisher,stopped=session.publish,session.stopped
        instance,envelope=session.instance,dict(session.envelope)
        config=domain.admission.config;revision,source=config['revision'],config['source_sha256']
        writer=domain.fd;root_identity=copy.deepcopy(domain.root_persistent);lock_identity=copy.deepcopy(domain.lock_persistent)
        runtime_lock=list(domain.lock_identity)
    def check():
        require(H.CURRENT.get() is b and b.session is session and b.deadline==deadline and
                exact_method(b.poll,H.Budget,'poll'),'Namespace budget changed')
        if session is not None:
            require(FC._HELD_CONTROL.get() is held and session.domain is domain and domain.control_poll==callback and runner.health is session and runner.domain is domain and domain.recovery_session is session and
                    session.publish is publisher and session.stopped is stopped and
                    all(exact_method(getattr(session,n),H.Session,n) for n in ('guard','pulse','_publish_checked')) and
                    exact_method(runner._status,Runner,'_status') and exact_method(domain.control_poll,Runner,'poll_control') and
                    session.instance==instance and session.envelope==domain.envelope==envelope and
                    domain.admission.config is config and config['revision']==revision and config['source_sha256']==source,
                    'Namespace owned callback scope changed')
    def owned():
        check()
        require(FC.held_control_value(domain.tree) is held[1], 'Namespace held control changed')
        require(not domain.closed and not domain.read_only and domain.fd==writer and writer is not None and
                domain.root_persistent==root_identity and domain.lock_persistent==lock_identity and domain.lock_identity==runtime_lock,
                'Namespace writer ownership changed')
        # The existing Domain leaf contract, without recursively entering its
        # full admission/history validation or reacquiring our own flock.
        for path,expected in domain.object_runtime.items():
            require(F.runtime(Path(path))==expected,'Namespace runtime object changed')
        st=os.fstat(writer)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and
                [st.st_dev,st.st_ino]==runtime_lock and F.runtime(domain.tree.path('runner.lock'))==runtime_lock,
                'Namespace runner lock changed')
        require(domain.deployment.identity(domain.tree.root)==root_identity and
                domain.deployment.identity(domain.tree.path('runner.lock'))==lock_identity,
                'Namespace persistent writer identity changed')
    def live_deadline():
        check();ends=[deadline]
        if session is not None:
            if session.check.get('state')=='INCOMPLETE' and session.check.get('start_mono') is not None:
                ends.append(session.check['start_mono']+H.CHECK_LIMIT)
            if session.operation and session.operation.get('state')=='INCOMPLETE':
                ends.append(session.operation['start_mono']+H.OPERATION_LIMIT)
        require(all(type(x) in (int,float) and math.isfinite(x) for x in ends),'Namespace finite deadline required')
        if time.monotonic()>=min(ends):raise H.HealthFailure('CHECK_TIMEOUT')
        return min(ends)
    def boundary(poll):
        nonlocal receipt,guard_mono
        # The ordinary due path may publish inside poll. Validate its actual
        # writer and held control ownership before entering that callback too.
        owned();live_deadline();before=session._publication_attempt
        poll()  # The original final callback is preserved on every invocation.
        due_publication=session._publication_attempt!=before
        check();live_deadline()
        if session._publication_attempt==before:
            session.guard();owned();live_deadline()
            session._publish_checked()  # Exactly one attempt, never a retry.
        receipt=session._publication_receipt
        require(type(receipt) is H._Publication and receipt.sequence==before+1 and
                receipt.session is session and receipt.domain is domain and receipt.publisher is publisher and
                receipt.budget is b and receipt.deadline==deadline and receipt.instance==instance and
                receipt.envelope==envelope and receipt.revision==revision and receipt.source==source,
                'Current boundary publication receipt required')
        # guard may abort through the exact held verifier; it never pulses.
        session.guard();guard_mono=session.last_mono;owned();live_deadline()
        require(all(type(x) in (int,float) and math.isfinite(x) for x in
                    (receipt.start,receipt.sample,receipt.completed,guard_mono)) and
                receipt.start<=receipt.sample<=receipt.completed<=guard_mono,
                'Namespace publication clock order invalid')
        return {'sequence':receipt.sequence,'a':receipt.start,'s':receipt.sample,'c':receipt.completed,
                'g':guard_mono,'deadline':endpoint(),'inherited_deadline':deadline,
                'due_poll_published':due_publication}
    def endpoint():
        check()
        if session is None:return min(deadline,time.monotonic()+2)
        require(receipt is not None and guard_mono is not None,'Namespace publication boundary not completed')
        return min(live_deadline(),receipt.start+2,guard_mono+H.HEARTBEAT_LIMIT)
    return check,endpoint,boundary if session is not None else None


def _namespace_acquisition(tree):
    from . import fs_identity as F
    if not hasattr(F,'_NamespaceRead'):return None
    contract=_namespace_contract(tree)
    if contract is None:return None
    acquisition=F._NamespaceRead(tree.root,*contract)
    try:
        st=os.fstat(acquisition._directory(tree.root))
        require((st.st_dev,st.st_ino)==tree.identity,'Command inventory root identity changed')
        return acquisition
    except BaseException as error:
        acquisition.close(error);raise


def command_inventory(tree, *, control_values=None):
    acquisition=_namespace_acquisition(tree)
    if acquisition is None:return _command_inventory_original(tree)
    primary=None
    try:
        if control_values is not None:
            require(control_values=={'values':None},'Empty local control-read receiver required')
            require(getattr(type(acquisition),'CAPTURE_CONTROL_VALUES',0)==1,'Exact control-read capture API required')
            acquisition.capture_controls=True
        acquisition.collect(poll)
        result=acquisition.finish(poll)
        if control_values is not None:control_values['values']=dict(acquisition.control_values)
        return result
    except BaseException as error:primary=error;raise
    finally:acquisition.close(primary)


def _command_inventory_original(tree):
    """Bounded existing owned command evidence, never a process/queue inventory."""
    result = {}
    for folder in ('submissions', 'control', 'evolution', 'containment'):
        root = tree.path(folder)
        if not root.exists():
            continue
        for path in sorted(root.rglob('*')):
            poll()
            require(not path.is_symlink(), 'Command inventory contains alias')
            relative = str(path.relative_to(tree.root))
            from . import fs_identity as F
            if path.is_file() and getattr(F,'EXACT_OPEN_NAMES',False):
                # Preserve every original per-entry poll. Exact names and bytes
                # come from one opened-object read instead of two full absolute
                # path inventories followed by a separate unchecked open.
                from .local import Tree
                require(Tree.path(tree,relative)==path and tree.root.stat().st_uid==os.getuid(),
                        'Command inventory root changed')
                require(len(result) < 4096, 'Command evidence inventory bound')
                reference,_=obligation_snapshot(path)
                require(Tree.path(tree,relative)==path and tree.root.stat().st_uid==os.getuid(),
                        'Command inventory root changed')
                result[relative]=reference['sha256']
            else:
                # Original immutable consumer and all directory obligations.
                tree.path(relative)
                if path.is_file():
                    require(len(result) < 4096, 'Command evidence inventory bound')
                    result[relative] = hashlib.sha256(tree.read(relative)).hexdigest()
                else:
                    require(path.is_dir(), 'Unexpected command evidence object')
    return result


def check_ingress(annex, *, record=None, inventory=None):
    """Cooperative exclusion plus real command accounting, not a kernel fence.

    Actual native member consent must already bind the suspension of every
    ordinary route. This checks the separately reviewed coordinator command log
    and existing domain command records. It cannot discover an undisclosed
    direct legacy caller; such a caller makes the premise false and stop closed.
    """
    tree = OwnedTree(Path(annex['root']))
    inventory = command_inventory if inventory is None else inventory
    raw = reference(annex['ingress'], objects=annex['objects'])
    ledger = strict_json(raw)
    fields(ledger, {'schema', 'operation_id', 'domain_id', 'generation', 'root',
                    'routes', 'authorized_legacy_callers', 'coordinator_commands',
                    'domain_commands', 'exclusion_protocol'})
    require(ledger['schema'] == 1 and all(ledger[k] == annex[k] for k in
            ('operation_id', 'domain_id', 'generation', 'root')), 'Ingress accounting subject changed')
    require(ledger['routes'] == list(ORDINARY_ROUTES) and ledger['authorized_legacy_callers'] == [] and
            ledger['exclusion_protocol'] == 'SOLE_COORDINATOR_ACCOUNTED_COMMANDS_AND_MEMBER_DIRECT_LEGACY_SUSPENSION',
            'Ordinary legacy mutation remains authorized or unaccounted')
    commands = ledger['coordinator_commands']
    require(isinstance(commands, list) and len(commands) <= 4096, 'Coordinator command bound')
    seen = set()
    for command in commands:
        fields(command, {'id', 'route', 'argv_sha256', 'disposition', 'receipt'})
        canonical_uuid(command['id']); sha(command['argv_sha256'])
        require(command['id'] not in seen and command['route'] in ORDINARY_ROUTES and
                command['disposition'] in ('CONFIRMED_TERMINAL', 'REFUSED_BEFORE_DISPATCH'),
                'Outstanding or uncertain ordinary command prevents stop')
        seen.add(command['id'])
        observed = strict_json(reference(command['receipt'], objects=annex['objects']))
        require(observed.get('id') == command['id'] and
                observed.get('argv_sha256') == command['argv_sha256'] and
                observed.get('disposition') == command['disposition'], 'Coordinator command receipt changed')
    actual = inventory(tree)
    before = ledger['domain_commands']
    require(isinstance(before, dict) and len(before) <= 4096 and
            all(actual.get(path) == value for path, value in before.items()),
            'Original ordinary command history changed or omitted')
    extra = set(actual) - set(before)
    permitted = set()
    if record is not None:
        validate(record)
        require(record['scope']['operation_id'] == annex['operation_id'] and
                record['scope']['annex_sha256'] == digest(annex), 'Ingress recovery scope changed')
        for kind, intent in record['intents'].items():
            if kind == 'evolution':
                canonical_uuid(intent['operation_id'])
                # The actual chain and evolution consumer authenticate content;
                # this allowance only classifies the exact reserved namespace.
                base = 'evolution/' + intent['operation_id'] + '/'
                permitted |= {p for p in extra if p.startswith(base)}
            else:
                sequence = str(intent['sequence']).zfill(8)
                permitted |= {'control/' + sequence + '-' + suffix + '.json' for suffix in
                              ('intent', 'effect', 'failure', 'result', 'start-observation', 'runner-observation', 'completion-required')}
    require(extra <= permitted, 'New unaccounted ordinary command observed')
    acquisition=_namespace_acquisition(tree) if inventory is command_inventory else None
    if acquisition is None:
        require(inventory(tree) == actual and reference(annex['ingress'], objects=annex['objects']) == raw,
                'Ingress accounting changed during observation')
    else:
        primary=None
        try:
            acquisition.collect(poll)
            # Reference retains both its original polls. Keep the second map
            # provisional through them, then reread the bound ingress object
            # as part of the same final callback-free closure.
            require(reference(annex['ingress'],objects=annex['objects'])==raw,
                    'Ingress accounting changed during observation')
            path=Path(annex['ingress']['path']);acquisition.extra(path)
            observed=acquisition.files[path]
            require(observed[0]==annex['objects'][str(path)] and observed[1]==hashlib.sha256(raw).hexdigest(),
                    'Ingress reference object changed after poll')
            require(acquisition.finish(poll)==actual,'Ingress accounting changed during observation')
        except BaseException as error:primary=error;raise
        finally:acquisition.close(primary)
    return {'kind': 'COOPERATIVE_ORDINARY_INGRESS_EXCLUSION', 'kernel_fence': False,
            'ledger_sha256': hashlib.sha256(raw).hexdigest(), 'command_files': len(actual),
            'coordinator_commands': len(commands), 'stop_authority': False}


def classify_transaction(config, plan, held, *, deployment, observation=False):
    """Actual exact SQLite branch, under both owned FDs; never an output flag."""
    from . import evolution as E
    held.verify(config, stopped=True)
    E.validate_plan_config(config, plan)
    old = E.validate_successor(config, deployment=deployment)
    tree = held.tree
    prefix = 'evolution/' + plan['operation_id']
    intent = {'plan_sha256': E.digest(plan), 'review_sha256': config['review']['sha256'],
              'expected_revision': plan['before_revision'], 'config_sha256': E.digest(config)}
    from . import fs_identity as F
    database=tree.path('state.sqlite3')
    require(config.get('identity_contract') and
            str(database) in config['identity_contract']['objects'] and
            F.persistent(database)==config['identity_contract']['objects'][str(database)]['persistent'],
            'Exact enrolled database object required')
    if observation:
        # A read-only SQLite open can recover a hot journal. Refuse any journal.
        require(not os.path.lexists(tree.path('state.sqlite3-journal')),
                'Journal requires separately admitted transaction recovery; evidence remains pending')
    else:
        E.recover_transaction(tree,prefix,intent)
    db = E.db_read(tree.root)
    try:
        rows = [dict(r) for r in db.execute('SELECT * FROM admission_revisions ORDER BY revision')]
        require(rows, 'Missing original transaction chain')
        if rows[-1]['revision'] == old['revision'] and rows[-1]['config_sha256'] == E.digest(old):
            E.chain(tree.root, old, db)
            E.check_preserved(plan['before'], tree.root, db, exact=True,
                              contract=old.get('identity_contract'), deployment=deployment)
            branch = 'EXACT_PREDECESSOR'
        elif rows[-1]['revision'] == config['revision'] and rows[-1]['config_sha256'] == E.digest(config):
            require(tree.path(prefix + '/intent.json').exists() and
                    E.read(tree.path(prefix + '/intent.json')) == intent,
                    'Committed transaction has no exact intent')
            E.chain(tree.root, config, db)
            E.check_preserved(plan['before'], tree.root, db,
                              contract=config.get('identity_contract'), deployment=deployment)
            branch = 'EXACT_COMMITTED_SUCCESSOR'
        else:
            raise Rejected('Unknown transaction branch; no restart or downgrade')
    finally:
        db.close()
    held.verify(config, stopped=True)
    return {'branch': branch, 'plan_sha256': E.digest(plan), 'intent': intent,
            'authority': False}


@contextmanager
def final_commit(journal, *, boot, evidence):
    """Serialize actual SQLite commit with cancellation without a native wait.

    COMMIT_PENDING records intent. Only successful return from the SQLite
    commit inside this context may append COMMITTED. If that save fails, the
    actual SQLite chain still governs later branch classification.
    """
    m = journal.maintenance
    with m.locked() as (value, _):
        record = value[KEY]
        require(record['state'] == 'COMMIT_PENDING' and not record['forward_closed'],
                'Final commit no longer admitted')
        journal.clock(record, boot)
        limit_phase(record, 'commit', forward=True)
        require(value[M.KEY]['state'] in ('ADMITTED', 'EFFECT_PENDING') and
                m.wall() * 1000 < value[M.KEY]['scope']['expires_at'],
                'Forward cancellation/expiry won before commit')
        M.poll()
        yield
        journal.transition(record, 'COMMITTED', evidence)
        m.save(value)


def predecessor_ready(manager, eligibility):
    """Running pre-stop check includes actual old native pending-intent grammar."""
    from . import lifecycle as L, evolution as E
    manager._owned()
    E.chain(manager.tree.root, manager.permit.config,
            consumer_binding=getattr(manager.permit,"consumer_binding",None))
    intent, result = L.last_control(manager)
    require(intent is None or result is not None and result.get('sequence') == intent['sequence'],
            'Pending predecessor lifecycle intent prevents arming')
    observed = eligibility()
    require(observed['stop_authority'] is False and observed['mutation_effects'] >= 0,
            'Source-specific no-new-work evidence required')
    return observed


IMPLEMENTATION_HOLD = 'GUI-RECOVERY-PRESTOP-DEADLINE-001'

def require_implementation_ready():
    # This inert engineering candidate has no admitted genuine recovery route.
    # A reviewed versioned correction is required; there is no bypass flag.
    raise Rejected(IMPLEMENTATION_HOLD + ': staging/rehearsal only; genuine recovery closed')


def executor_definition(annex):
    """Exact operation-specific future job; no installer or launch is performed."""
    import plistlib
    value = annex['executor']
    fields(value, {'label', 'plist', 'cwd', 'argv', 'interpreter', 'bootstrap',
                   'source', 'ready', 'lock', 'stdout', 'stderr'}, {'native_prestart'})
    operation = canonical_uuid(annex['operation_id'])
    domain = canonical_uuid(annex['domain_id'])
    require(value['label'] == 'ai.engineeringos.maintenance.' + domain + '.' + operation,
            'Exact operation helper label required')
    old = strict_json(reference(annex['predecessor'], objects=annex['objects']))
    require(value['plist']['path'] == str(Path(old['service']['launchagents']) / (value['label'] + '.plist')),
            'Helper plist namespace changed')
    raw = reference(value['plist'], objects=annex['objects'])
    plist = plistlib.loads(raw)
    expected = {'Label': value['label'], 'ProgramArguments': value['argv'],
                'WorkingDirectory': value['cwd'], 'RunAtLoad': True,
                'KeepAlive': False, 'ThrottleInterval': 10,
                'StandardOutPath': value['stdout'], 'StandardErrorPath': value['stderr']}
    require(plist == expected, 'Helper supervisor definition changed')
    from . import fs_identity as F
    work = Path(value['cwd'])
    require(work.is_absolute() and work == Path(value['ready']).parent,
            'Helper working namespace changed')
    require(isinstance(value['argv'],list) and all(isinstance(a,str) for a in value['argv']),
            'Helper argv operands invalid')
    process_args=[value['interpreter']['path'], '-I', '-B', '-S',
            value['bootstrap']['path'], 'recovery', 'worker', '--envelope',
            str(work / 'recovery-envelope.json')]
    native=value.get('native_prestart')
    if native is not None:
        fields(native,{'launcher','descriptor'})
        prefix=Path(annex['successor']['venv'])
        require(native['launcher']['path']==str(prefix.parent/'entry/ai-engineering-os') and
                native['descriptor']['path']==str(prefix.parent/'entry/runtime.prestart'),
                'Exact native helper entry required')
        reference(native['launcher'],objects=annex['objects'])
        reference(native['descriptor'],objects=annex['objects'])
        expected_args=[native['launcher']['path'],*process_args[5:]]
    else:expected_args=process_args
    require(value['argv']==expected_args,'Exact complete helper argv required')
    prefix = Path(annex['successor']['venv'])
    require(value['interpreter']['path'] == str(prefix / 'bin/python3.12') and
            value['bootstrap']['path'] == str(prefix / 'lib/python3.12/site-packages/bridge/mac_local/data/entry/bootstrap.py') and
            value['source'] in annex['source_binding']['sources'], 'Helper executable/source tuple changed')
    for key, name in [('ready','ready.json'), ('lock','helper.lock'), ('stdout','stdout.log'), ('stderr','stderr.log')]:
        require(value[key] == str(work / name), 'Helper sibling namespace changed')
    for path in (work, work/'helper.lock', work/'stdout.log', work/'stderr.log'):
        require(str(path) in annex['objects'] and F.persistent(path) == annex['objects'][str(path)],
                'Helper namespace object changed')
    reference(value['bootstrap'], objects=annex['objects'])
    reference(value['source'], objects=annex['objects'])
    return value


def executor_process_argv(executor):
    if executor.get('native_prestart') is not None:
        return [executor['interpreter']['path'],'-I','-B','-S',
                executor['bootstrap']['path'],*executor['argv'][1:]]
    return executor['argv']


def verify_executor(annex, readiness, *, boundary, process_identity, boot):
    """Actual fresh external metadata is required; heartbeat alone is not ready."""
    from . import fs_identity as F
    executor = executor_definition(annex)
    ready_path = Path(executor['ready'])
    ready_tree = OwnedTree(ready_path.parent)
    require(F.persistent(ready_path.parent) == annex['objects'][str(ready_path.parent)],
            'Helper readiness namespace changed')
    with F.opened(ready_path) as fd:
        ready_object = F.persistent_fd(fd, ready_path)
        raw = ready_tree.read(ready_path.name)
    if readiness is not None:
        require(readiness['receipt_sha256'] == hashlib.sha256(raw).hexdigest() and
                readiness['objects'] == {str(ready_path): ready_object},
                'Previously armed helper receipt replaced')
    receipt = strict_json(raw)
    fields(receipt, {'schema', 'operation_id', 'boot', 'pid', 'process_identity',
                     'executor_sha256', 'argv', 'ready', 'created_mono', 'created_wall'})
    require(receipt['schema'] == 1 and receipt['operation_id'] == annex['operation_id'] and
            receipt['boot'] == boot == annex['boot'] and receipt['ready'] is True and
            receipt['executor_sha256'] == digest(executor) and receipt['argv'] == executor['argv'] and
            type(receipt['pid']) is int and receipt['pid'] > 1, 'Helper readiness subject changed')
    status = boundary.call('print', executor['label'])
    poll()
    require(status.get('returncode') == 0 and status.get('absent') is False and
            status.get('pid') == receipt['pid'] and status.get('plist_path') == executor['plist']['path'] and
            status.get('program') == executor['argv'][0] and status.get('arguments') == executor['argv'],
            'Exact supervised helper is not reachable')
    observed = process_identity(receipt['pid'])
    poll()
    require(observed == receipt['process_identity'] and observed.endswith(' '.join(executor_process_argv(executor))),
            'Helper process incarnation changed')
    # Recheck after waits; no signal or historical PID retargeting.
    require(executor_definition(annex) == executor, 'Helper definition changed after wait')
    require(ready_tree.read(ready_path.name) == raw and F.persistent(ready_path) == ready_object,
            'Helper receipt changed after wait')
    return {'executor_sha256': digest(executor), 'boot': boot, 'pid': receipt['pid'],
            'process_identity': observed, 'receipt_sha256': hashlib.sha256(raw).hexdigest(),
            'objects': {str(ready_path): ready_object},
            'observed_mono': time.monotonic(), 'observed_wall': time.time()}


def checked_context(envelope, *, reader=None, deployment=None, boundary=None, test=False):
    """Construct one actual installed, confined authority context.

    Test seams are arguments on the internal Python API, never CLI flags. A
    mixed production/test boundary is rejected before any native action.
    """
    from .admission import NativeEvidenceReader
    from .deployment import Deployment
    from . import platform_service as P
    from .lifecycle import coordinator_mutation
    from .scope import evidence_profile, task_context
    from .installation import require_entry
    require_entry()
    annex = shape(strict_json(reference(envelope['annex'])))
    config = strict_json(reference(annex['predecessor'], objects=annex['objects']))
    dep = Deployment.from_config(config, deployment)
    if test:
        require(reader is not None and not reader.production and boundary is not None and not boundary.production
                and Path(config['root']).is_relative_to(dep.path('scratch')),
                'Exact finite recovery context required')
    else:
        require(reader is None and boundary is None, 'No genuine recovery boundary substitution')
        require(not dep.test, 'An isolated recovery context requires finite test evidence')
        require(not task_context() and not (dep.path('system') / '.multica/daemon_task_context.json').exists(),
                'Genuine recovery requires managed context release')
        require_implementation_ready()
        service = config['service']
        reader = NativeEvidenceReader(service['cli'], service['cli_sha256'], service['cwd'],
                                      deployment=dep, profile=evidence_profile(service, deployment=dep))
    require(bool(reader.production) != test, 'Mixed recovery evidence context')
    boundary = boundary or P.boundary(config)
    require(bool(boundary.production) == bool(reader.production), 'Mixed recovery lifecycle context')
    coordinator_mutation(boundary)
    if test:
        require(Path(config['root']).is_relative_to(dep.path('scratch')),
                'Isolated recovery outside finite fixture')
    boot = P.boot_identity()
    return config, dep, reader, boundary, boot


def main(argv=None):
    import argparse
    import json
    import types
    from .health import budget
    from .installation import require_entry
    p = argparse.ArgumentParser(description='Separately consented finite GUI maintenance recovery')
    p.add_argument('action', choices=('plan', 'arm', 'run', 'worker', 'status', 'withdraw', 'reconcile'))
    p.add_argument('--config', type=Path)
    p.add_argument('--envelope', type=Path)
    a = p.parse_args(argv)
    if a.action == 'worker':
        return worker_main(a.envelope, a.config)
    duration = 600 if a.action == 'plan' else 15 if a.action in ('status', 'withdraw') else 35
    with budget(seconds=duration, category='RECOVERY_' + a.action.upper()):
        require_entry()
        if a.action in ('status', 'withdraw'):
            require(a.config is not None and a.envelope is None, 'Exact recovery status configuration required')
            config = strict_json(OwnedTree(a.config.parent).read(a.config.name))
            journal = Journal(M.Journal(config))
            result = journal.status() if a.action == 'status' else journal.withdraw()
        else:
            require(a.envelope is not None and a.config is None, 'Exact prospective recovery envelope required')
            env = strict_json(OwnedTree(a.envelope.parent).read(a.envelope.name))
            config, dep, reader, boundary, boot = checked_context(env)
            auth = authenticate(env, reader, dep, boot=boot, forward=a.action in ('plan', 'arm', 'run'),
                                observation=a.action == 'reconcile')
            annex = auth['annex']
            if a.action == 'plan':
                check_ingress(annex)
                result = {'state': 'PLAN_ONLY', 'authority': False, 'effects_performed': 0,
                          'operation_id': annex['operation_id'], 'effects': annex['effects'],
                          'requires_ready_supervisor_and_fresh_eligibility': True}
            else:
                executor = executor_definition(annex)
                raw = reference(executor['source'], objects=annex['objects'])
                require(executor['source'] in annex['source_binding']['sources'],
                        'Recovery controller is not source reviewed')
                module = types.ModuleType('reviewed_private_recovery_controller')
                module.__file__ = executor['source']['path']
                exec(compile(raw, module.__file__, 'exec'), module.__dict__)
                # One exact private controller, no generic command/subprocess API.
                result = module.recovery_action(a.action, env, config=config, deployment=dep,
                                                reader=reader, boundary=boundary, boot=boot)
        poll()
        print(json.dumps(result, sort_keys=True))
        poll()
    return 0


@contextmanager
def journal_acquire(enter):
    """Bound context entry only; caller body, saves and exit are never retried.

    One saved endpoint includes poll/sleep and successful entry. The ownership
    stack unwinds a late acquired context before yielding any caller value.
    Notes on a busy primary include failed-entry close uncertainty and forbid
    another attempt. No descriptor close is retried.
    """
    parent = CURRENT.get()
    require(parent is not None, 'Maintenance entry budget required')
    limit = min(parent.deadline, time.monotonic() + 1)
    def check():
        poll()
        require(CURRENT.get() is parent and time.monotonic() < min(limit, parent.deadline),
                'Maintenance journal acquisition deadline expired')
    with ExitStack() as stack:
        while True:
            check()
            try:
                value = stack.enter_context(enter())
            except M.ControlBusy as error:
                if (str(error) != 'Maintenance control busy; cancellation not recorded' or
                        not isinstance(error.__cause__, BlockingIOError) or
                        getattr(error, '__notes__', ()) or getattr(error, 'secondary_failures', ())):
                    raise
                check()
                time.sleep(min(.01, max(0, limit - time.monotonic())))
            else:
                break
        check()
        yield value


class AcquiringJournal(M.Journal):
    """Recovery-only entry policy; ordinary local cancellation stays fail-fast."""
    @contextmanager
    def locked(self):
        with journal_acquire(super().locked) as value:
            yield value


def worker_record(journal, boot):
    with journal.maintenance.locked() as (value, _):
        record = copy.deepcopy(value[KEY])
        forward = copy.deepcopy(value[M.KEY])
        journal.clock(record, boot)
        return record, forward


def worker_wait(journal_factory, annex, *, boot, process_identity, executor_status, recover):
    """Finite owned helper lifetime; each effect is a separate bounded action.

    Only a reviewed controller calls this function. Waiting grants no authority.
    On restart the same journal is classified; no launch/stop/start is retried.
    A new worker before stop closes forward work instead of adopting readiness.
    """
    from . import fs_identity as F
    from .health import budget
    executor = annex['executor']
    lock = Path(executor['lock'])
    expected_lock = annex['objects'][str(lock)]
    ready_path = Path(executor['ready'])
    require(F.persistent(lock) == expected_lock and
            F.persistent(ready_path.parent) == annex['objects'][str(ready_path.parent)],
            'Helper lock/readiness namespace changed')
    fd = None
    primary = None
    started = time.monotonic()
    parent = CURRENT.get()
    end = min(parent.deadline if parent else float('inf'),
              started + max(0, annex['cleanup_expires_at'] / 1000 - time.time()))
    try:
        fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW)
        require(F.persistent_fd(fd, lock) == expected_lock, 'Helper lock replaced during open')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with budget(seconds=35, category='RECOVERY_WORKER_READY'):
            own = process_identity(os.getpid())
            require(own.endswith(' '.join(executor_process_argv(executor))), 'Worker argv does not match reviewed installed entry')
            status = executor_status()
            require(status.get('pid') == os.getpid() and status.get('returncode') == 0 and
                    status.get('absent') is False and status.get('arguments') == executor['argv'] and
                    status.get('plist_path') == executor['plist']['path'], 'Worker lacks exact supervisor')
            ready_tree = OwnedTree(ready_path.parent)
            if not ready_path.exists():
                ready = {'schema': 1, 'operation_id': annex['operation_id'], 'boot': boot,
                         'pid': os.getpid(), 'process_identity': own, 'executor_sha256': digest(executor),
                         'argv': executor['argv'], 'ready': True,
                         'created_mono': time.monotonic(), 'created_wall': time.time()}
                restarted = False
            else:
                ready = strict_json(ready_tree.read(ready_path.name))
                require(ready['operation_id'] == annex['operation_id'] and ready['boot'] == boot and
                        ready['executor_sha256'] == digest(executor), 'Existing helper attempt changed')
                restarted = True
            journal = journal_factory()
            record, _ = worker_record(journal, boot)
            require(record['scope']['annex_sha256'] == digest(annex), 'Worker annex changed')
            journal.observe({'kind': 'WORKER_ENTERED', 'pid': os.getpid(),
                             'process_identity': own, 'same_supervisor_restart': restarted, 'effects': 0})
            if not restarted:
                ready_tree.write(ready_path.name, canonical_json_bytes(ready))
        while True:
            selected_action = None
            if time.monotonic() >= end or time.time() * 1000 >= annex['cleanup_expires_at']:
                return {'state': 'HELD_CLEANUP_EXPIRED', 'authority': False, 'effects': 0}
            with budget(seconds=min(35, end - time.monotonic()), category='RECOVERY_WORKER_RECONCILE'):
                require(F.persistent_fd(fd, lock) == expected_lock and F.persistent(lock) == expected_lock,
                        'Held helper lock changed')
                journal = journal_factory()
                record, forward = worker_record(journal, boot)
                if record['state'] in TERMINAL:
                    return {'state': record['state'], 'authority': False}
                if restarted and record['state'] in ('PREPARING', 'ARMED', 'RUN_REQUESTED'):
                    # Readiness's original process is gone. Do not silently
                    # adopt the replacement worker to authorize a first stop.
                    with journal.admission(boot=boot, state=record['state'], next_state='DISARMED',
                                           evidence={'reason': 'HELPER_RESTART_BEFORE_STOP'}):
                        pass
                    return {'state': 'DISARMED', 'authority': False}
                closed = (forward['state'] not in ('ADMITTED', 'EFFECT_PENDING') or
                          time.time() * 1000 >= forward['scope']['expires_at'])
                stopped_events = [e for e in record['history'] if e['state'] == 'STOPPED']
                review_expired = bool(stopped_events and time.monotonic() >=
                                      stopped_events[0]['mono'] + record['scope']['review_wait_seconds'])
                if record['state'] in ('RUN_REQUESTED', 'STOP_PENDING', 'COMMIT_PENDING', 'COMMITTED',
                                        'PREDECESSOR_START_PENDING', 'SUCCESSOR_START_PENDING') or closed or review_expired:
                    # recover must freshly authenticate and classify the real
                    # transaction under control/writer exclusion. A callback
                    # result is not a public completion proof.
                    selected_action = (record, 'FORWARD_CLOSED' if closed else
                                       'FORWARD_RUN_REQUESTED' if record['state']=='RUN_REQUESTED' else
                                       'FINAL_REVIEW_TIMEOUT' if review_expired else 'RECONCILE_SAME_INTENT')
            if selected_action is not None:
                return recover(selected_action[0], reason=selected_action[1])
            time.sleep(min(.1, max(0, end - time.monotonic())))
    except BaseException as error:
        primary = error
        raise
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except BaseException as error:
                if primary is None:
                    raise
                primary.add_note('Helper lock close unconfirmed: ' + repr(error))
                primary.recovery_close_error = error


def worker_main(envelope_path, config_path=None):
    import json,types
    from .health import budget
    with budget(seconds=600, category='RECOVERY_WORKER_NONAUTHORITATIVE_PREPARATION'):
        require(envelope_path is not None and config_path is None, 'Exact worker envelope required')
        env = strict_json(OwnedTree(envelope_path.parent).read(envelope_path.name))
        config,dep,reader,boundary,boot = checked_context(env)
        auth = authenticate(env,reader,dep,boot=boot,forward=False,observation=True)
        annex = auth['annex']
        startup = worker_startup(Journal(AcquiringJournal(config,dep)),annex,boot)
        if startup is not None:
            print(json.dumps(startup,sort_keys=True));poll()
            return 0
        authenticate(env,reader,dep,boot=boot,forward=False)
        executor = executor_definition(annex)
        require(executor['source'] in annex['source_binding']['sources'], 'Unreviewed worker controller')
        raw = reference(executor['source'], objects=annex['objects'])
        module = types.ModuleType('reviewed_private_recovery_controller');module.__file__=executor['source']['path']
        exec(compile(raw,module.__file__,'exec'),module.__dict__)
    # No effectful entry inherits or spends the preparation budget. The exact
    # worker uses separate <=35s actions and the original fixed cleanup bound.
    result = module.recovery_action('worker',env,config=config,deployment=dep,
                                     reader=reader,boundary=boundary,boot=boot)
    with budget(seconds=15,category='RECOVERY_WORKER_REPORT'):
        print(json.dumps(result,sort_keys=True));poll()
    return 0


def eligibility_binding(value):
    modern=value.get('kind') == 'PREDECESSOR_READ_NO_NEW_WORK_OBSERVATION'
    require((modern or value.get('kind') == 'PREDECESSOR_NO_NEW_WORK_OBSERVATION') and
            value.get('stop_authority') is False and
            value.get('requires_fresh_control_and_ingress_exclusion') is True,
            'Source-specific predecessor eligibility proof required')
    core = {key:value[key] for key in ('source','requests','tables_sha256','mutation_effects')}
    sha(core['source']);sha(core['tables_sha256'])
    require(isinstance(core['requests'],list) and len(core['requests']) <= 10000 and
            len(set(core['requests'])) == len(core['requests']) and
            type(core['mutation_effects']) is int and core['mutation_effects'] >= 0,
            'Bounded predecessor eligibility inventory required')
    for rid in core['requests']:canonical_uuid(rid)
    if modern:
        from .predecessor_read import CONTRACT, PROFILE, TARGET_SOURCE
        require(value.get('schema')==2, 'Versioned dual-consumer observation required')
        identities=value['identities']
        fields(identities, {'contract','profile','descriptor_sha256','consumer_source_sha256',
               'consumer_installation_sha256','target_source_sha256','target_installation_sha256',
               'validator_sha256'})
        require(identities['contract']==CONTRACT and identities['profile']==PROFILE and
                identities['target_source_sha256']==TARGET_SOURCE and
                value['source']==identities['consumer_source_sha256'], 'Eligibility identities differ')
        for key in identities:
            if key.endswith('_sha256'):sha(identities[key])
        core.update(kind=value['kind'],schema=2,identities=identities)
    return digest(core)


PHASES = ('capture','stop','backup','commit-legacy-baseline','installation-contract',
          'record-successor','prepare','final-review','commit','start','readiness')


class PredecessorStartAuthority:
    """Separate cleanup authority; never produced by a predecessor read view."""
    def __init__(self,envelope,reader,deployment,boot,held):
        self.envelope=copy.deepcopy(envelope)
        self.reader,self.deployment,self.boot,self.held=reader,deployment,boot,held

    def verify(self,manager,operation):
        from . import evolution as E, installation as I, lifecycle as L
        require(operation=='bootstrap','Compatibility permits only separately reserved predecessor start')
        annex=authenticate(self.envelope,self.reader,self.deployment,boot=self.boot,forward=False)['annex']
        require(annex['schema']==3 and manager.permit.config ==
                strict_json(reference(annex['predecessor'],objects=annex['objects'])),
                'Cleanup target changed')
        record=Journal(M.Journal(manager.permit.config,self.deployment)).current(
            boot=self.boot,states={'PREDECESSOR_START_PENDING'})
        require(record['scope']['annex_sha256']==digest(annex) and record['forward_closed'] is True and
                not any(e['state']=='COMMITTED' for e in record['history']),
                'Predecessor resumption requires closed precommit forward scope')
        intent=record['intents']['predecessor_start']
        require(intent['operation']==operation and intent['config_sha256']==manager.permit.sha and
                intent['revision']==manager.permit.config['revision'] and intent['label']==manager.label,
                'Exact reserved original predecessor effect required')
        require(L.removal_record(manager.tree,manager.owner) is None,'Removed predecessor cannot resume')
        self.held.verify(manager.permit.config)
        E.chain(manager.tree.root,manager.permit.config,
                consumer_binding=manager.permit.consumer_binding)
        I.verify_target(manager.permit.config)
        check_ingress(annex,record=record)
        poll()


def stopped_policy(value):
    """Prospective requested bounds, never empirical downtime promises."""
    fields(value, {'total_seconds','recovery_reserve_seconds','phase_minimum_seconds'})
    require(type(value['total_seconds']) is int and 0 < value['total_seconds'] <= 3600 and
            type(value['recovery_reserve_seconds']) is int and
            0 < value['recovery_reserve_seconds'] < value['total_seconds'], 'Explicit stopped bounds required')
    minimum = value['phase_minimum_seconds']
    fields(minimum, set(PHASES))
    require(all(type(n) is int and 0 < n <= 35 for n in minimum.values()),
            'Explicit per-phase minimum budget required')
    require(minimum['start'] + minimum['readiness'] <= value['recovery_reserve_seconds'],
            'Recovery tail reservation below declared phase minima')
    return value


def limit_phase(record, phase, *, forward):
    policy = stopped_policy(record['scope'].get('stopped_policy'))
    require(phase in PHASES, 'Unknown recovery phase')
    poll()
    now = time.monotonic()
    stopped = next((e['mono'] for e in record['history'] if e['state'] == 'STOP_PENDING'), now)
    scope = CURRENT.get()
    horizon = min(record['cleanup_deadline'], stopped + policy['total_seconds'])
    end = min(scope.deadline, horizon)
    reserve = policy['recovery_reserve_seconds'] if forward else 0
    require(end - now >= policy['phase_minimum_seconds'][phase] and
            horizon - now >= policy['phase_minimum_seconds'][phase] + reserve,
            'Insufficient declared stopped/cleanup/parent budget; no effect admitted')
    # Never restart a caller deadline, even if a later phase has more policy time.
    scope.deadline = end
    poll()
    return {'phase':phase,'deadline':end,'remaining':end-now,'reserve':reserve,'authority':False}


def worker_startup(journal, annex, boot):
    """Expected stale startup is one no-effect observation, not a restart loop."""
    record = journal.evidence()
    require(record is not None and record['scope']['annex_sha256'] == digest(annex),
            'Worker original recovery record required')
    reason = ('HISTORICAL_SCOPE' if annex['schema'] not in (2,3) else
              'CHANGED_BOOT' if boot != record['scope']['boot'] else
              'CLEANUP_EXPIRED' if time.time()*1000 >= annex['cleanup_expires_at'] else
              record['state'] if record['state'] in TERMINAL else None)
    if reason is None:
        return None
    disposition = {'kind':'WORKER_STARTUP_REFUSED','reason':reason,'authority':False,
                   'effects':0,'pending_original_intents':copy.deepcopy(record['intents']),
                   'physical_helper_cleanup':'NOT_CONFIRMED','automatic_restart':False}
    primary = Rejected('Worker startup refused: ' + reason)
    try:
        journal.observe(disposition)
    except BaseException as secondary:
        primary.recovery_disposition = disposition
        primary.add_note('Startup observation persistence failed: ' + repr(secondary))
        raise primary from secondary
    return disposition
