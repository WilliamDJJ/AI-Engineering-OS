"""Cooperative, single-writer deadlines. Polling is liveness, never core progress."""
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import copy
import math
import time
import uuid
from dataclasses import dataclass
from .local import Rejected, now

HEARTBEAT_LIMIT = 20
DEPENDENCY_LIMIT = 45
CHECK_LIMIT = 35
OPERATION_LIMIT = 15
CURRENT = ContextVar('mac_bridge_read_budget', default=None)


@dataclass(frozen=True)
class _Publication:
    sequence: int
    session: object
    domain: object
    publisher: object
    budget: object
    deadline: object
    instance: str
    envelope: object
    revision: object
    source: object
    start: float
    sample: float
    completed: float


class HealthFailure(Rejected):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class Budget:
    def __init__(self, *, seconds=CHECK_LIMIT, session=None, category='READ'):
        self.session = session
        self.started = time.monotonic()
        self.deadline = self.started + seconds
        self.category = category
        self.reads = {}

    def poll(self):
        if getattr(self,'_deadline_invalid',False):
            raise HealthFailure('DEADLINE_SCOPE_CHANGED')
        if self.session:
            self.session.guard()
        if time.monotonic() >= self.deadline:
            raise HealthFailure('CHECK_TIMEOUT')
        if self.session:
            self.session.pulse()


@contextmanager
def budget(*, session=None, category='READ', seconds=CHECK_LIMIT):
    # Nested traversals share the outer cumulative deadline, never restart it.
    prior = CURRENT.get()
    value = prior or Budget(seconds=seconds, session=session, category=category)
    import sys
    native=getattr(sys,'_aieb_native_prestart',None)
    if prior is None and native is not None and not native.get('first_budget_consumed'):
        value.deadline=min(value.deadline,native['deadline'])
        native['first_budget_consumed']=True
    token = CURRENT.set(value)
    try:
        value.poll()
        yield value
        value.poll()
    finally:
        if prior is None and session and category in ('DEPENDENCY','CORE','PREFLIGHT'):
            session.phases[category]={'elapsed_seconds':time.monotonic()-value.started,'reads':dict(value.reads)}
        CURRENT.reset(token)


def poll():
    active = CURRENT.get()
    if active is not None:active.poll()


def remaining(limit):
    """Never turn an exhausted interval into a positive external allowance."""
    poll()
    active = CURRENT.get()
    value = limit if active is None else min(limit, active.deadline-time.monotonic())
    if value <= 0:raise HealthFailure('CHECK_TIMEOUT')
    return value


@contextmanager
def deadline_scope(*, seconds, category):
    """A new named scope capped by its caller's already-running deadline."""
    prior = CURRENT.get()
    active = Budget(seconds=seconds, session=prior.session if prior else None,
                    category=category)
    if prior is not None:active.deadline=min(active.deadline,prior.deadline)
    import sys
    native=getattr(sys,'_aieb_native_prestart',None)
    if prior is None and native is not None and not native.get('first_budget_consumed'):
        active.deadline=min(active.deadline,native['deadline'])
        native['first_budget_consumed']=True
    token=CURRENT.set(active)
    try:
        active.poll()
        yield active
        active.poll()
    finally:CURRENT.reset(token)



def deadline_poll():
    """Deadline-only observation; never an additional guard/pulse callback."""
    active = CURRENT.get()
    if active is not None and getattr(active,'_deadline_invalid',False):
        raise HealthFailure('DEADLINE_SCOPE_CHANGED')
    if active is not None and time.monotonic() >= active.deadline:
        raise HealthFailure('CHECK_TIMEOUT')


@contextmanager
def tighten_deadline(end):
    """Temporarily expose an existing phase end on its actual owning Budget."""
    import os, threading
    active = CURRENT.get()
    if active is None or type(end) not in (float, int) or not math.isfinite(end):
        raise HealthFailure('DEADLINE_OWNER_REQUIRED')
    saved = active.deadline
    limit = min(saved, end)
    owner = (os.getpid(), threading.get_ident())
    stack = getattr(active, '_deadline_scopes', None)
    if stack is None:
        stack = active._deadline_scopes = []
    marker = object()
    stack.append(marker)
    active.deadline = limit
    primary = None
    try:
        active.poll()
        yield active
        active.poll()
    except BaseException as error:
        primary = error
        raise
    finally:
        valid = (CURRENT.get() is active and owner == (os.getpid(), threading.get_ident())
                 and active.deadline == limit and stack and stack[-1] is marker)
        if valid:
            stack.pop()
            active.deadline = saved
        else:
            active._deadline_invalid = True
            active.deadline = limit
            # A corrupted lifetime never restores a larger allowance.
            error = HealthFailure('DEADLINE_SCOPE_CHANGED')
            if primary is None:
                raise error
            primary.add_note(str(error))


def hash_file(path):
    """Complete SHA256 with bounded observations; no successful-check cache."""
    import hashlib
    deadline_poll()
    result = hashlib.sha256()
    with path.open('rb', buffering=0) as stream:
        while True:
            deadline_poll()
            block = stream.read(1024 * 1024)
            deadline_poll()
            if not block:
                break
            result.update(block)
    deadline_poll()
    return result.hexdigest()


def bounded(fn):
    @wraps(fn)
    def call(*args, **kwargs):
        with budget():
            return fn(*args, **kwargs)
    return call


class Session:
    def __init__(self, domain, stopped, publish):
        self.domain, self.stopped, self.publish = domain, stopped, publish
        self.instance = str(uuid.uuid4())
        self.envelope = dict(domain.envelope)
        self.last_mono, self.last_wall = time.monotonic(), time.time()
        self.progress = self.last_mono
        self.progress_at = now()
        self.sequence = 0
        self.last_pulse = 0
        self._publication_attempt = 0
        self._publication_receipt = None
        self._publishing = False
        self._publication_failure = None
        self.success = None
        self.success_at = None
        self.check = {'state': 'INCOMPLETE', 'start': None, 'end': None}
        self.operation = None
        self.fault = None
        self.phases = {}
        # Diagnostic observations never grant authority or discharge ownership.
        # Retain the earliest failure and the first control failure separately:
        # a prior recoverable dependency error must not obscure a later hold.
        self.diagnostics = {'schema':1, 'first_failure':None, 'control_failure':None,
                            'latest_failure':None, 'secondary':[], 'contention_count':0}
        # Bounded in-instance history; later success cannot erase a stale gap.
        self.dependency_history = {'schema':1,'instance_id':self.instance,
            'first_success_mono':None,'last_success_mono':None,'max_gap_seconds':0.,
            'over_limit_count':0,'last_over_limit':None}

    def guard(self):
        mono, wall = time.monotonic(), time.time()
        dm, dw = mono-self.last_mono, wall-self.last_wall
        self.last_mono, self.last_wall = mono, wall
        if dm < 0 or dm > HEARTBEAT_LIMIT or abs(dw-dm) > 2:
            self.fault = 'CLOCK_OR_SUSPEND_GAP'
        if self.stopped() or self.domain.stopping:
            raise HealthFailure('CANCELLED')
        if self.domain.envelope != self.envelope or self.domain.closed:
            raise HealthFailure('INSTANCE_INVALID')
        if self.fault:
            raise HealthFailure(self.fault)
        poll=getattr(self.domain,'control_poll',None)
        if poll:poll()

    def advance(self):
        self.guard()
        self.progress, self.progress_at = time.monotonic(), now()
        self.sequence += 1

    def pulse(self):
        # Called by the SAME writer while bounded I/O waits; no ticker thread.
        if time.monotonic()-self.last_pulse >= 2:
            self._publish_checked()

    def _publish_checked(self):
        """One synchronous attempt; a visible replacement may still fail.

        Only a genuine matching status return creates a receipt. Generic
        Session publishers may return None but cannot qualify namespace reads.
        Completion is private accounting, never a timestamp written into status.
        """
        if self._publishing:
            raise HealthFailure('RECURSIVE_STATUS_PUBLICATION')
        active = CURRENT.get()
        deadline = active.deadline if active is not None else None
        if deadline is not None and time.monotonic() >= deadline:
            raise HealthFailure('CHECK_TIMEOUT')
        publisher, domain = self.publish, self.domain
        instance, envelope = self.instance, dict(self.envelope)
        config = getattr(getattr(domain, 'admission', None), 'config', {})
        revision, source = config.get('revision'), config.get('source_sha256')
        self._publication_attempt += 1
        sequence = self._publication_attempt
        self._publication_receipt = None
        self._publishing = True
        start = time.monotonic()
        try:
            summary = publisher()
            completed = time.monotonic()
            if CURRENT.get() is not active or (active is not None and active.deadline != deadline):
                raise HealthFailure('PUBLICATION_BUDGET_CHANGED')
            if deadline is not None and completed >= deadline:
                raise HealthFailure('CHECK_TIMEOUT')
            if summary is not None:
                sample = summary.get('health', {}).get('sample_mono') if isinstance(summary, dict) else None
                if not (all(type(x) in (int, float) and math.isfinite(x) for x in (start, sample, completed))
                        and start <= sample <= completed and self.publish is publisher
                        and self.domain is domain and self.instance == instance
                        and self.envelope == domain.envelope == envelope
                        and config.get('revision') == revision and config.get('source_sha256') == source
                        and summary.get('domain') == envelope and summary.get('revision') == revision
                        and summary.get('source_sha256') == source
                        and summary.get('health', {}).get('instance_id') == instance):
                    raise HealthFailure('STATUS_PUBLICATION_IDENTITY')
                self._publication_receipt = _Publication(sequence, self, domain, publisher,
                    active, deadline, instance, envelope, revision, source, start, sample, completed)
            # Anchor the cadence at the attempted write's start only after the
            # complete callback returned; a failure never earns a fresh period.
            self.last_pulse = start
            return self._publication_receipt
        except BaseException as error:
            self._publication_receipt = None
            self._publication_failure = {'sequence': sequence, 'start': start,
                'observed': time.monotonic(), 'returned_successfully': False,
                'visibility': 'UNKNOWN_OR_REPLACED', 'error_type': type(error).__name__}
            raise
        finally:
            self._publishing = False

    def begin(self):
        self.guard()
        self.check = {'state': 'INCOMPLETE', 'start': now(), 'end': None,
                      'start_mono': time.monotonic(), 'instance_id': self.instance}

    def complete(self):
        self.guard()
        if time.monotonic()-self.check['start_mono'] >= CHECK_LIMIT:
            raise HealthFailure('CHECK_TIMEOUT')
        self.advance()
        completed=time.monotonic();history=self.dependency_history
        if self.success is None:history['first_success_mono']=completed
        else:
            gap=completed-self.success
            history['max_gap_seconds']=max(history['max_gap_seconds'],gap)
            if gap>DEPENDENCY_LIMIT:
                history['over_limit_count']+=1
                history['last_over_limit']={'from_mono':self.success,'to_mono':completed,'seconds':gap}
        self.success, self.success_at = completed, now()
        history['last_success_mono']=completed
        self.check.update(state='SUCCESS', end=self.success_at)

    def failed(self, error):
        self.record_failure(error, operation='DEPENDENCY_CHECK')
        self.check.update(state=getattr(error, 'code', 'FAILED'), end=now())

    def record_failure(self, error, *, operation, control=False, secondary=False):
        """Bounded classifications only: no exception text, argv, output or paths."""
        from .fault_control import ControlInterrupt
        code=getattr(error,'code',None)
        known={'CANCELLED','CHECK_TIMEOUT','OPERATION_TIMEOUT','CLOCK_OR_SUSPEND_GAP',
               'INSTANCE_INVALID','DEPENDENCY_STALE','CORE_STALLED','DEPENDENCY_INCOMPLETE'}
        classification=(code if isinstance(code,str) and code in known else
            'CONTROL_PAUSE' if isinstance(error,ControlInterrupt) else
            'FILE_ACCESS_DENIED' if isinstance(error,PermissionError) else
            'FILE_NOT_FOUND' if isinstance(error,FileNotFoundError) else
            'OS_ERROR' if isinstance(error,OSError) else
            'STATE_REJECTED' if isinstance(error,Rejected) else 'UNEXPECTED_ERROR')
        active=CURRENT.get()
        phase=active.category if active and active.session is self else None
        value={'at':now(),'mono':time.monotonic(),'classification':classification,
               'operation':operation if operation in {'CONTROL_HOLD_READ','CONTROL_PENDING',
                   'CONTROL_IDLE_READ','CONTROL_READY_WAIT','DEPENDENCY_CHECK','RUNNER_TICK',
                   'CHILD_SPAWN','CHILD_SETUP','CHILD_POLL','CHILD_WAIT','CHILD_POSTCHECK',
                   'CHILD_CLEANUP','CHILD_ADVANCE','STATUS_WRITE'} else 'OTHER',
               'phase':phase if phase in {'DEPENDENCY','CORE','PREFLIGHT'} else 'OUTSIDE_TRAVERSAL',
               'errno':error.errno if isinstance(error,OSError) and type(error.errno) is int else None,
               'child_operation':{k:v for k,v in (self.operation or {}).items()
                   if k in {'category','start_mono','state','launched','phase'}}}
        # Follow explicit causal links only, with a fixed bound and cycle guard.
        # Class names and errno are allowlisted; messages/paths are never copied.
        import json
        causes=[];seen={id(error)};cause=error.__cause__
        for _ in range(4):
            if cause is None or id(cause) in seen:break
            seen.add(id(cause))
            kind=('UTF8_DECODE_ERROR' if isinstance(cause,UnicodeDecodeError) else
                  'JSON_SYNTAX_ERROR' if isinstance(cause,json.JSONDecodeError) else
                  'FILE_ACCESS_DENIED' if isinstance(cause,PermissionError) else
                  'FILE_NOT_FOUND' if isinstance(cause,FileNotFoundError) else
                  'OS_ERROR' if isinstance(cause,OSError) else
                  'STATE_REJECTED' if isinstance(cause,Rejected) else 'OTHER_CAUSE')
            causes.append({'classification':kind,'errno':cause.errno if isinstance(cause,OSError)
                           and type(cause.errno) is int and 0<=cause.errno<=2147483647 else None})
            cause=cause.__cause__
        value['causes']=causes
        if secondary:
            if len(self.diagnostics['secondary'])<4:self.diagnostics['secondary'].append(value)
            return
        if self.diagnostics['first_failure'] is None:self.diagnostics['first_failure']=value
        if control and self.diagnostics['control_failure'] is None:self.diagnostics['control_failure']=value
        self.diagnostics['latest_failure']=value

    def control_contention(self):
        self.diagnostics['contention_count']=min(2147483647,self.diagnostics['contention_count']+1)

    def require_dependency(self):
        self.guard()
        if self.success is None or not 0 <= time.monotonic()-self.success <= DEPENDENCY_LIMIT:
            raise HealthFailure('DEPENDENCY_STALE')
        if not 0 <= time.monotonic()-self.progress <= CHECK_LIMIT:
            raise HealthFailure('CORE_STALLED')
        if self.check['state'] != 'SUCCESS':
            raise HealthFailure('DEPENDENCY_INCOMPLETE')

    def record(self):
        mono = time.monotonic()
        active=CURRENT.get()
        active_phase={'category':active.category,'elapsed_seconds':mono-active.started,'reads':dict(active.reads)} if active and active.session is self and active.category in ('DEPENDENCY','CORE','PREFLIGHT') else None
        operation = dict(self.operation) if self.operation else None
        if operation:
            operation['elapsed'] = (operation.get('end_mono') or mono)-operation['start_mono']
        return {'schema': 1, 'instance_id': self.instance, 'sample_mono': mono,
                'core_progress_mono': self.progress, 'core_progress_at': self.progress_at,
                'core_sequence': self.sequence, 'dependency_success_mono': self.success,
                'check': dict(self.check), 'operation': operation, 'clock_fault': self.fault,
                'dependency_history':{**self.dependency_history,'last_over_limit':dict(self.dependency_history['last_over_limit']) if self.dependency_history['last_over_limit'] else None},
                'active_phase':active_phase,
                'diagnostics':copy.deepcopy(self.diagnostics),
                'phases':{k:{**v,'reads':dict(v['reads'])} for k,v in self.phases.items()},
                'stopping': self.stopped() or self.domain.stopping,
                'control_held': getattr(self.domain,'control_held',lambda:False)()}


def assess(sample, *, monotonic=None, wall=None):
    """Evaluate a single status without accepting a prior process instance."""
    mono = time.monotonic() if monotonic is None else monotonic
    wall = time.time() if wall is None else wall
    import datetime as dt
    failed = []
    health = sample.get('health', {})
    comparisons = {}
    for name, field, limit in [('heartbeat', 'sample_mono', HEARTBEAT_LIMIT),
                              ('dependency', 'dependency_success_mono', DEPENDENCY_LIMIT),
                              ('core_progress', 'core_progress_mono', CHECK_LIMIT)]:
        stamp = health.get(field)
        age = mono-stamp if type(stamp) in (int, float) else None
        passed = age is not None and 0 <= age <= limit
        comparisons[name] = {'age_seconds': age, 'limit_seconds': limit, 'passed': passed}
        if not passed: failed.append(name)
    # UTC additionally detects suspended monotonic clocks and cross-clock drift.
    try:
        utc_age = wall-dt.datetime.fromisoformat(sample['at'].replace('Z', '+00:00')).timestamp()
        if not 0 <= utc_age <= HEARTBEAT_LIMIT or abs(utc_age-comparisons['heartbeat']['age_seconds']) > 2:
            failed.append('wall_clock')
    except (KeyError, TypeError, ValueError):
        failed.append('wall_clock')
    try: uuid.UUID(health['instance_id'])
    except (KeyError, TypeError, ValueError, AttributeError): failed.append('instance_id')
    if health.get('schema') != 1: failed.append('health_schema')
    if health.get('stopping'): failed.append('stopping')
    if health.get('control_held'): failed.append('control_held')
    if health.get('clock_fault'): failed.append('clock_fault')
    check = health.get('check', {})
    if check.get('state') not in ('SUCCESS', 'INCOMPLETE'): failed.append('check_failed')
    if check.get('instance_id') != health.get('instance_id'): failed.append('check_instance')
    if check.get('state') == 'INCOMPLETE':
        start = check.get('start_mono')
        if type(start) not in (float, int) or not 0 <= mono-start < CHECK_LIMIT: failed.append('check_deadline')
    operation = health.get('operation')
    if operation and operation.get('state') == 'INCOMPLETE':
        started = operation.get('start_mono')
        if type(started) not in (float, int) or not 0 <= mono-started < OPERATION_LIMIT:
            failed.append('operation_deadline')
    return {'healthy': not failed, 'failed_fields': failed, 'comparisons': comparisons,
            'instance_id': health.get('instance_id'), 'check': check,
            'operation': health.get('operation'), 'core_sequence': health.get('core_sequence'),
            'diagnostics':copy.deepcopy(health.get('diagnostics')),
            'core_progress_at': health.get('core_progress_at'),
            'last_success_at': sample.get('dependency_success_at')}


def dependency_window(health, *, start, previous=None):
    """Continuous observation needs interval evidence, not only point freshness.

    Old status bytes without this history remain truthful historical samples;
    they cannot prove a new continuous observation. Prior gaps ending before the
    new window are allowed; a counter increase or overlapping gap is not.
    """
    import math
    h=health.get('dependency_history')
    def number(x):return type(x) in (int,float) and math.isfinite(x)
    if not isinstance(h,dict):raise HealthFailure('DEPENDENCY_HISTORY_UNAVAILABLE')
    first,last,maximum=h.get('first_success_mono'),h.get('last_success_mono'),h.get('max_gap_seconds')
    count=h.get('over_limit_count');gap=h.get('last_over_limit')
    valid=(h.get('schema')==1 and h.get('instance_id')==health.get('instance_id') and
           all(number(x) for x in (first,last,maximum,health.get('sample_mono'))) and 0<=first<=last==health.get('dependency_success_mono')<=health.get('sample_mono',float('-inf')) and
           maximum>=0 and type(count) is int and count>=0)
    if count==0:valid=valid and gap is None and maximum<=DEPENDENCY_LIMIT
    else:
        valid=valid and isinstance(gap,dict)
        if valid:
            a,b,seconds=gap.get('from_mono'),gap.get('to_mono'),gap.get('seconds')
            valid=all(number(x) for x in (a,b,seconds)) and first<=a<b<=last and seconds==b-a and DEPENDENCY_LIMIT<seconds<=maximum
    if not valid:raise HealthFailure('DEPENDENCY_HISTORY_INVALID')
    if previous is not None:
        if h['instance_id']!=previous['instance_id'] or first!=previous['first_success_mono'] or last<previous['last_success_mono'] or maximum<previous['max_gap_seconds'] or count<previous['over_limit_count']:
            raise HealthFailure('DEPENDENCY_HISTORY_REGRESSED')
        if count>previous['over_limit_count']:raise HealthFailure('DEPENDENCY_INTERVAL')
        if gap!=previous['last_over_limit']:raise HealthFailure('DEPENDENCY_HISTORY_REGRESSED')
    if gap and gap['to_mono']>=start:raise HealthFailure('DEPENDENCY_INTERVAL')
    return dict(h)
