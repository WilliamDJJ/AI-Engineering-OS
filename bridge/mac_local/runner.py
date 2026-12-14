"""Foreground domain runner and gated, pinned LaunchAgent entry point."""
from __future__ import annotations
import argparse
import os
import plistlib
import signal
import sys
import time
import datetime as dt
from pathlib import Path
from .domain import Domain, GateClosed, OwnedTree, identity
from .local import Rejected, now
from .provider import ScopedProvider
from .testing import FakeCLI
from .health import Session, budget, CHECK_LIMIT, DEPENDENCY_LIMIT
from .fault_control import Journal, ControlInterrupt, binding, PRECOMMIT
from .workflow import Workflow, UnknownOutcome, DispatchStopped
from .protocol.errors import BridgeError
from .protocol.rendering import canonical_json_bytes


def launchagent_bytes(domain, *, interpreter, program, config, cwd, logs):
    from .installation import argv as service_argv
    domain.check()
    paths = [Path(x) for x in (interpreter,config,cwd,logs)]
    if not all(x.is_absolute() for x in paths):
        raise Rejected('Pinned absolute lifecycle paths required')
    from . import platform_service as platform
    label = platform.label(domain.admission.config)
    return platform.encode(domain.admission.config,{'Label':label,'ProgramArguments':service_argv(domain.admission.config,config),
        'WorkingDirectory':str(Path(cwd)),'RunAtLoad':True,'KeepAlive':True,'ThrottleInterval':30,
        'StandardOutPath':str(Path(logs)/'stdout.log'),'StandardErrorPath':str(Path(logs)/'stderr.log'),
        'ProcessType':'Background'})


def activate_service(domain, config_path=None, milestone_refs=None, *, boundary=None):
    if config_path is None or milestone_refs is None:
        raise GateClosed('Requires admitted config and actual M2/M3 review receipts')
    from .lifecycle import Lifecycle
    lifecycle=Lifecycle(domain,config_path,boundary=boundary)
    lifecycle.install(milestone_refs)
    return lifecycle.operation('bootstrap')


class Runner:
    def __init__(self, domain, workflow):
        if domain.read_only:raise GateClosed("Read view cannot construct a Runner")
        self.domain, self.workflow = domain,workflow
        self.stopping = False
        self.last_health=0; self.health_at=None; self.failures=0; self.next_retry=0; self.last_error=None
        self.process_start=None;self.boot_identity=None
        self.dependency_retry=0;self.dependency_failures=0;self.dependency_error=None
        self.request_cursor=None;self.request_retry={};self.request_errors={};self.request_failures={}
        self.schedule_reason='INITIAL' 
        self.workflow.stop_requested = lambda: self.stopping
        self.health = Session(domain, lambda:self.stopping, lambda:self._status([],False))
        self.control=Journal(domain.tree);self.control_held=False;self.control_waiting=False;self.last_control_poll=0;self.control_request=None
        if domain.admission and domain.admission.evolved:
            self.control.require_legacy_retired()
            domain.control_poll=self.poll_control
            domain.control_effect_guard=self.control_guard
            domain.control_dispatch=self.control_dispatch
            domain.control_held=lambda:self.control_held
            domain.recovery_instance=self.control_target
            domain.recovery_session=self.health
            from .fs_identity import persistent
            domain.recovery_config_object=persistent(Path(domain.admission.config['config_path']))

    def stop(self, *_):
        self.stopping = True
        self.domain.stopping = True

    def tick(self):
        if self.domain.admission and self.domain.admission.evolved:return self.evolved_tick()
        self.domain.check()
        errors = []
        handoffs = {}
        # Sole queue = admitted SQLite requests; no filesystem/workspace scan.
        for row in self.domain.store.db.execute('SELECT id FROM requests ORDER BY id').fetchall():
            if self._relay_owned_request(row['id']):continue
            if self.stopping:
                break
            try:
                self.workflow.stage = 'PUBLICATION'
                self.workflow.publish(row['id'])
                self.workflow.stage = 'HANDOFF_READBACK'
                handoffs[row['id']] = self.workflow.capture_handoff(row['id'])
            except (Rejected,BridgeError,TimeoutError,ValueError,TypeError,KeyError) as error:
                # A corrupt/changed domain is fatal; only request-local failures
                # are isolated so healthy registered requests can still advance.
                self.domain.check()
                reason = ('STOP_REQUESTED' if isinstance(error,DispatchStopped) else
                          'HANDOFF_CONFLICT' if type(error).__name__ == 'HandoffConflictError' else
                          'OUTCOME_UNKNOWN' if isinstance(error,(UnknownOutcome,TimeoutError)) else
                          'REQUEST_PROTOCOL_REJECTED')
                diagnostic={'request_id':row['id'],'state':'HELD','stage':self.workflow.stage,'reason':reason}
                errors.append(diagnostic)
                raw=canonical_json_bytes(diagnostic).decode()
                prior=self.domain.store.db.execute("SELECT data FROM events WHERE kind='REQUEST_HELD' AND key=? ORDER BY seq DESC LIMIT 1",(row['id'],)).fetchone()
                if prior is None or prior[0]!=raw:
                    with self.domain.store.db:
                        self.domain.store.event('REQUEST_HELD',row['id'],diagnostic)
        summary = {'at':now(),'pid':os.getpid(),'domain':self.domain.envelope,
                   'lock_identity':self.domain.lock_identity,
                   'requests':self.domain.store.db.execute('SELECT count(*) FROM requests').fetchone()[0],
                   'effects':self.domain.store.db.execute('SELECT count(*) FROM effects').fetchone()[0],
                   'unknown':self.domain.store.db.execute("SELECT count(*) FROM effects WHERE disposition='OUTCOME_UNKNOWN'").fetchone()[0],
                   'errors':errors,'mode':self.domain.mode}
        if self.domain.admission:summary.update(self.domain.admission.applicability)
        self.domain.tree.write('runner-status.json',canonical_json_bytes(summary),replace=True)
        # Call-local validated projections, never a persisted authority cache.
        return {**summary, 'handoffs': handoffs}

    def dependency_due(self):
        return max(self.dependency_retry, self.health.success+5 if self.health.success is not None else 0)

    def _relay_owned_request(self,request_id):
        # The durable import owns its continuation even when transport is held
        # or absent. Plain publication cannot replace SiteSession's control and
        # exact native-operation preparation after an interruption.
        from .conversation import effect_link
        link=effect_link(self.domain,request_id+':create')
        return bool(link and self.domain.store.db.execute(
            "SELECT 1 FROM events WHERE kind='RELAY_IMPORT' AND key=? LIMIT 1",
            (link['submission_id'],)).fetchone())

    def _ordinary_request_ids(self):
        return [r['id'] for r in self.domain.store.db.execute('SELECT id FROM requests ORDER BY id').fetchall()
                if not self._relay_owned_request(r['id'])]

    def request_unit(self, request_id):
        if self._relay_owned_request(request_id):raise Rejected('Relay-owned request requires its durable Site consumer')
        # Fetch actual authority, row and projections on every visit. The cursor
        # grants neither authority nor an exactly-once remote-effect claim.
        from .completed_unit import subject, validate
        row,tree=subject(self.domain,self.workflow,request_id)
        if row['phase']=='COMPLETED' and (row['handoff'] or self.domain.admission.is_canary(row['id'])):
            validate(self.domain,row,tree)
        else:
            self.workflow.publish(row['id'])
            if not self.domain.admission.is_canary(row['id']):self.workflow.capture_handoff(row['id'])

    def evolved_tick(self):
        self.domain.effect_guard = self.health.require_dependency
        if self.sync_hold():return self._status([{'reason':'CONTROL_HELD'}],True)
        from .lifecycle import process_identity
        phase='PREFLIGHT';request_id=None
        try:
            with budget(session=self.health,category=phase):
                self.domain.check()
                if self.process_start is None:
                    self.process_start=process_identity(os.getpid())
                    from .platform_service import boot_identity
                    self.boot_identity=boot_identity()
                    if not self.boot_identity:raise Rejected('Boot identity unavailable')
                self.health.advance()
            if time.monotonic()>=self.dependency_due():
                phase='DEPENDENCY';self.schedule_reason='DEPENDENCY_DUE'
                self.health.begin()
                try:
                    with budget(session=self.health,category=phase):
                        self.domain.check()
                        self.domain.admission.recheck();self.health.advance()
                        keys=[r['key'] for r in self.domain.store.db.execute('SELECT key FROM projects ORDER BY key').fetchall()]
                        with self.workflow.provider.dependency_context(self.health):
                            self.workflow.provider.check_all_routing(keys)
                        self.health.advance()
                    self.health.complete()
                    self.last_health=self.health.success;self.health_at=self.health.success_at
                    self.dependency_error=None;self.dependency_failures=0;self.dependency_retry=0
                    # Publish the real completed dependency before unrelated
                    # scheduling/request work. Controllers still authenticate
                    # fresh identity, locks and health; this is only a hint.
                    # Persistence failure invalidates this dependency attempt.
                    self._status([],True)
                except BaseException as error:
                    self.health.failed(error);raise
            # One atomic request unit, then yield to control and dependency due
            # time. Sorted circular cursor survives refresh without starving IDs
            # after a held/expensive request. Restart revalidates from the start.
            phase='CORE'
            from .maintenance_recovery import pending_runtime
            with budget(session=self.health,category='RECOVERY_SCHEDULING'):
                recovery_pending=pending_runtime(self.domain)
            if recovery_pending:
                self.schedule_reason='RECOVERY_READINESS_ONLY'
            elif self.health.check['state']=='SUCCESS':
                ids=self._ordinary_request_ids()
                for state in (self.request_retry,self.request_errors,self.request_failures):
                    for key in list(state):
                        if key not in ids:del state[key]
                ordered=[i for i in ids if self.request_cursor is None or i>self.request_cursor]+[i for i in ids if self.request_cursor is not None and i<=self.request_cursor]
                request_id=next((i for i in ordered if self.request_retry.get(i,0)<=time.monotonic()),None)
                relay=getattr(self.domain,'relay_session',None)
                relay_turn=relay is not None and time.monotonic()>=relay.due and (request_id is None or not getattr(self,'last_relay_unit',False))
                if relay_turn:
                    self.last_relay_unit=True;self.schedule_reason='RELAY_UNIT'
                    remaining=DEPENDENCY_LIMIT-(time.monotonic()-self.last_health)
                    with budget(session=self.health,category='RELAY',seconds=min(10,remaining)):
                        self.health.require_dependency()
                        try:
                            connection=getattr(relay,'connection',None)
                            renewed=connection.prepare_unit() if connection is not None else False
                            if not renewed:relay.tick()
                            self.relay_error=None
                        except ControlInterrupt:raise
                        except (Rejected,OSError,TimeoutError) as error:
                            if hasattr(relay,'record_failure'):relay.record_failure(error)
                            self.relay_error='RELAY_HELD'
                        self.health.advance()
                    request_id=None
                elif request_id is not None:
                    self.last_relay_unit=False
                    self.request_cursor=request_id;self.schedule_reason='REQUEST_UNIT'
                    remaining=DEPENDENCY_LIMIT-(time.monotonic()-self.last_health)
                    with budget(session=self.health,category=phase,seconds=min(CHECK_LIMIT,remaining)):
                        self.health.require_dependency()
                        self.request_unit(request_id);self.health.advance()
                    self.request_retry[request_id]=time.monotonic()+5
                    self.request_errors.pop(request_id,None);self.request_failures.pop(request_id,None)
                else:self.schedule_reason='REQUEST_BACKOFF_OR_IDLE'
            else:self.schedule_reason='DEPENDENCY_BACKOFF'
            self.health.advance()  # completed unit or deliberate bounded idle
        except ControlInterrupt as error:
            self.health.record_failure(error,operation='RUNNER_TICK')
            self.idle_fault_boundary();self.dependency_error='CONTROL_HELD'
        except (Rejected,BridgeError,TimeoutError,ValueError,TypeError,KeyError,OSError) as error:
            # Identity contradictions remain fatal; no automatic adoption/reset.
            self.health.record_failure(error,operation='RUNNER_TICK')
            with budget(session=self.health,category='PREFLIGHT'):self.domain.check()
            reason=getattr(error,'code','DEPENDENCY_OR_REQUEST_HELD')
            if phase=='CORE' and request_id is not None:
                count=self.request_failures.get(request_id,0)+1;self.request_failures[request_id]=count
                self.request_errors[request_id]=reason
                self.request_retry[request_id]=time.monotonic()+min(60,5*2**min(count-1,4))
            else:
                self.dependency_failures+=1;self.dependency_error=reason
                self.dependency_retry=time.monotonic()+min(5,2**min(self.dependency_failures-1,3))
            self.schedule_reason=phase+'_HELD'
        self.next_retry=min(self.request_retry.values(),default=time.monotonic()+5)
        self.last_error=self.dependency_error or next(iter(self.request_errors.values()),None)
        errors=([{'reason':self.dependency_error}] if self.dependency_error else [])+[
            {'request_id':key,'reason':reason} for key,reason in self.request_errors.items()]
        return self._status(errors,True)

    def wake_delay(self, interval):
        if self.control_held:return interval
        deadlines=[self.dependency_due()]
        if self.health.check['state']=='SUCCESS':
            ids=self._ordinary_request_ids()
            deadlines.extend(self.request_retry.get(i,0) for i in ids)
        relay=getattr(self.domain,'relay_session',None)
        if relay is not None:deadlines.append(relay.due)
        return min(interval,max(0,min(deadlines)-time.monotonic()))

    def _status(self,errors,idle):
        from . import __version__
        summary={'version':__version__,'at':now(),'pid':os.getpid(),'process_identity':self.process_start,'boot_identity':self.boot_identity,'domain':self.domain.envelope,
          'lock_identity':self.domain.lock_identity,'revision':self.domain.admission.config['revision'],
          'source_sha256':self.domain.admission.config['source_sha256'],'mode':self.domain.mode,'idle':idle,
          'scheduling':{'reason':getattr(self,'schedule_reason','LEGACY_FIXTURE'),'dependency_due_in_seconds':max(0,self.dependency_due()-time.monotonic()) if hasattr(self,'dependency_retry') else None},
          'health':self.health.record(),'dependency_success_at':self.health_at,'last_error':self.last_error,'next_retry_seconds':max(0,self.next_retry-time.monotonic()),
          'requests':self.domain.store.db.execute('SELECT count(*) FROM requests').fetchone()[0],
          'effects':self.domain.store.db.execute('SELECT count(*) FROM effects').fetchone()[0],
          'unknown':self.domain.store.db.execute("SELECT count(*) FROM effects WHERE disposition!='COMMITTED'").fetchone()[0],
          'held':len(errors),'errors':errors}
        try:self.domain.tree.write('runner-status.json',canonical_json_bytes(summary),replace=True)
        except (Rejected,OSError) as error:
            self.health.record_failure(error,operation='STATUS_WRITE',
                                       secondary=self.health.diagnostics['first_failure'] is not None)
            raise
        return summary

    def control_target(self):
        return binding({'domain':self.domain.envelope,'revision':self.domain.admission.config['revision'],
            'source_sha256':self.domain.admission.config['source_sha256'],'pid':os.getpid(),
            'process_identity':self.process_start,'boot_identity':self.boot_identity,
            'health':{'instance_id':self.health.instance}})

    def control_instance(self):
        return {'domain':self.domain.envelope,'instance_id':self.health.instance}

    def sync_hold(self):
        try:record=self.control.hold(self.control_instance())
        except Rejected as error:
            if isinstance(error.__cause__,BlockingIOError):self.health.control_contention()
            else:
                self.control_held=True
                self.health.record_failure(error,operation='CONTROL_HOLD_READ',control=True)
            return self.control_held
        except OSError as error:
            self.control_held=True
            self.health.record_failure(error,operation='CONTROL_HOLD_READ',control=True)
            return True
        if record:
            self.control_held=True;self.control_request=record['request_id']
        return self.control_held

    def control_guard(self):
        if self.sync_hold():raise ControlInterrupt('This instance must remain held')
        self.control.assert_dispatch_allowed(self.control_instance(),domain=self.domain)

    def control_dispatch(self):
        from contextlib import contextmanager
        @contextmanager
        def admission():
            if self.control_held:raise ControlInterrupt('This instance must remain held')
            with self.control.dispatch(self.control_instance(),domain=self.domain):
                # Only the sole writer can prepare this instance. During a
                # committed mutation, its control poll cannot recursively enter
                # this lock. Stop/health deadlines remain active in OwnedChild.
                self.domain.control_dispatching=True
                try:yield
                finally:self.domain.control_dispatching=False
        return admission()

    def prepare_control(self, pending, target):
        record=self.control.preparing(pending['request_id'],target)
        if record.get('hold_committed') and record['target']==target:
            self.control_held=True;self.control_request=record['request_id']
            return True
        if record['state'] in {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN'}:
            self.control_held=True  # no new-instance work through uncertain effect
            return True
        return False  # cancellation won before interruption commitment

    def poll_control(self):
        if self.control_waiting or getattr(self.domain,'control_dispatching',False):return
        from .fault_control import held_control_value, UNRESOLVED
        held=held_control_value(self.domain.tree)
        if held is not None:
            # The exact descriptor/value is already owned on this stack. Never
            # reacquire its flock or suppress clock/stop/heartbeat checks.
            target=self.control_target() if self.process_start else None
            for record in held['requests'].values():
                if record.get('hold_committed') and self.control.same_instance(record,self.control_instance()):
                    self.control_held=True;self.control_request=record['request_id']
                    raise ControlInterrupt('This instance must remain held')
                if record['state'] in UNRESOLVED and (record['target']==target or
                        record['state'] in {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN'}):
                    # Refuse this read now; normal idle control processing makes
                    # any PREPARING commitment under a fresh lock after release.
                    raise ControlInterrupt('Pending control interrupts held validation')
            return
        try:
            with self.control.poll_view():
                if self.sync_hold():
                    raise ControlInterrupt('This instance must remain held')
                if not self.process_start or time.monotonic() - self.last_control_poll < .05:
                    return
                self.last_control_poll = time.monotonic()
                target = self.control_target()
                pending = self.control.pending(target)
            # A separate fresh acquisition arbitrates cancellation vs PREPARING.
            if pending and self.prepare_control(pending,target):
                raise ControlInterrupt('Committed hold; quiesce owned child before READY')
        except ControlInterrupt:
            raise
        except Rejected as error:
            if isinstance(error.__cause__,BlockingIOError):
                self.health.control_contention();return
            self.control_held=True
            self.health.record_failure(error,operation='CONTROL_PENDING',control=True)
            raise
        except OSError as error:
            self.control_held=True
            self.health.record_failure(error,operation='CONTROL_PENDING',control=True)
            raise

    def idle_fault_boundary(self):
        if not self.process_start or self.control_waiting:return
        target=self.control_target()
        try:
            if not self.sync_hold():
                pending=self.control.pending(target)
                if not pending:return
                if self.stopping or self.domain.stopping:
                    self.control.cancel(pending['request_id'],'NORMAL_STOP_REQUESTED');return
                if not self.prepare_control(pending,target):return
            rid=self.control_request
            if rid is None:return  # failed-write/unknown-tail conservative hold
            record=self.control.inspect(rid)
            if record['state'] not in PRECOMMIT or record['target']!=target:return
        except Rejected as error:
            if isinstance(error.__cause__,BlockingIOError):self.health.control_contention()
            else:
                self.control_held=True
                self.health.record_failure(error,operation='CONTROL_IDLE_READ',control=True)
            return
        except OSError as error:
            self.control_held=True
            self.health.record_failure(error,operation='CONTROL_IDLE_READ',control=True)
            return
        # The obligation already exists. Child finally/reaping cannot remove it.
        self.control_waiting=True;self.last_error='CONTROL_PREPARED'
        try:
            last_status=0
            record=self.control.ready(rid,target,children=getattr(self.domain,'owned_children',0),
                                      transaction=self.domain.store.db.in_transaction)
            while record['state'] in PRECOMMIT|{'SIGNAL_COMMITTED'} and record['target']==target:
                if self.stopping:
                    self.control.cancel(rid,'NORMAL_STOP_REQUESTED');break
                if record['state']=='SIGNAL_COMMITTED' and not self.control.valid(record):
                    self.control.result(rid,{'exit_type':'UNCONFIRMED','mechanism':'COMMITTED_CONTROLLER_TAIL_ABANDONED'});break
                if time.monotonic()-last_status>=2:
                    self._status([{'reason':'CONTROL_PREPARED'}],True);last_status=time.monotonic()
                time.sleep(.05)
                try:record=self.control.inspect(rid)
                except Rejected as error:
                    if isinstance(error.__cause__,BlockingIOError):
                        self.health.control_contention();continue
                    raise
        except (Rejected,OSError) as error:
            self.health.record_failure(error,operation='CONTROL_READY_WAIT',control=True)
            self.last_error='CONTROL_WRITE_OR_IDENTITY_FAILURE'
        finally:
            self.control_waiting=False
            self.last_error='CONTROL_HELD'
        # No resume: only normal containment/new-instance admission recovers.

    def serve(self, *, interval=1, samples=None):
        if not 0.05 <= interval <= 60:
            raise Rejected('Invalid bounded backoff')
        if self.domain.admission and self.domain.admission.evolved and interval>5:
            raise Rejected('Evolved runner polling interval must be at most five seconds')
        old = {s:signal.signal(s,self.stop) for s in (signal.SIGTERM,signal.SIGINT)}
        count = 0
        try:
            while not self.stopping and (samples is None or count < samples):
                if self.domain.admission and self.domain.admission.evolved:self.idle_fault_boundary()
                self.tick()
                if self.domain.admission and self.domain.admission.evolved:self.idle_fault_boundary()
                count += 1
                deadline = time.monotonic()+(self.wake_delay(interval) if self.domain.admission and self.domain.admission.evolved else interval)
                while not self.stopping and time.monotonic()<deadline:
                    if self.domain.admission and self.domain.admission.evolved:self.idle_fault_boundary()
                    time.sleep(min(.05,max(0,deadline-time.monotonic())))
        finally:
            for sig,handler in old.items():
                signal.signal(sig,handler)
        return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,help='Live service configuration; activation gate remains closed')
    parser.add_argument('--isolated-input',type=Path)
    parser.add_argument('--isolated-sha256')
    parser.add_argument('--test-root',type=Path)
    parser.add_argument('--domain-id')
    parser.add_argument('--generation',type=int)
    parser.add_argument('--fake-root',type=Path)
    parser.add_argument('--samples',type=int)
    parser.add_argument('--interval',type=float,default=5)
    args = parser.parse_args()
    if args.isolated_input is not None or args.isolated_sha256 is not None:
        if args.config is None or args.isolated_input is None or args.isolated_sha256 is None or any(x is not None for x in (args.test_root,args.domain_id,args.generation,args.fake_root,args.samples)) or args.interval!=5:
            parser.error('Exact isolated config/input/digest required without alternate Runner options')
        from .isolated_runner import run
        return run(args.config,args.isolated_input,args.isolated_sha256)
    if args.config:
        from .lifecycle import open_runtime
        deadline=time.monotonic()+15
        while True:
            try:domain,runner=open_runtime(args.config);break
            except (BlockingIOError,Rejected) as error:
                if not isinstance(error,BlockingIOError) and not isinstance(error.__cause__,BlockingIOError):raise
                if time.monotonic()>=deadline:raise
                time.sleep(.1)
        try:
            runner.serve(interval=args.interval,samples=args.samples)
        finally:
            domain.close()
        return
    if not all((args.test_root,args.domain_id,args.generation,args.fake_root)):
        parser.error('Explicit test root, domain, generation and fake root are required')
    from .deployment import Deployment
    deployment=Deployment.load(args.test_root.parent/'deployment.json')
    with Domain.open_test(args.test_root,args.domain_id,args.generation,deployment=deployment) as domain:
        provider = ScopedProvider(domain,FakeCLI(domain,args.fake_root))
        Runner(domain,Workflow(domain,provider)).serve(interval=args.interval,samples=args.samples)

if __name__ == '__main__':
    main()
