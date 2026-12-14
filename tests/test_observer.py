"""Installed observer integration; accelerated clocks/manager are SYNTHETIC.

These tests do not establish elapsed native recovery/final health windows.
Host-specific tests use actual boot/process reads, still an isolated manager.
"""
import datetime as dt,io,json,os,subprocess,sys,tempfile,unittest
from contextlib import ExitStack,contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from bridge.mac_local import lifecycle as L,health as H,linux_platform as P
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.local import Rejected

BOOT='22222222-2222-4222-8222-222222222222'
OTHER='33333333-3333-4333-8333-333333333333'

@unittest.skipUnless(sys.prefix!=sys.base_prefix,'Actual installed observer required')
class Observer(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path(L.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()))
        self.tmp=tempfile.TemporaryDirectory(prefix='aieb-observer-');self.addCleanup(self.tmp.cleanup)
        self.tree=OwnedTree(Path(self.tmp.name).resolve());self.tree.write('runner.lock',b'owned fixture')
        self.mono=1000.;self.wall=1700000000.;self.start=self.mono;self.mutate=lambda s:None
        self.boot=BOOT;self.process='synthetic-owned-process';self.pid=os.getpid();self.operations=[]
        self.config={'domain_id':'11111111-1111-4111-8111-111111111111','generation':1,'revision':6,'source_sha256':'synthetic-source','deployment_mode':'NATIVE_LINUX_NEW_REQUESTS'}
        self.manager=object.__new__(L.Lifecycle);self.manager.tree=self.tree
        self.manager.permit=SimpleNamespace(config=self.config,test=False,evolved=True)
        self.manager.boundary=SimpleNamespace(production=True);self.manager.operation=self.status
    def sample(self):
        instance='44444444-4444-4444-8444-444444444444'
        s={'pid':self.pid,'process_identity':self.process,'boot_identity':self.boot,
           'domain':{k:self.config[k] for k in ['domain_id','generation']},'revision':6,'source_sha256':'synthetic-source',
           'lock_identity':L.runtime(self.tree.path('runner.lock')),'mode':'LIVE_REVIEWED','errors':[],
           'last_error':None,'unknown':0,'held':0,'requests':4,'effects':16,
           'at':dt.datetime.fromtimestamp(self.wall,dt.timezone.utc).isoformat(),
           'health':{'schema':1,'instance_id':instance,'sample_mono':self.mono,'core_progress_mono':self.mono,
                     'dependency_success_mono':self.mono,'check':{'state':'SUCCESS','instance_id':instance},
                     'stopping':False,'control_held':False,'clock_fault':None,
                     'dependency_history':{'schema':1,'instance_id':instance,'first_success_mono':1000.,'last_success_mono':self.mono,'max_gap_seconds':10.,'over_limit_count':0,'last_over_limit':None}}}
        self.mutate(s);return s
    def status(self,operation):
        self.assertEqual(operation,'print');self.operations.append(operation)
        self.tree.write('runner-status.json',json.dumps(self.sample()).encode(),replace=True)
        return {'returncode':0,'pid':self.pid}
    def sleep(self,seconds):self.mono+=seconds;self.wall+=seconds
    def observe(self,kind='recovery',*,actual_process=False):
        with ExitStack() as stack:
            stack.enter_context(patch.object(L.time,'time',side_effect=lambda:self.wall))
            if not actual_process:stack.enter_context(patch.object(L,'process_identity',return_value=self.process))
            # Actual consumer/health assessment and actual evidence files; only
            # clocks and manager status are synthetic, not native duration proof.
            return L.observe_evolved(self.manager,kind,clock=lambda:self.mono,sleep=self.sleep)
    def latest(self):
        paths=list(self.tree.path('observations').glob('*.json'));self.assertTrue(paths)
        return json.loads(max(paths,key=lambda p:p.stat().st_mtime_ns).read_bytes())
    def assert_failed(self,field):
        row=self.latest();self.assertEqual(row['result'],'FAILED');self.assertIn(field,row['rejected_sample']['failed_fields'])
        self.assertFalse(row['rejected_sample']['healthy']);self.assertEqual(row['minimum_seconds'],900)
        self.assertEqual(row['rejected_sample']['sample_identity']['boot_identity'],self.boot)
        self.assertEqual(row['login_reboot'],'NOT_RUN')
    @contextmanager
    def linux_reader(self,raw=BOOT+'\n',error=None):
        streams=[]
        class Bounded(io.StringIO):
            def read(inner,size=-1):
                self.assertEqual(size,64);return super().read(size)
        def opened(path,*args,**kwargs):
            self.assertEqual(path,Path('/proc/sys/kernel/random/boot_id'))
            self.assertEqual((args,kwargs),(('r',),{'encoding':'ascii'}))
            if error:raise error
            stream=Bounded(raw() if callable(raw) else raw);streams.append(stream);return stream
        with patch.object(L.platform,'sys',SimpleNamespace(platform='linux')),patch.object(P,'sys',SimpleNamespace(platform='linux')),patch.object(Path,'open',opened),patch.object(L.subprocess,'run',side_effect=AssertionError('Linux observer must not invoke Darwin sysctl')):
            try:yield streams
            finally:self.assertTrue(all(s.closed for s in streams))
    def test_linux_reader_matching_full_synthetic_windows_and_bounds(self):
        for kind,minimum in [('recovery',900),('final',1800)]:
            self.mono=1000.;self.wall=1700000000.
            with self.linux_reader() as streams:result=self.observe(kind)
            self.assertEqual((result['result'],result['minimum_seconds'],result['elapsed_seconds']),('PASS',minimum,minimum))
            self.assertEqual(len(streams),minimum//10+1)
            self.assertEqual(result['login_reboot'],'NOT_RUN')
        self.assertEqual((H.HEARTBEAT_LIMIT,H.DEPENDENCY_LIMIT,H.OPERATION_LIMIT),(20,45,15))
    def test_linux_boot_mismatch_first_and_during_window_rejected(self):
        for change_at in [0,10]:
            self.mono=1000.;self.wall=1700000000.
            with self.linux_reader(raw=lambda:OTHER if self.mono-1000>=change_at else BOOT),self.assertRaises(Rejected):self.observe()
            self.assert_failed('BOOT_IDENTITY');self.assertEqual(self.latest()['elapsed_seconds'],change_at)
    def test_linux_missing_unreadable_empty_malformed_and_oversized_reject(self):
        cases=[{'error':FileNotFoundError('isolated missing procfs')},{'error':PermissionError('isolated denied')},{'raw':''},{'raw':'not-a-uuid'},{'raw':BOOT+' '*100}]
        for case in cases:
            with self.subTest(case=case),self.linux_reader(**case),self.assertRaises(Rejected):self.observe()
            self.assert_failed('PROCESS_OR_BOOT_IDENTITY_UNAVAILABLE')
    def test_darwin_matching_mismatch_and_unavailable_keep_bounded_reader(self):
        self.config['deployment_mode']='NATIVE_MAC_NEW_REQUESTS';self.boot='{ sec = synthetic; usec = synthetic; }'
        with patch.object(L.platform,'sys',SimpleNamespace(platform='darwin')),patch.object(P,'boot_identity',side_effect=AssertionError('Darwin must not use Linux reader')):
            with patch.object(L.subprocess,'run',return_value=SimpleNamespace(stdout=(self.boot+'\n').encode())) as run:
                self.assertEqual(self.observe()['result'],'PASS')
                for call in run.call_args_list:
                    self.assertEqual(call.args[0],['/usr/sbin/sysctl','-n','kern.boottime'])
                    self.assertEqual(call.kwargs,{'capture_output':True,'timeout':5,'check':True})
            for stdout in [b'foreign boot',b'']:
                with patch.object(L.subprocess,'run',return_value=SimpleNamespace(stdout=stdout)),self.assertRaises(Rejected):self.observe()
                self.assert_failed('BOOT_IDENTITY' if stdout else 'PROCESS_OR_BOOT_IDENTITY_UNAVAILABLE')
            for error in [FileNotFoundError('isolated'),subprocess.TimeoutExpired('sysctl',5),subprocess.CalledProcessError(1,'sysctl')]:
                with patch.object(L.subprocess,'run',side_effect=error),self.assertRaises(Rejected):self.observe()
                self.assert_failed('PROCESS_OR_BOOT_IDENTITY_UNAVAILABLE')
    def test_health_hold_deadline_and_process_negatives_remain_structured(self):
        mutations=[('heartbeat',lambda s:s['health'].update(sample_mono=self.mono-21)),
                   ('dependency',lambda s:s['health'].update(dependency_success_mono=self.mono-46)),
                   ('operation_deadline',lambda s:s['health'].update(operation={'state':'INCOMPLETE','start_mono':self.mono-15})),
                   ('control_held',lambda s:s['health'].update(control_held=True)),
                   ('CORE_HELD',lambda s:s.update(held=1))]
        for field,change in mutations:
            self.mutate=change
            with self.linux_reader(),self.assertRaises(Rejected):self.observe()
            self.assert_failed(field)
        self.mutate=lambda s:None
        with self.linux_reader(),patch.object(L,'process_identity',return_value='foreign process'),self.assertRaises(Rejected):self.observe(actual_process=True)
        self.assert_failed('PROCESS_START')
    def test_observation_gap_and_public_native_clock_guard_remain_closed(self):
        self.sleep=lambda seconds:setattr(self,'mono',self.mono+40)
        with self.linux_reader(),self.assertRaises(Rejected):self.observe()
        self.assert_failed('OBSERVATION_INTERRUPTED')
        with self.assertRaisesRegex(Rejected,'Native observations require real time'):
            self.manager.observe('recovery',clock=lambda:0,sleep=lambda _:None)
    def test_success_between_samples_cannot_erase_actual_session_gap(self):
        # The reader sees age43 then age6; neither point alone is stale. The
        # actual Session records the 47-second success gap between those reads.
        domain=SimpleNamespace(envelope={},stopping=False,closed=False)
        with patch.object(H.time,'monotonic',side_effect=lambda:self.mono),patch.object(H.time,'time',side_effect=lambda:self.wall):
            self.mono=957.;self.wall-=43
            session=H.Session(domain,lambda:False,lambda:None);session.begin();session.complete()
            for _ in range(43):self.mono+=1;self.wall+=1;session.advance()
            def mutate(sample):sample['health']=session.record()
            self.mutate=mutate
            def sleep(seconds):
                for _ in range(int(seconds)):
                    self.mono+=1;self.wall+=1;session.advance()
                    if self.mono==1004:session.begin();session.complete()
            self.sleep=sleep
            with self.linux_reader(),self.assertRaisesRegex(Rejected,'Unhealthy window'):self.observe()
        self.assert_failed('DEPENDENCY_INTERVAL')
        row=self.latest();self.assertEqual(row['elapsed_seconds'],10)
        self.assertTrue(row['rejected_sample']['comparisons']['dependency']['passed'])
        self.assertEqual(session.dependency_history['over_limit_count'],1)
        self.assertEqual(session.dependency_history['last_over_limit']['seconds'],47)

    def test_missing_malformed_and_regressed_interval_history_reject(self):
        for mutation in [lambda s:s['health'].pop('dependency_history'),
                         lambda s:s['health']['dependency_history'].update(last_success_mono='invalid'),
                         lambda s:s['health']['dependency_history'].update(instance_id=OTHER)]:
            self.mutate=mutation
            with self.linux_reader(),self.assertRaises(Rejected):self.observe()
            self.assertTrue(any(x.startswith('DEPENDENCY_HISTORY') for x in self.latest()['rejected_sample']['failed_fields']))
        def regressed(s):
            if self.mono>1000:s['health']['dependency_history']['first_success_mono']=999.
        self.mutate=regressed
        with self.linux_reader(),self.assertRaises(Rejected):self.observe()
        self.assert_failed('DEPENDENCY_HISTORY_REGRESSED')

    def test_gap_before_new_window_is_history_not_retroactive_pass(self):
        def prior(s):s['health']['dependency_history'].update(first_success_mono=800.,max_gap_seconds=47.,over_limit_count=1,last_over_limit={'from_mono':800.,'to_mono':847.,'seconds':47.})
        self.mutate=prior
        with self.linux_reader():result=self.observe()
        self.assertEqual(result['elapsed_seconds'],900)
        self.assertEqual(result['samples'][0]['health']['dependency_history']['over_limit_count'],1)

    @unittest.skipUnless(sys.platform=='linux','Requires actual Linux procfs, not Mac emulation')
    def test_actual_linux_boot_and_process_with_isolated_manager_synthetic_clock(self):
        self.boot=L.platform.boot_identity();self.process=L.process_identity(self.pid)
        result=self.observe(actual_process=True)
        self.assertEqual(result['result'],'PASS');self.assertEqual(result['elapsed_seconds'],900)
        self.assertEqual(result['login_reboot'],'NOT_RUN')
    @unittest.skipUnless(sys.platform=='darwin','Requires actual Darwin boot/process reader')
    def test_actual_darwin_boot_and_process_with_isolated_manager_synthetic_clock(self):
        self.config['deployment_mode']='NATIVE_MAC_NEW_REQUESTS';self.boot=L.platform.boot_identity();self.process=L.process_identity(self.pid)
        result=self.observe(actual_process=True)
        self.assertEqual(result['result'],'PASS');self.assertEqual(result['elapsed_seconds'],900)
        self.assertEqual(result['login_reboot'],'NOT_RUN')
