"""Installed Runner, actual APFS journal/SQLite; synthetic native provenance only.

The component reserves a successor start without a platform call. It tests the
read/effect policy, not the pre-stop or actual start/maintenance acceptance.
"""
import copy,hashlib,json,os,time,unittest,uuid
from pathlib import Path
from unittest.mock import patch
import test_installed_evolution as installed_fixture
from bridge.mac_local import maintenance_recovery as R,maintenance_admission as M,fs_identity as F,lifecycle as L,platform_service as P
from bridge.mac_local.local import Rejected
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.runner import Runner
from bridge.mac_local.health import budget
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

class RecoveryDispatch(unittest.TestCase):
    def setUp(self):
        self.fixture=installed_fixture.InstalledEvolution('test_installed_successor_every_write_boundary_replay_and_ancestor')
        self.fixture.setUp();self.addCleanup(self.fixture.tearDown)
        q=self.fixture;q.revision_four();q.advance(4,True);q.f.apply()
        f=q.f;self.f=f;old=copy.deepcopy(f.config)
        # A same-installation successor preserves enrollment and needs no
        # INSTALLED_RUNTIME transition. Keep the old accepted config immutable.
        from bridge.mac_local import evolution as E
        from bridge.mac_local.protocol.rendering import content_sha256
        previous=f.path;current=copy.deepcopy(old);folder=f.base/'configs/revision-6';folder.mkdir()
        f.path=folder/'config-v6.json'
        current.update(revision=6,review=None,config_path=str(f.path),evolution_plan=str(folder/'evolution-plan.json'),
            predecessor={'path':str(previous),'file_sha256':content_sha256(previous.read_bytes()),'config_sha256':E.digest(old),
                         'runtime_source_sha256':old['source_sha256'],'candidate_source_sha256':old['candidate_source_sha256'],'review':old['review']})
        current.pop('service_transition',None);f.config=current
        f.plan=E.prepare(current,f.reader,boundary=f.boundary,deployment=f.deployment)
        Path(current['evolution_plan']).write_bytes(encode(f.plan))
        current['review']=f.reader.add('AIEB-INSTALL-EVOLUTION-V1',E.review_binding(current,f.plan,deployment=f.deployment))
        f.path.write_bytes(encode(current));f.apply();f.reopen();self.runner=Runner(f.domain,f.workflow)
        self.runner.process_start=L.process_identity(os.getpid());self.runner.boot_identity=P.boot_identity()
        root=f.layout.domain_root;tree=OwnedTree(root);(root/'fault-control.lock').touch(exist_ok=True)
        work=f.base/'recovery-component';work.mkdir();(work/'helper.lock').touch()
        self.work=work;self.tree=tree;boot=P.boot_identity();now=int(time.time()*1000);operation=str(uuid.uuid4())
        with budget(seconds=35):self.m=M.Journal(old,f.deployment);self.r=R.Journal(self.m)
        forward={'domain_id':old['domain_id'],'generation':old['generation'],'config_sha256':M.digest(old),
            'operation_id':operation,'root':str(root),'input_sha256':'a'*64,'continuation':{'synthetic_component':True},
            'procedure':{'synthetic_component':True},'target_sha256':'b'*64,'expires_at':now+300000,
            'deployment_sha256':f.deployment.sha,'review':{'synthetic_component':True},'decision':{'synthetic_component':True}}
        with budget(seconds=35):
            first=self.m.begin(forward,boot);admitted=self.m.commit(first,{'rows':[{'storage_only':True}],
                'review_tasks':[operation],'inventory_sha256':'c'*64,'inventory_count':1,'predecessor_review':{},
                'binding_sha256':M.digest(forward),'validated_at':now},boot=boot)
        ref=lambda p:{'path':str(p),'sha256':hashlib.sha256(Path(p).read_bytes()).hexdigest()}
        current=f.config;source=work/'reviewed-runtime-source.py';source.write_bytes(Path(R.__file__).read_bytes())
        successor={'venv':str(Path(current['installation']['interpreter']).parent.parent),
            'source_sha256':current['source_sha256'],'manifest':current['installation']['release_manifest'],
            'wheel':{'path':str(work/'unexecuted-wheel'),'sha256':current['installation']['wheel_sha256']}}
        executor={'ready':str(work/'ready.json'),'lock':str(work/'helper.lock'),'component_only':True}
        effects={'inert_staging':'EXACT_REVIEWED_TUPLES_ONLY','helper':'EXACT_INSTALL_ARM_REMOVE','stop':'AT_MOST_ONE_OWNED_STOP',
            'precommit':'EXACT_UNCHANGED_PREDECESSOR_ONE_START_IF_ELIGIBLE','postcommit':'EXACT_SAME_REVISION_FORWARD_PROJECTION_AND_ONE_START',
            'ordinary_legacy_commands':'SUSPENDED_UNTIL_RECONCILED','rollback':'FORBIDDEN','new_business':'FORBIDDEN','expiry_extension':'FORBIDDEN','login_reboot':'HUMAN_LATER'}
        predecessor=ref(Path(old['config_path']));objects={str(p):F.persistent(p) for p in (source,Path(old['config_path']))}
        stopped={'total_seconds':300,'recovery_reserve_seconds':45,'phase_minimum_seconds':{k:1 for k in R.PHASES}}
        annex={'schema':2,'stopped_policy':stopped,'policy':R.POLICY,'operation_id':operation,'domain_id':old['domain_id'],'generation':old['generation'],
            'root':str(root),'descriptor':predecessor,'predecessor':predecessor,'successor':successor,'executor':executor,
            'source_binding':{'sources':[ref(source)],'predecessor_source':old['source_sha256'],'successor_tuple':successor,'executor':executor,'policy':R.POLICY},
            'objects':objects,'ingress':predecessor,'prepared_at':now-1000,'forward_expires_at':now+300000,'cleanup_expires_at':now+360000,
            'review_wait_seconds':30,'boot':boot,'effects':effects}
        ap=work/'annex.json';ap.write_bytes(encode(annex));self.annex=annex;self.annex_path=ap
        def native(member=False):return {'issue_id':operation,'comment_id':str(uuid.uuid4()),'sha256':'d'*64,'source_task_id':None if member else str(uuid.uuid4())}
        scope={'stopped_policy':copy.deepcopy(stopped),'policy':R.POLICY,'operation_id':operation,'domain_id':old['domain_id'],'generation':old['generation'],'root':str(root),
            'forward_admission_sha256':admitted['receipt']['sha256'],'annex_sha256':R.digest(annex),'predecessor_sha256':M.digest(old),
            'successor_sha256':R.digest(successor),'executor_sha256':R.digest(executor),'ingress_sha256':predecessor['sha256'],
            'eligibility_sha256':'5'*64,'source_review':native(),'input_review':native(),'decision':native(True),
            'cleanup_expires_at':now+360000,'review_wait_seconds':30,'boot':boot,'runtime_binding':{'schema':1,'annex':ref(ap),'annex_object':F.persistent(ap)}}
        with budget(seconds=35):
            first=self.r.begin(scope);ready={'executor_sha256':scope['executor_sha256'],'boot':boot,'pid':os.getpid(),
                'process_identity':self.runner.process_start,'receipt_sha256':'4'*64,'objects':{'storage_only':True},
                'observed_mono':time.monotonic(),'observed_wall':time.time()}
            self.r.observe({'kind':'WORKER_ENTERED','pid':os.getpid(),'process_identity':self.runner.process_start,'same_supervisor_restart':False,'effects':0})
            self.r.arm(first,ready,boot=boot)
            for a,b in [('ARMED','RUN_REQUESTED'),('RUN_REQUESTED','STOP_PENDING'),('STOP_PENDING','STOPPED'),('STOPPED','FINAL_REVIEW_WAIT'),('FINAL_REVIEW_WAIT','COMMIT_PENDING'),('COMMIT_PENDING','COMMITTED')]:
                with self.r.admission(boot=boot,state=a,next_state=b,evidence={'component_only':True}):pass
            with self.m.locked() as (value,_):
                value[R.KEY]['intents']['evolution']={'component_only':True};self.m.save(value)
            self.intent={'sequence':1,'operation':'bootstrap','label':'finite.component','config_sha256':M.digest(current),'revision':current['revision']}
            tree.write('control/00000001-intent.json',encode(self.intent))
            self.r.reserve_native('successor_start',self.intent,boot=boot,state='COMMITTED',next_state='SUCCESSOR_START_PENDING',evidence={'component_only':True})
        self.calls_before=len(f.fake.calls)
        self.tables_before={name:[tuple(r) for r in f.domain.store.db.execute('SELECT * FROM '+name)] for name in ('requests','effects','events')}
    def unchanged(self):
        self.assertEqual(self.tables_before,{name:[tuple(r) for r in self.f.domain.store.db.execute('SELECT * FROM '+name)] for name in self.tables_before})
    def test_actual_pending_runner_dependency_success_without_core(self):
        self.runner.evolved_tick()
        self.assertEqual(self.runner.health.check['state'],'SUCCESS',self.runner.health.diagnostics)
        self.assertEqual(self.runner.schedule_reason,'RECOVERY_READINESS_ONLY')
        expected=[['squad','get',self.f.deployment.binding('squad')],['squad','member','list',self.f.deployment.binding('squad')]]
        expected += [['agent','get',self.f.deployment.binding(r)] for r in ('lead','architect','builder','reviewer')]
        expected += [['project','resource','list',r['project_id']] for r in self.f.domain.store.db.execute('SELECT project_id FROM projects ORDER BY key')]
        self.assertEqual(self.f.fake.calls[self.calls_before:],expected);self.unchanged()
    def test_closed_routing_grammar_and_native_prewrite_gate(self):
        provider=self.f.provider
        negatives=[['agent','list'],['agent','get',str(uuid.uuid4())],['squad','get',self.f.deployment.binding('squad'),'--extra'],
            ['project','resource','list',str(uuid.uuid4())],['issue','create'],['issue','assign'],['issue','status'],['project','create'],['project','resource','add']]
        for args in negatives:
            with budget(session=self.runner.health,category='DEPENDENCY'),provider.dependency_context(self.runner.health),self.assertRaises(Rejected):provider._routing_call(args)
        with self.assertRaises(Rejected):provider._routing_call(['agent','get',self.f.deployment.binding('lead')])
        from bridge.mac_local.native import execute_operation
        with budget(seconds=35),self.assertRaises(Rejected):execute_operation(self.f.domain,self.f.workflow,{'schema_version':1,'operation_id':str(uuid.uuid4()),'operation':'inspect'})
        self.assertEqual(len(self.f.fake.calls),self.calls_before);self.unchanged()
    def test_transport_wait_releases_lock_and_rechecks_record(self):
        provider=self.f.provider;original=provider.transport.call
        def change(args):
            # Actual same-process second fd takes the real lock during transport;
            # failure here would expose a lock spanning the external wait.
            with self.m.locked() as (value,_):
                value[R.KEY]['observations'].append({'wall':time.time(),'mono':time.monotonic(),'proof':{'kind':'CONCURRENT_EVIDENCE','effects':0},'authority':False});self.m.save(value)
            return original(args)
        with patch.object(provider.transport,'call',side_effect=change):self.runner.evolved_tick()
        self.assertEqual(self.runner.health.check['state'],'FAILED')
        self.assertEqual(self.runner.last_error,'DEPENDENCY_OR_REQUEST_HELD');self.assertEqual(len(self.f.fake.calls)-self.calls_before,1);self.unchanged()

    def terminalize(self,helper_exit=0):
        import subprocess
        f=self.f;work=self.work;annex=self.annex;tree=self.tree
        (work/'commands').mkdir()
        # New finite children are declared by the method registration before
        # any fixture. The test supervisor retains handles even if checks fail.
        def collected(label):
            expected_exit=helper_exit if label=='helper' else 0
            argv=[os.sys.executable,'-I','-B','-c','import time,sys; time.sleep(0.3); print("{}"); sys.exit('+str(expected_exit)+')']
            (work/(label+'-intent.json')).write_bytes(encode({'argv':argv,'purpose':'finite terminal resource proof component','effects':0}))
            child=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            identity=None
            launch={'pid':child.pid,'pgid':os.getpgid(child.pid),'start_new_session':True,'argv':argv}
            (work/(label+'-launch.json')).write_bytes(encode(launch))
            try:
                identity=L.process_identity(child.pid)
                out,err=child.communicate(timeout=5)
            finally:
                if child.poll() is None:out,err=child.communicate(timeout=5)
                child.stdout.close();child.stderr.close()
            try:os.killpg(child.pid,0)
            except ProcessLookupError:absent=True
            else:absent=False
            receipt={'state':'COLLECTED','ok':child.returncode==0,'pid':child.pid,'pgid':child.pid,'exit':child.returncode,
                'reaped':True,'group_absent':absent,'streams_closed':{'stdout':child.stdout.closed,'stderr':child.stderr.closed},
                'selector_created':False,'primary':None,'secondary':[],
                'stdout_sha256':hashlib.sha256(out).hexdigest(),'stderr_sha256':hashlib.sha256(err).hexdigest()}
            (work/(label+'-disposition.json')).write_bytes(encode(receipt))
            self.assertTrue(absent);self.assertEqual(child.returncode,expected_exit)
            return receipt,out,err,identity
        receipt,out,err,_=collected('maintenance-command')
        folder=work/'commands/collect-maintenance';folder.mkdir();commands=OwnedTree(folder)
        commands.write('command-intent.json',encode({'operation_id':annex['operation_id'],'argv':['FINITE_TERMINAL_COMPONENT_NOT_MAINTENANCE'],'effects':0}))
        commands.write('receipt.json',encode(receipt));commands.write('stdout',out);commands.write('stderr',err)
        commands.write('command-result.json',encode({'receipt':receipt,'result':json.loads(out),'authority':False}))
        helper,stdout,stderr,identity=collected('helper')
        ready={'schema':1,'operation_id':annex['operation_id'],'boot':annex['boot'],'pid':helper['pid'],'process_identity':identity,'executor_sha256':R.digest(annex['executor'])}
        (work/'ready.json').write_bytes(encode(ready))
        helper.update(schema=1,kind='OWNED_HELPER_COLLECTION',operation_id=annex['operation_id'],executor_sha256=R.digest(annex['executor']),
            ready=R.file_obligation(work/'ready.json'),launch_ownership=R.file_obligation(work/'helper-launch.json'),process_identity=identity,boot=annex['boot'],job_absent=True,helper_lock_released=True,output_complete=True,authority=False)
        (work/'helper-stdout').write_bytes(stdout);(work/'helper-stderr').write_bytes(stderr);(work/'helper-collection.json').write_bytes(encode(helper))
        with budget(seconds=35):
            self.r.observe({'kind':'CHILD_INTENT_REGISTERED','name':'collect-maintenance','path':str(folder/'command-intent.json'),
                'directory':F.persistent(folder),'object':F.persistent(folder/'command-intent.json'),
                'sha256':hashlib.sha256((folder/'command-intent.json').read_bytes()).hexdigest(),'authority':False})
            with self.m.locked() as (value,_):
                value[R.KEY]['intents']['evolution']={'config_sha256':M.digest(f.config),'plan_sha256':M.digest(f.plan),'final_review':copy.deepcopy(f.config['review'])};self.m.save(value)
            tree.write('control/00000001-result.json',encode({'sequence':1,'operation':'bootstrap','confirmed':True,'status':{'pid':os.getpid()}}))
            record=self.r.evidence()
            ready={'kind':'FRESH_RECOVERY_INSTANCE','target':self.runner.control_target(),'writer_owned':True,'dependency_success':True,'authority':False,'qualification':'synthetic reserved-start storage component, not actual platform readiness'}
            self.proof={'schema':2,'kind':'VERIFIED_TERMINAL','annex':record['scope']['runtime_binding']['annex'],
                'config':{'path':str(f.path),'sha256':hashlib.sha256(f.path.read_bytes()).hexdigest()},'config_object':F.persistent(f.path),
                'original_receipt':record['receipt']['sha256'],'start_kind':'successor_start','intent':self.intent,
                'readiness':ready,'effects':0,'helper_absent':True,'helper_collection':R.file_obligation(work/'helper-collection.json'),
                'commands':R.terminal_commands(annex,record),'native_inventory':R.command_inventory(tree)}
    def test_terminal_commit_lost_return_and_changed_obligations(self):
        self.terminalize()
        with budget(seconds=35):
            result=self.r.complete_observation(self.proof,boot=P.boot_identity());self.assertEqual(result['state'],'RECOVERED_SUCCESSOR')
            raw=self.tree.read('fault-control.json')
            reopened=R.Journal(M.Journal(self.m.config,self.f.deployment))
            self.assertTrue(reopened.complete_observation(self.proof,boot=P.boot_identity())['reconstructed'])
            self.assertEqual(raw,self.tree.read('fault-control.json'))
            R.reject_ordinary(self.tree,domain=self.f.domain)
            # Nine false-completion variants use the same validator. Each copy
            # is rejected without modifying the durable accepted proof.
            for name in ('schema','receipt','intent','helper','commands','config','readiness','effects','native'):
                changed=copy.deepcopy(self.proof)
                if name=='schema':changed['schema']=1
                elif name=='receipt':changed['original_receipt']='0'*64
                elif name=='intent':changed['intent']['sequence']=99
                elif name=='helper':changed['helper_absent']=False
                elif name=='commands':changed['commands']={}
                elif name=='config':changed['config']['sha256']='0'*64
                elif name=='readiness':changed['readiness']['target']['boot_identity']='other-boot'
                elif name=='effects':changed['effects']=1
                else:changed['native_inventory']['control/missing-result.json']='0'*64
                with self.subTest(name=name),self.assertRaises(Rejected):reopened.complete_observation(changed,boot=P.boot_identity())
            self.assertEqual(raw,self.tree.read('fault-control.json'));self.unchanged()
    def test_terminal_helper_uncertainty_does_not_release_pending_state(self):
        self.terminalize();helper=json.loads((self.work/'helper-collection.json').read_bytes());helper['group_absent']=False
        (self.work/'helper-collection.json').write_bytes(encode(helper));self.proof['helper_collection']=R.file_obligation(self.work/'helper-collection.json')
        with budget(seconds=35),self.assertRaises(Rejected):self.r.complete_observation(self.proof,boot=P.boot_identity())
        with budget(seconds=35):self.assertEqual(self.r.evidence()['state'],'SUCCESSOR_START_PENDING')
        self.unchanged()
    def test_failed_helper_separate_resolution_and_original_exit(self):
        self.terminalize(helper_exit=7)
        path=self.work/'helper-collection.json';raw=path.read_bytes();helper=json.loads(raw)
        with budget(seconds=35),self.assertRaises(Rejected):self.r.complete_observation(self.proof,boot=P.boot_identity())
        # Explicit finite compensation observation seam; physical helper exit7
        # above is real, while the eventual full flow owes actual recovery.
        outcome={'schema':1,'kind':'FAILED_WORKER_DISPOSITION','operation_id':self.annex['operation_id'],
            'executor_sha256':R.digest(self.annex['executor']),'ready':helper['ready'],
            'primary':{'type':'TimeoutError','message':'FINITE_COMPONENT_PRIMARY'},'notes':[],
            'compensation_error':None,'helper_close_error':None,'authority':False,
            'disposition':{'state':'SUCCESSOR_START_PENDING','authority':False,'fresh_readiness':self.proof['readiness']}}
        report=self.work/'helper-execution.json'
        for variant in ('missing_observation','wrong_target','secondary','close','ready'):
            bad=copy.deepcopy(outcome)
            if variant=='missing_observation':bad['disposition']=None
            elif variant=='wrong_target':bad['disposition']['fresh_readiness']['target']['pid']+=1
            elif variant=='secondary':bad['compensation_error']={'type':'OSError','message':'FINITE_SECONDARY'}
            elif variant=='close':bad['helper_close_error']={'type':'OSError','message':'FINITE_CLOSE'}
            else:bad['ready']['sha256']='0'*64
            report.write_bytes(encode(bad));helper.update(execution_outcome='FAILED',execution=R.file_obligation(report))
            path.write_bytes(encode(helper));self.proof['helper_collection']=R.file_obligation(path)
            with self.subTest(variant=variant),budget(seconds=35),self.assertRaises(Rejected):
                self.r.complete_observation(self.proof,boot=P.boot_identity())
        report.write_bytes(encode(outcome));helper['execution']=R.file_obligation(report)
        path.write_bytes(encode(helper));self.proof['helper_collection']=R.file_obligation(path)
        with budget(seconds=35):
            self.assertEqual(self.r.complete_observation(self.proof,boot=P.boot_identity())['state'],'RECOVERED_SUCCESSOR')
            self.assertEqual(json.loads(path.read_bytes())['exit'],7)
            self.assertEqual(json.loads(report.read_bytes())['primary'],outcome['primary'])
            R.reject_ordinary(self.tree,domain=self.f.domain)
        self.unchanged()

    def test_dependency_object_source_receipt_and_busy_lock_races(self):
        import fcntl
        provider=self.f.provider;original=provider.transport.call;rows=[]
        targets={'annex':self.annex_path,'forward_receipt':self.tree.path(M.RECEIPT),
                 'recovery_receipt':self.tree.path(R.RECEIPT),'config':self.f.path,
                 'source':self.work/'reviewed-runtime-source.py','writer_lock':self.tree.path('runner.lock')}
        args=['agent','get',self.f.deployment.binding('lead')]
        for kind in (*targets,'busy_fault_lock'):
            saved=None;fd=None
            def race(argv):
                nonlocal saved,fd
                response=original(argv)
                if kind=='busy_fault_lock':
                    fd=os.open(self.tree.path('fault-control.lock'),os.O_RDWR);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                else:
                    path=targets[kind];saved=path.with_name(path.name+'.preserved-'+kind)
                    raw=path.read_bytes();path.rename(saved);path.write_bytes(raw if kind!='source' else raw+b'\n# isolated source race\n');path.chmod(0o600)
                return response
            try:
                with self.subTest(kind=kind),patch.object(provider.transport,'call',side_effect=race):
                    with self.assertRaises((Rejected,OSError)) as caught:
                        with budget(session=self.runner.health,category='DEPENDENCY'),provider.dependency_context(self.runner.health):provider._routing_call(args)
                    rows.append({'case':kind,'refusal':repr(caught.exception),'response_was_not_accepted':True})
            finally:
                if fd is not None:fcntl.flock(fd,fcntl.LOCK_UN);os.close(fd)
                if saved is not None:
                    path=targets[kind];path.rename(path.with_name(path.name+'.rejected-'+kind));saved.rename(path)
            self.unchanged()
        (self.work/'race-outcomes.json').write_bytes(encode(rows))




    def test_changed_stored_terminal_proof_refuses_actual_ordinary_entry(self):
        self.terminalize()
        with budget(seconds=35):self.r.complete_observation(self.proof,boot=P.boot_identity())
        original=self.tree.read('fault-control.json');rows=[]
        for field in ('schema','original_receipt','intent','helper_absent','commands','config','readiness','effects','native_inventory'):
            value=json.loads(original);proof=[e['proof'] for e in value[R.KEY]['observations'] if e['proof'].get('kind')=='VERIFIED_TERMINAL'][0]
            if field=='schema':proof[field]=1
            elif field=='original_receipt':proof[field]='0'*64
            elif field=='intent':proof[field]['sequence']=99
            elif field=='helper_absent':proof[field]=False
            elif field=='commands':proof[field]={}
            elif field=='config':proof[field]['sha256']='0'*64
            elif field=='readiness':proof[field]['dependency_success']=False
            elif field=='effects':proof[field]=1
            else:proof[field]={}
            rejected=encode(value);(self.work/('rejected-stored-'+field+'.json')).write_bytes(rejected)
            self.tree.write('fault-control.json',rejected,replace=True)
            try:
                with budget(seconds=35),self.assertRaises(Rejected) as caught:R.reject_ordinary(self.tree,domain=self.f.domain)
                rows.append({'field':field,'error':repr(caught.exception),'entry':'actual ordinary public validator','effects':0})
            finally:self.tree.write('fault-control.json',original,replace=True)
            self.unchanged()
        (self.work/'stored-proof-refusals.json').write_bytes(encode(rows))

    def test_exact_owned_fault_lock_poll_does_not_reopen_or_count_peer_contention(self):
        before=self.runner.health.diagnostics['contention_count']
        with budget(seconds=15):
            with self.m.locked() as (value,objects):
                for _ in range(4):self.runner.health.guard()
        self.assertEqual(self.runner.health.diagnostics['contention_count'],before)
        self.unchanged()

    def test_held_lock_does_not_hide_current_instance_committed_pause(self):
        from bridge.mac_local.fault_control import ControlInterrupt
        target=self.runner.control_target()
        request=self.runner.control.request(target)
        self.runner.control.preparing(request['request_id'],target)
        with budget(seconds=15):
            with self.m.locked():
                with self.assertRaises(ControlInterrupt):self.runner.health.guard()
        self.assertTrue(self.runner.control_held);self.unchanged()

    def test_real_peer_lock_is_distinct_from_exact_owned_scope(self):
        import subprocess,sys,select
        path=self.tree.path('fault-control.lock')
        code="import fcntl,sys,select; f=open(sys.argv[1],'r'); fcntl.flock(f,fcntl.LOCK_EX); print('LOCKED',flush=True); select.select([sys.stdin],[],[],3)"
        child=subprocess.Popen([sys.executable,'-I','-B','-c',code,str(path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        try:
            self.assertTrue(select.select([child.stdout],[],[],2)[0]);self.assertEqual(child.stdout.readline(),b'LOCKED\n')
            before=self.runner.health.diagnostics['contention_count']
            with budget(seconds=2):self.runner.health.guard()
            self.assertGreater(self.runner.health.diagnostics['contention_count'],before)
        finally:
            out,err=child.communicate(b'release\n',timeout=4)
            for stream in (child.stdin,child.stdout,child.stderr):stream.close()
        self.assertEqual(child.returncode,0);self.assertEqual(err,b'')
        before=self.runner.health.diagnostics['contention_count']
        with budget(seconds=15),self.m.locked():self.runner.health.guard()
        self.assertEqual(self.runner.health.diagnostics['contention_count'],before);self.unchanged()

    def test_terminal_validation_cost_separate_from_lock_contention(self):
        import cProfile,pstats
        self.terminalize()
        with budget(seconds=35):self.r.complete_observation(self.proof,boot=P.boot_identity())
        rows=[]
        for phase in ('first_fresh_ordinary','second_fresh_ordinary'):
            profile=cProfile.Profile();before=self.runner.health.diagnostics['contention_count'];t=time.monotonic();cpu=time.process_time()
            profile.enable()
            try:
                with budget(seconds=35,session=self.runner.health,category='DEPENDENCY'):R.reject_ordinary(self.tree,domain=self.f.domain)
            finally:
                profile.disable();stats=pstats.Stats(profile)
                rows.append({'phase':phase,'wall':time.monotonic()-t,'cpu':time.process_time()-cpu,'contentions':self.runner.health.diagnostics['contention_count']-before,'stats':[{'name':k[2],'file':k[0],'calls':v[1],'cumulative':v[3]} for k,v in sorted(stats.stats.items(),key=lambda x:-x[1][3])[:40]]})
                (self.work/'terminal-validation-profile.json').write_bytes(encode(rows))
            self.assertEqual(rows[-1]['contentions'],0)
        self.unchanged()
