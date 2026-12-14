"""Durable installed boundary regression fixture; finite external seams only."""
from pathlib import Path
import contextlib,copy,fcntl,hashlib,io,json,os,subprocess,sys,time
from bridge.mac_local import installation as I,evolution as E,admission as A,runtime_boundary as RB,lifecycle as L,maintenance_admission as M,fs_identity as F
from bridge.mac_local import __main__ as CLI
from bridge.mac_local.domain import OwnedTree,source_identity,candidate_source_identity
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode
from bridge.mac_local.health import CURRENT,deadline_scope,budget
from bridge.mac_local.local import Rejected
from native_fixture import Evidence

class Harness:
    def __init__(self,registration,output):
        self.reg=registration;self.output=Path(output);self.rows=[];self.hooks={}
        self.inputs=json.loads(Path(registration['inputs']).read_bytes())
        self.oldpath=Path(self.inputs['config']);self.old=E.read(self.oldpath);self.root=Path(self.old['root']);self.base=Path(self.inputs['fixture'])
        self.dep=Deployment(encode(self.inputs['deployment']));self.layout=A.Layout.isolated(self.base,deployment=self.dep)
        self.reader=Evidence(self.dep);self.reader.rows=copy.deepcopy(self.inputs['rows'])
        self.statepath=self.base/'finite-platform.json'
        self.owner=E.read(self.root/'service-owner.json');self.argv=I.argv(self.old,self.oldpath)
        self.active=None;self.first_reads=[];self.external=[];self.ps_count=0;self.print_count=0
        self.original={'prepare':E.prepare,'apply':E.apply,'run':RB.run,'reader':A.configured_reader,'ps':L.subprocess.run,'read':E.read,'comment':self.reader.comment}
        self.boundary=self.Boundary(self)
        E.prepare=self.prepare;E.apply=self.apply;RB.run=self.contain
        A.configured_reader=lambda cfg,**kw:self.reader
        L.subprocess.run=self.process_query;E.read=self.read
        self.reader.comment=self.comment
    def close(self):
        E.prepare=self.original['prepare'];E.apply=self.original['apply'];RB.run=self.original['run']
        A.configured_reader=self.original['reader'];L.subprocess.run=self.original['ps'];E.read=self.original['read']
    def state(self):return json.loads(self.statepath.read_bytes())
    def set_state(self,**kw):
        v=self.state();v.update(kw);self.statepath.write_bytes(encode(v))
    def read(self,path):
        if self.active is not None and str(path)==self.active['config_path'] and not self.first_reads:
            b=CURRENT.get()
            assert b is not None,'Production scope absent before first config acquisition'
            self.first_reads.append({'at':time.monotonic(),'started':b.started,'deadline':b.deadline,'category':b.category})
            assert 0 < b.deadline-time.monotonic() <=35
        return self.original['read'](path)
    def comment(self,ref):
        value=self.original['comment'](ref)
        hook=self.hooks.pop('native',None)
        if hook:hook()
        return value
    def prepare(self,cfg,reader,**kw):return self.original['prepare'](cfg,reader,boundary=self.boundary,**kw)
    def checkpoint(self,point):
        hook=self.hooks.get('checkpoint')
        if hook:hook(point)
    def apply(self,cfg,plan,reader,**kw):
        return self.original['apply'](cfg,plan,reader,boundary=self.boundary,test=True,checkpoint=self.checkpoint,**kw)
    def contain(self,cfg,review,**kw):
        return self.original['run'](cfg,review,layout=self.layout,boundary=self.boundary,**kw)
    def process_query(self,argv,*args,**kw):
        if list(argv)[:2]==['/bin/ps','-p']:
            self.ps_count+=1;b=CURRENT.get();start=time.monotonic()
            assert b and 0 < kw['timeout'] <=5 and kw['timeout'] <= b.deadline-start+.01
            hook=self.hooks.get('ps')
            if hook:hook(self.ps_count)
            result=subprocess.CompletedProcess(argv,0,(str(os.getuid())+' Mon Jan  1 00:00:00 2024 '+' '.join(self.argv)+'\n').encode(),b'')
            self.external.append({'kind':'finite-ps','started':start,'returned':time.monotonic(),'deadline':b.deadline,'timeout':kw['timeout']})
            return result
        return self.original['ps'](argv,*args,**kw)
    class Boundary:
        production=False
        def __init__(self,h):self.h=h
        def call(self,verb,target,**kw):
            h=self.h;assert target==h.owner['label'];active=CURRENT.get();start=time.monotonic()
            if active and 'timeout' in kw:assert 0 < kw['timeout'] <= active.deadline-start+.01
            h.external.append({'kind':'finite-platform','verb':verb,'at':start,'deadline':active.deadline if active else None,'timeout':kw.get('timeout')})
            if verb=='print':
                h.print_count+=1;hook=h.hooks.get('print')
                if hook:hook(h.print_count)
                s=h.state()
                if not s['loaded']:return {'returncode':1,'absent':True,'pid':None}
                value={'returncode':0,'absent':False,'pid':s['pid'],'state':'spawn-scheduled','plist_path':h.owner['plist'],'program':h.argv[0],'arguments':h.argv}
                mutate=h.hooks.get('status')
                if mutate:mutate(value)
                return value
            assert verb=='bootout','Old runtime restart forbidden'
            h.assert_lock('service-control.lock');h.assert_lock('runner.lock');h.assert_lock('fault-control.lock')
            s=h.state();assert s['loaded'] and s['bootouts']==0
            h.set_state(loaded=False,bootouts=1)
            if s['lose_response']:raise Rejected('FINITE_STOP_RESPONSE_LOST')
            return {'returncode':0}
    def assert_lock(self,name):
        fd=os.open(self.root/name,os.O_RDWR)
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return
            raise AssertionError('Expected held '+name)
        finally:os.close(fd)
    def invoke(self,name,cfg,verb,review=None,expected=0,reason=None,shorter=None):
        self.active=cfg;self.first_reads=[];self.ps_count=0;self.print_count=0
        argv=['evolution',verb,'--config',cfg['config_path']]
        if review:argv+=['--review-relative',str(Path(review).relative_to(self.dep.path('operation_root')))]
        if verb=='prepare':argv+=['--output-relative',str(Path(cfg['evolution_plan']).relative_to(self.dep.path('operation_root')))]
        out=io.StringIO();err=io.StringIO();saved=sys.argv;sys.argv=['ai-engineering-os',*argv]
        start=time.monotonic();wall=time.time();before=self.state();code=0
        try:
            with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
                # Only an explicitly shorter negative input may supply a parent.
                # Every ordinary positive relies entirely on production scopes.
                try:
                    with (deadline_scope(seconds=shorter,category='NEGATIVE_SHORTER_INPUT') if shorter else contextlib.nullcontext()):
                        CLI.main()
                except SystemExit as e:code=e.code
        finally:sys.argv=saved;self.active=None
        raw=out.getvalue() or err.getvalue();value=json.loads(raw) if raw else None
        row={'case':name,'entry':'IN_PROCESS_PUBLIC_MAIN','argv':argv,'exit':code,'expected':expected,'stdout':out.getvalue(),'stderr':err.getvalue(),'started_wall':wall,'elapsed':time.monotonic()-start,'first_acquisitions':self.first_reads,'before_platform':before,'after_platform':self.state(),'negative_shorter_input':shorter}
        self.rows.append(row);self.save()
        assert code==expected,(name,code,value)
        if reason:assert reason in str(value),(name,reason,value)
        assert self.first_reads
        return value
    def save(self):
        (self.output/'matrix-progress.json').write_bytes(encode({'rows':self.rows,'external':self.external}))
    def journal(self):return M.Journal(self.old,self.dep)
    def cancel(self):
        with budget(seconds=35):return self.journal().cancel()
    def begin(self,operation_id):
        h='a'*64;scope={'domain_id':self.old['domain_id'],'generation':self.old['generation'],'config_sha256':M.digest(self.old),'operation_id':operation_id,'root':str(self.root),'input_sha256':h,'continuation':{'path':'finite-envelope','sha256':h},'procedure':{'path':'finite-procedure','sha256':h},'target_sha256':h,'expires_at':int(time.time()*1000)+600000,'deployment_sha256':self.dep.sha,'review':{'finite':True},'decision':{'finite':True}}
        with budget(seconds=35):return self.journal().begin(scope,'finite boot')
    def config(self,name,installation):
        folder=self.base/'configs'/name;folder.mkdir();path=folder/'config-v6.json'
        cfg=copy.deepcopy(self.old);cfg.update(revision=6,review=None,config_path=str(path),evolution_plan=str(folder/'evolution-plan.json'),source_sha256=source_identity(),candidate_source_sha256=candidate_source_identity(),predecessor={'path':str(self.oldpath),'file_sha256':hashlib.sha256(self.oldpath.read_bytes()).hexdigest(),'config_sha256':E.digest(self.old),'runtime_source_sha256':self.old['source_sha256'],'candidate_source_sha256':self.old['candidate_source_sha256'],'review':self.old['review']})
        cfg['installation']=installation;cfg['service'].update(interpreter=installation['interpreter'],interpreter_sha256=installation['files'][installation['interpreter']],program='bridge.mac_local.runner');cfg['service_transition']={'kind':'INSTALLED_RUNTIME'}
        path.write_bytes(encode(cfg))
        with budget(seconds=35):scope=RB.proof(cfg,self.old,deployment=self.dep)
        ref=self.reader.add(RB.MARKER,scope);rp=folder/'source-review.json';rp.write_bytes(encode(ref))
        return cfg,rp,scope
