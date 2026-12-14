"""Discovery-only scratch. Checkpoints are inventories, not continuous quotas.

No file in this namespace is a validated module or permission for compilation.
The existing operation owns these descriptors; this module creates no process.
"""
import hashlib,json,os,re,stat,time
from pathlib import Path
from stage_io import require,absolute_real,object_id,Releases
from stage_errors import Owner
import stage_confinement as C

LIMITS={'objects':64,'depth':4,'aggregate_bytes':16777216,'file_bytes':16777216,'component_bytes':128}
COMPILER_V2_LIMITS={'objects':192,'depth':4,'aggregate_bytes':167772160,'file_bytes':16777216,'component_bytes':128}
PHASES=['ABSENT','CREATED_EMPTY','BEFORE_SCAN','CHILD_RUNNING','CHILD_COLLECTED','AFTER_SCAN']
def declaration(entry):
 return {'schema':'SCANNER_SCRATCH/1','root':str(Path(entry)/'scanner-cache'),'limits':LIMITS,'writer_phase':'dependency_scan','retention':'inert_evidence','transient_peak':'NOT_MEASURED'}
def compiler_declaration(entry,plan=None):
 value={'schema':'COMPILER_SCRATCH/1','root':str(Path(entry)/'module-cache'),'limits':dict(LIMITS),'writer_phase':'native_object','retention':'inert_evidence','transient_peak':'NOT_MEASURED'}
 if plan is not None:
  import stage_object as O
  value.update(schema='COMPILER_SCRATCH/2',limits=dict(COMPILER_V2_LIMITS),profile_id=O.WORKING_SET_PROFILE,package_version=O.PACKAGE_VERSION,input_binding_sha256=O.input_binding(plan))
  if plan['schema']==O.SCHEMA_V3:
   value.update(schema='COMPILER_SCRATCH/3',writer_phase='combined_object',profile_id='combined-object-working-set/1')
 return value
def contract(schema):
 require(type(schema) is str and schema in ('SCANNER_SCRATCH/1','COMPILER_SCRATCH/1','COMPILER_SCRATCH/2','COMPILER_SCRATCH/3'),'SCRATCH_CONTRACT')
 return ('compiler' if schema.startswith('COMPILER_') else 'scanner')
def phases(schema):
 return [p.replace('SCAN','COMPILE') for p in PHASES] if contract(schema)=='compiler' else PHASES
def validate(value,entry,schema='SCANNER_SCRATCH/1'):
 expected=compiler_declaration(entry) if contract(schema)=='compiler' else declaration(entry)
 if schema in ('COMPILER_SCRATCH/2','COMPILER_SCRATCH/3'):
  import stage_object as O
  require(type(value) is dict and type(value.get('input_binding_sha256')) is str and re.fullmatch('[0-9a-f]{64}',value['input_binding_sha256']),'SCRATCH_INPUT_BINDING')
  expected.update(schema=schema,limits=COMPILER_V2_LIMITS,profile_id=O.WORKING_SET_PROFILE,package_version=O.PACKAGE_VERSION,input_binding_sha256=value['input_binding_sha256'])
  if schema=='COMPILER_SCRATCH/3':expected.update(schema=schema,writer_phase='combined_object',profile_id='combined-object-working-set/1')
 require(type(value) is dict and set(value)==set(expected) and value==expected and type(value['limits']) is dict and all(type(x) is int for x in value['limits'].values()),'SCRATCH_DECLARATION')
 absolute_real(value['root'])
 return expected['limits']
def component(value):
 return type(value) is str and value not in ('.','..') and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',value) is not None
def directory(s):
 require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,'SCRATCH_DIRECTORY')
 return {k:getattr(s,'st_'+k) for k in ('dev','ino','uid','mode')}
def stable(s):
 return {**object_id(s),'mtime_ns':s.st_mtime_ns,'ctime_ns':s.st_ctime_ns}
def rules(value):
 """Literal anchored namespace; no root write capability or link operation."""
 root=value['root'];require(re.fullmatch(r'[A-Za-z0-9_./ -]+',root),'SCRATCH_POLICY_ROOT')
 literal=root.replace('.','[.]')
 char='[-A-Za-z0-9_.]';part=char+'+'
 pattern='^'+literal+'/'+part+'(/'+part+')?(/'+part+')?(/'+part+')?$'
 # Seatbelt's regex dialect is narrower than Python's. Use the established
 # literal-dot form and elementary repetition, not Python escapes or {m,n}.
 overlong='/'+'[^/]'*129
 within='(require-all (regex #'+json.dumps(pattern)+') (require-not (regex #'+json.dumps(overlong)+')))'
 types='(require-any (vnode-type REGULAR-FILE) (vnode-type DIRECTORY))'
 return [
  '(allow file-read* file-test-existence (literal '+json.dumps(root)+') '+within+')',
  '(allow file-write-create file-write-data file-write-unlink (require-all '+within+' '+types+'))',
  '(deny file-link (with no-log))',
  '(deny file-map-executable (subpath '+json.dumps(root)+'))']

def verify_binding(value):
 require(type(value) is dict and set(value)=={'schema','root','owned_entry','identity'} and value['schema'] in ('SCANNER_SCRATCH_BINDING/1','COMPILER_SCRATCH_BINDING/1'),'SCRATCH_BINDING')
 C.verify_owned(value['owned_entry']);leaf='module-cache' if value['schema']=='COMPILER_SCRATCH_BINDING/1' else 'scanner-cache'
 require(value['root']==str(Path(value['owned_entry']['entry'])/leaf),'SCRATCH_ROOT_BINDING')
 p=absolute_real(value['root']);require(directory(p.stat(follow_symlinks=False))==value['identity'],'SCRATCH_ROOT_REPLACED')

class Scratch:
 def __init__(self,plan,future,rows,end,create=True,binding=None):
  self.plan=plan;self.future=future;self.rows=rows;self.end=end;self.errors=Owner();self.releases=Releases(self.errors);self.fds={};self.checks=[];self.phases=[];self.binding=None
  try:
   self.schema=plan['scratch']['schema'];self.compiler=contract(self.schema)=='compiler'
   require(not self.compiler or plan['purpose']=='object-compilation-observation','SCRATCH_PURPOSE')
   self.limits=validate(plan['scratch'],future['entry'],self.schema)
   if self.schema in ('COMPILER_SCRATCH/2','COMPILER_SCRATCH/3'):
    import stage_object as O
    O.validate_profile(plan)
   self.tick()
   parent=absolute_real(future['parent']);pfd=self.own('parent',os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW));self.fds['parent']=pfd
   actual=C.directory_identity(parent);require({k:actual[k] for k in ('dev','ino','uid')}==future['parent_object'],'SCRATCH_PARENT_OBJECT')
   identities={'parent':actual}
   if create:self.phases.append('ABSENT')
   for name,par,leaf in [('output','parent',Path(future['output']).name),('entry','output','entry'),('root','entry','module-cache' if self.compiler else 'scanner-cache')]:
    if create:os.mkdir(leaf,0o700,dir_fd=self.fds[par])
    fd=self.own(name,os.open(leaf,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=self.fds[par]));self.fds[name]=fd
    ident=directory(os.fstat(fd))
    if name!='root':identities[name]=ident
   owned={'schema':'MATERIALIZED_ENTRY/1',**{k:future[k] for k in ('parent','output','entry')},'identities':identities}
   self.binding={'schema':'COMPILER_SCRATCH_BINDING/1' if self.compiler else 'SCANNER_SCRATCH_BINDING/1','root':plan['scratch']['root'],'owned_entry':owned,'identity':directory(os.fstat(self.fds['root']))}
   if binding is not None:require(self.binding==binding,'SCRATCH_REOPENED_IDENTITY')
   self.verify()
   if create:
    self.phases.append('CREATED_EMPTY');empty=self.scan();require(len(empty['objects'])==1,'SCRATCH_NOT_EMPTY')
  except BaseException as e:
   self.errors.capture('scratch_acquisition',e);self.close();self.errors.raise_original()
 def tick(self):require(time.monotonic()<self.end,'SCRATCH_ORIGINAL_END')
 def own(self,name,fd):return self.releases.own('scratch:'+name,fd,os.close)
 def verify(self):
  self.tick();verify_binding(self.binding)
  for name in ('parent','output','entry','root'):
   expected=self.binding['identity'] if name=='root' else self.binding['owned_entry']['identities'][name]
   actual=directory(os.fstat(self.fds[name])) if name!='parent' else C.directory_identity(self.future['parent'])
   require(actual==expected,'SCRATCH_OPEN_OBJECT_REPLACED')
   require({k:getattr(os.fstat(self.fds[name]),'st_'+k) for k in expected}==expected,'SCRATCH_OPEN_OBJECT_REPLACED')
 def open_relative(self,parts,resources):
  parent=self.fds['root'];previous=None
  for i,part in enumerate(parts):
   self.tick();require(component(part),'SCRATCH_NAME')
   fd=resources.own('walk:'+str(i)+':'+part,os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent),os.close)
   directory(os.fstat(fd))
   if previous is not None:resources.release(previous)
   previous=resources.slots[-1];parent=fd
  return parent
 def scan(self):
  self.verify();objects=[{'path':'.','kind':'directory','object':stable(os.fstat(self.fds['root']))}];pending=[()];total=0
  while pending:
   parts=pending.pop(0);errors=Owner();resources=Releases(errors)
   try:
    fd=self.open_relative(parts,resources);before=stable(os.fstat(fd))
    iterator=resources.own('scan:'+('/'.join(parts) or '.'),os.scandir(fd),lambda x:x.close())
    for item in iterator:
     self.tick();require(len(objects)<self.limits['objects'],'SCRATCH_OBJECT_BOUND');require(component(item.name),'SCRATCH_NAME')
     child=(*parts,item.name);require(len(child)<=4,'SCRATCH_DEPTH_BOUND');s=os.stat(item.name,dir_fd=fd,follow_symlinks=False)
     require(s.st_uid==os.getuid() and not s.st_mode&0o022,'SCRATCH_OWNER_MODE')
     obj={'path':'/'.join(child),'object':stable(s)}
     if stat.S_ISDIR(s.st_mode):directory(s);obj['kind']='directory';pending.append(child)
     else:
      require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'SCRATCH_FILE_TYPE_LINK');require(s.st_size<=self.limits['file_bytes'] and total+s.st_size<=self.limits['aggregate_bytes'],'SCRATCH_BYTE_BOUND')
      filefd=resources.own('file:'+obj['path'],os.open(item.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),os.close);slot=resources.slots[-1]
      require(stable(os.fstat(filefd))==stable(s),'SCRATCH_FILE_REPLACED');h=hashlib.sha256();size=0
      while True:
       self.tick();b=os.read(filefd,min(65536,s.st_size+1-size))
       if not b:break
       size+=len(b);require(size<=s.st_size,'SCRATCH_FILE_GREW');h.update(b)
      require(size==s.st_size and stable(os.fstat(filefd))==stable(s)==stable(os.stat(item.name,dir_fd=fd,follow_symlinks=False)),'SCRATCH_FILE_REPLACED')
      resources.release(slot);obj.update(kind='regular',sha256=h.hexdigest());total+=size
     objects.append(obj)
    require(stable(os.fstat(fd))==before,'SCRATCH_DIRECTORY_CHANGED')
   except BaseException as e:errors.capture('scratch_inventory',e)
   finally:resources.all();self.rows.extend(resources.rows)
   errors.raise_original()
  self.verify();return {'objects':sorted(objects,key=lambda x:x['path']),'bytes':total,'transient_peak':'NOT_MEASURED'}
 def checkpoint(self,phase):
  expected=phases(self.schema)[2 if not self.checks else 5];require(phase==expected,'SCRATCH_PHASE')
  value=self.scan();self.checks.append({'phase':phase,'inventory':value});self.phases.append(phase);return value
 def transition(self,phase):
  require((self.phases[-1],phase) in [(phases(self.schema)[2],'CHILD_RUNNING'),('CHILD_RUNNING','CHILD_COLLECTED')],'SCRATCH_PHASE');self.phases.append(phase)
 def evidence(self):
  require(self.phases==phases(self.schema),'SCRATCH_PHASE_SEQUENCE')
  return {'schema':'COMPILER_SCRATCH_EVIDENCE/'+self.schema.rsplit('/',1)[1] if self.compiler else 'SCANNER_SCRATCH_EVIDENCE/1','binding':self.binding,'phases':self.phases,'checks':self.checks,'retention':'inert_evidence','execution_authority':False}
 def close(self):
  self.releases.all();self.rows.extend(self.releases.rows);self.releases.rows=[]
  self.errors.raise_original()

def assess(plan,evidence,rows,end):
 compiler=contract(plan['scratch']['schema'])=='compiler'
 require(evidence['schema']==('COMPILER_SCRATCH_EVIDENCE/'+plan['scratch']['schema'].rsplit('/',1)[1] if compiler else 'SCANNER_SCRATCH_EVIDENCE/1') and evidence['phases']==phases(plan['scratch']['schema']) and evidence['retention']=='inert_evidence' and evidence['execution_authority'] is False,'SCRATCH_EVIDENCE_SCHEMA')
 binding=evidence['binding'];owned=binding['owned_entry'];future={'schema':'OWNED_ENTRY_LIFECYCLE/1',**{k:owned[k] for k in ('parent','output','entry')},'parent_object':plan['parent_object']}
 errors=Owner();obj=None
 try:
  obj=Scratch(plan,future,rows,end,False,binding);value=obj.scan()
  checks=evidence['checks'];require(len(checks)==2 and [x['phase'] for x in checks]==[phases(plan['scratch']['schema'])[i] for i in (2,5)] and len(checks[0]['inventory']['objects'])==1,'SCRATCH_EVIDENCE_CHECKPOINTS')
  require(value==checks[1]['inventory'],'SCRATCH_POST_COLLECTION_MUTATION')
 except BaseException as e:errors.capture('scratch_assessment',e)
 finally:
  if obj is not None:
   try:obj.close()
   except BaseException as e:errors.capture('scratch_assessment_release',e)
 errors.raise_original();return {'phase':'ASSESSED','inventory':value,'binding':binding}
