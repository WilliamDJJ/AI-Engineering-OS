"""Archive-free dependency observation. Returned recipes are data, never authority.

SWIFT_SCAN_JSON_SUBSET/2 is the alternating identity/detail form emitted by the
upstream dependency JSON writer. Only textual Swift, Clang and prebuilt Swift
nodes without CAS, macros, bridging/generated headers are supported. Installed
schema/grammar/effect applicability must be observed separately.
"""
import base64,json,os,re,stat,sys,time
from pathlib import Path
import stage_confinement as C
from stage_errors import Owner
from stage_io import require,encode,sha,pinned,parse,absolute_real,publish_manifest,file_io,object_id
PURPOSE='dependency-discovery'
SCHEMA='DEPENDENCY_DISCOVERY_INPUT/1'
SCRATCH_SCHEMA='DEPENDENCY_DISCOVERY_INPUT/2'
TARGET='arm64-apple-macosx13.0'
LIMITS={'bytes':262144,'nodes':64,'edges':128,'depth':32,'arguments':64,'argument_bytes':4096,'source_bytes':65536}
CHECKS=('current_capture','owner_identity','owner_outcome','physical_collection','stream_integrity','release_once','one_command','protected_command','original_ends','raw_before_assessment','source_binding','graph_data','manifest_reference','required_receipt','discovery_only')
SOURCE_NAMES=('stage_runtime_format.py','stage_object.py','stage_existing_runtime.py','stage_integrated.py','stage_integrated_assessment.py','stage_result.py','stage_sdk_interface.py','stage_capture.py','stage_discovery_cache.py','stage_discovery_observation.py','stage_discovery.py','stage_discovery_graph.py','stage_discovery_assessment.py','stage_native.py','stage_operation.py','stage_owner.py','stage_confinement.py','stage_exec.py','stage_jobs.py','stage_io.py','stage_errors.py','stage_error_transfer.py','stage_broker.py','stage_process.py')
def source_inputs(value,rows):
 require(type(value) is dict and set(value)=={'schema','template','native','main'} and value['schema']=='SAVED_NATIVE_SOURCE/1','SAVED_SOURCE_SCHEMA')
 texts={}
 for name in ('template','native','main'):
  ref=value[name];require(type(ref) is dict and type(ref.get('size')) is int and 0<ref['size']<=LIMITS['source_bytes'],'SOURCE_BYTE_BOUND')
  texts[name]=pinned(ref,rows)
  require(Path(ref['path']).stat().st_uid==os.getuid(),'SOURCE_OWNER')
 require(Path(value['native']['path']).name=='NativePrestart.swift' and Path(value['main']['path']).name=='main.swift' and Path(value['native']['path']).parent==Path(value['main']['path']).parent,'SOURCE_PAIR')
 raw=texts['native']
 pattern=rb'(?m)^(\s*static let descriptorSHA = )"[0-9a-f]{64}"$'
 normalized,n=re.subn(pattern,lambda m:m[1]+b'"@DESCRIPTOR_SHA@"',raw);require(n==1,'SOURCE_DESCRIPTOR_RENDER')
 normalized,n=re.subn(rb'(?m)^(\s*static let uid:uid_t = )[0-9]+$',lambda m:m[1]+b'@OWNER_UID@',normalized);require(n==1,'SOURCE_UID_RENDER')
 require(normalized==texts['template'] and texts['main']==b'NativePrestart.main(desktop:false)\n','SOURCE_TEMPLATE_RELATIONSHIP')
 return {k:value[k] for k in ('template','native','main')}
def source_objects(plan):
 return {k:object_id(Path(plan['sources'][k]['path']).stat(follow_symlinks=False)) for k in ('template','native','main')}

def logical_argv(plan):
 args = [plan['frontend']['path'],'-frontend','-scan-dependencies',plan['sources']['native']['path'],plan['sources']['main']['path'],'-module-name','AIEngineeringNative','-swift-version','5','-target',TARGET,'-sdk',plan['sdk']['path'],'-module-cache-path',plan['output_roots']['non_sdk'],'-o','-']
 if plan['schema']==SCRATCH_SCHEMA:args[-2:-2]=['-sdk-module-cache-path',plan['output_roots']['sdk'],'-clang-scanner-module-cache-path',plan['scratch']['root']]
 return args
def boundary(argv,common):
 images=[argv[0]]+([common['interpreter']['path']] if common['interpreter'] else [])
 terms=lambda n,vs:' '.join('('+n+' '+json.dumps(v)+')' for v in vs)
 ancestors=list(dict.fromkeys(str(p) for root in [common['cwd'],*common['read_roots']] for p in [Path(root),*Path(root).parents]))
 loader='/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld'
 fixed=['/','/System','/System/Volumes','/System/Volumes/Preboot','/System/Volumes/Preboot/Cryptexes','/System/Volumes/Preboot/Cryptexes/OS','/System/Volumes/Preboot/Cryptexes/OS/System','/System/Volumes/Preboot/Cryptexes/OS/System/Library']
 policy='\n'.join(['(version 1)','(deny default)','(allow process-exec '+terms('literal',images)+')','(allow file-read* file-map-executable '+terms('subpath',common['read_roots']+[loader])+')','(allow file-read-metadata file-test-existence '+terms('literal',ancestors)+')','(allow file-read* '+terms('literal',fixed+['/dev/null'])+')','(allow sysctl-read)'])+'\n'
 if 'scratch' in common:
  from stage_discovery_cache import rules
  policy+='\n'.join(rules(common['scratch']))+'\n'
 return {'schema':'PUBLIC_LITERAL_DISCOVERY_BOUNDARY/2' if 'scratch' in common else 'PUBLIC_LITERAL_DISCOVERY_BOUNDARY/1','logical_argv':argv,'physical_argv':[C.WRAPPER,'-p',policy,*argv],'policy':policy,'policy_sha256':sha(policy.encode()),'common':common,'output':None,'images':[C.WRAPPER,*images],'max_exec_events':2}
def validate_boundary(job):
 c=job['confinement'];require(c==boundary(job['argv'],c['common']) and len(c['policy'].encode())<=16384,'DISCOVERY_POLICY_BINDING');return c
def admit(spec,rows):
 path=absolute_real(spec['stage']['admission']);require(path.stat().st_size<=65536,'DISCOVERY_ADMISSION_BOUND')
 data=pinned({'path':str(path),'size':path.stat().st_size,'sha256':spec['registration_sha256']},rows);v=parse(data)
 require(type(v) is dict,'DISCOVERY_INPUT_SCHEMA')
 extended=v.get('schema')==SCRATCH_SCHEMA
 require(set(v)=={'schema','purpose','invocation','profile','target','sources','frontend','sdk','output','parent_object','output_roots','common','source','limits','argv'}|({'scratch','observation'} if extended else set()),'DISCOVERY_INPUT_SCHEMA')
 require(v['schema'] in (SCHEMA,SCRATCH_SCHEMA) and v['purpose']==spec['stage_purpose']==PURPOSE and v['invocation']==spec['invocation'] and v['profile']==spec['execution_profile'] and v['target']==TARGET and v['limits']==LIMITS,'DISCOVERY_INPUT_BINDING')
 require(v['output']==spec['stage']['output'],'DISCOVERY_OUTPUT_BINDING')
 future=C.future_entry(v['output'],v['parent_object']);entry=Path(future['entry'])
 require(v['output_roots']=={'sdk':str(entry/'graph-sdk'),'non_sdk':str(entry/'graph-other')},'DISCOVERY_OUTPUT_ROOTS')
 require(type(v['source']) is list and [r['path'] for r in v['source']]==[str(Path(__file__).with_name(n)) for n in SOURCE_NAMES],'DISCOVERY_SOURCE_BINDING')
 for r in v['source']:pinned(r,rows)
 source_inputs(v['sources'],rows);pinned(v['frontend'],rows)
 sdk=v['sdk'];require(type(sdk) is dict and set(sdk)=={'path','object','settings'},'DISCOVERY_SDK_SCHEMA')
 sdkpath=absolute_real(sdk['path']);s=sdkpath.stat();require(stat.S_ISDIR(s.st_mode) and {k:getattr(s,'st_'+k) for k in ('dev','ino','uid')}==sdk['object'],'DISCOVERY_SDK_OBJECT')
 require(sdk['settings']['path']==str(sdkpath/'SDKSettings.json'),'DISCOVERY_SDK_SETTINGS');pinned(sdk['settings'],rows)
 c=v['common'];require(type(c) is dict and set(c)=={'wrapper','interpreter','read_roots','cwd','file_limit'}|({'scratch'} if extended else set()),'DISCOVERY_COMMON_SCHEMA')
 require(c['cwd']==str(entry) and c['file_limit']==16777216 and c['wrapper']['path']==C.WRAPPER,'DISCOVERY_COMMON_BINDING');pinned(c['wrapper'],rows)
 if c['interpreter'] is not None:pinned(c['interpreter'],rows)
 roots=c['read_roots'];require(type(roots) is list and 1<=len(roots)<=12 and len(roots)==len(set(roots)),'DISCOVERY_READ_BOUND')
 required=[str(Path(v['sources']['native']['path']).parent),sdk['path'],str(Path(v['frontend']['path']).parent),str(Path(__file__).parent)]
 for root in roots:
  p=absolute_real(root);require(p.is_dir() and len(p.parts)>=3 and str(p) not in [str(Path.home()),str(Path.home()/'Desktop')],'DISCOVERY_READ_ROOT')
 require(all(any(Path(r).is_relative_to(Path(root)) for root in roots) for r in required),'DISCOVERY_REQUIRED_READ')
 if v['profile']=='native15':
  require(v['frontend']['path']=='/Library/Developer/CommandLineTools/usr/bin/swift-frontend' and sdk['path']=='/Library/Developer/CommandLineTools/SDKs/MacOSX27.0.sdk' and c['interpreter'] is None,'DISCOVERY_NATIVE_IMAGES')
  allowed={'/Library/Developer/CommandLineTools/usr',sdk['path'],'/System/Library','/usr/lib',str(Path(v['sources']['native']['path']).parent),str(Path(__file__).parent)}
  require(set(roots)<=allowed,'DISCOVERY_NATIVE_READ_SCOPE')
 if extended:
  from stage_discovery_cache import validate
  from stage_discovery_observation import declarations
  validate(v['scratch'],entry);require(c['scratch']==v['scratch'],'DISCOVERY_SCRATCH_BINDING')
  require(not any(Path(v['scratch']['root']).is_relative_to(Path(root)) or Path(root).is_relative_to(entry) for root in roots),'DISCOVERY_SCRATCH_READ_OVERLAP')
  declarations(v,rows)
 require(v['argv']==logical_argv(v),'DISCOVERY_ARGV')
 job={'role':'dependency_scan','argv':v['argv'],'images':[v['frontend']],'graph':{'processes':1,'descendants':0},'max_exec_events':2,'output':None,'confinement':boundary(v['argv'],c)}
 return v,{'purpose':PURPOSE,'jobs':[job],'plan_sha256':spec['registration_sha256'],'profile':v['profile']},future
def operate(spec,broker,errors):
 rows=[];attempts=[];summary=None;receipt=None;scratch=None;scratch_evidence=None
 try:
  parent=absolute_real(Path(spec['stage']['output']).parent);require(parent.stat().st_uid==os.getuid(),'ATTEMPT_PARENT_OWNER')
  publish_manifest({'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'state':'IN_FLIGHT_NO_REPLAY','original_end':spec['effective_end']},parent/('.stage-attempt-'+spec['invocation']+'.json'),rows)
  plan,admission,future=admit(spec,rows)
  if plan['schema']==SCRATCH_SCHEMA:
   from stage_discovery_cache import Scratch
   scratch=Scratch(plan,future,rows,spec['effective_work'])
   owned=scratch.binding['owned_entry'];admission['scratch_binding']=scratch.binding
  else:
   identities={'parent':C.directory_identity(parent)}
   for name in ('output','entry'):
    require(C.directory_identity(parent)==identities['parent'],'DISCOVERY_PARENT_REPLACED')
    Path(future[name]).mkdir(mode=0o700);identities[name]=C.directory_identity(future[name])
   owned={'schema':'MATERIALIZED_ENTRY/1',**{k:future[k] for k in ('parent','output','entry')},'identities':identities}
  admission['owned_entry']=owned
  C.verify_owned(owned);source_inputs(plan['sources'],rows);objects=source_objects(plan)
  job=admission['jobs'][0];validate_boundary(job)
  if scratch is not None:scratch.checkpoint('BEFORE_SCAN');scratch.transition('CHILD_RUNNING')
  result=broker.command({**spec,'argv':job['argv'],'admission':admission,'job_index':0})
  from stage_jobs import collected_job, read_collected_job
  outcome=collected_job(result,spec,job,0);attempts.append(outcome)
  failure=Owner()
  if not outcome['accepted']:failure.record('dependency_command',RuntimeError(outcome['facets'][0]))
  rawref=None
  try:
   # Preserve original receipt and stdout bytes before parsing or assessment.
   rawref=publish_manifest(result,Path(future['entry'])/'command-raw.json',rows)
   for name in ('stdout','stderr'):
    b=base64.b64decode(result['streams'][name],validate=True);p=Path(future['entry'])/('scan-'+name)
    def write(f,b=b):require(f.write(b)==len(b),'DISCOVERY_SHORT_WRITE');f.flush();os.fsync(f.fileno())
    file_io(p,'xb',write,rows);require(file_io(p,'rb',lambda f:f.read(len(b)+1),rows)==b,'DISCOVERY_STREAM_READBACK')
   outcome['diagnostics']={'path':str(Path(future['entry'])/'scan-stderr'),'size':len(base64.b64decode(result['streams']['stderr'])),'sha256':sha(base64.b64decode(result['streams']['stderr']))}
  except BaseException as e:failure.capture('discovery_raw_publication',e)
  if scratch is not None:
   try:
    require(outcome['physical_collection'],'SCRATCH_COLLECTION_UNKNOWN')
    scratch.transition('CHILD_COLLECTED');scratch.checkpoint('AFTER_SCAN');scratch_evidence=scratch.evidence()
   except BaseException as e:failure.capture('scratch_after_collection',e)
   try:scratch.close()
   except BaseException as e:failure.capture('scratch_release',e)
   scratch=None
  failure.raise_original()
  C.verify_owned(owned);source_inputs(plan['sources'],rows);require(source_objects(plan)==objects,'DISCOVERY_SOURCE_REPLACED')
  from stage_discovery_graph import graph
  diagnostic=diagnostics(base64.b64decode(result['streams']['stderr'],validate=True))
  require(diagnostic['error_count']==0,'DISCOVERY_DIAGNOSTIC_ERRORS')
  held=read_collected_job(spec,job,0,rawref,result,result['handoff_argv'],rows)
  original_stdout=base64.b64decode(held['streams']['stdout'],validate=True)
  stdout_ref={'path':str(Path(future['entry'])/'scan-stdout'),'size':len(original_stdout),'sha256':sha(original_stdout)}
  parsed=graph(pinned(stdout_ref,rows),plan,rows)
  value={'schema':'DEPENDENCY_DISCOVERY_MANIFEST/2' if plan['schema']==SCRATCH_SCHEMA else 'DEPENDENCY_DISCOVERY_MANIFEST/1','purpose':PURPOSE,'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'registration_sha256':spec['registration_sha256'],'sources':plan['sources'],'source_objects':objects,'plan':plan,'command_raw':rawref,'stdout':stdout_ref,'job':job,'collection':result,'owned_entry':owned,'checkpoints':[{'phase':p,'binding':owned} for p in ('before_0','after_0')],'graph':parsed,'diagnostics':diagnostic,'graph_scope':'exact saved source bytes only','recipes_executable':False,'compilation_admitted':False,'installation_admitted':False,'production_admitted':False}
  if scratch_evidence is not None:value['scratch']=scratch_evidence;value['observation_schema']=plan['observation']['schema']
  require(len(encode(value))<=1048576,'DISCOVERY_MANIFEST_BOUND')
  summary=publish_manifest(value,Path(future['entry'])/'discovery.json',rows)
  receipt={'schema':'DISCOVERY_ASSESSMENT/2' if plan['schema']==SCRATCH_SCHEMA else 'DISCOVERY_ASSESSMENT/1','purpose':PURPOSE,'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'registration_sha256':spec['registration_sha256'],'manifest':summary,'checks':{'command_collected':outcome['physical_collection'],'command_zero':outcome['exit']==0,'raw_before_parse':True,'source_unchanged':True,'graph_closed':True,'data_only':True,'release_attempts':all(r['attempts']==1 and r['state']=='RELEASED' for r in rows)},'PASS':True}
  if scratch_evidence is not None:receipt['checks'].update(scratch_collected=True,scratch_checkpoint_bounds=True,observation_only=parsed['schema']==plan['observation']['schema'])
  require(all(receipt['checks'].values()),'DISCOVERY_ASSESSMENT_FAILED')
  publish_manifest(receipt,Path(future['entry'])/'discovery-assessment.json',rows)
 except BaseException as e:errors.capture('discovery_operation',e)
 finally:
  if scratch is not None:
   try:scratch.close()
   except BaseException as e:errors.capture('scratch_partial_release',e)
 return {'kind':'complete','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'accepted':errors.primary is None,'summary':summary,'assessment':receipt,'errors':errors.wire(),'resources':rows,'job_outcomes':attempts,'scratch_disposition':('AFTER_SCAN_RETAINED' if scratch_evidence else 'FAILED_PARTIAL_HELD') if 'plan' in locals() and plan['schema']==SCRATCH_SCHEMA else None}


def diagnostics(raw):
 require(type(raw) is bytes and len(raw)<=262144,'DISCOVERY_DIAGNOSTIC_BOUND')
 text=raw.decode('utf-8',errors='strict');lines=text.splitlines()
 errors=[i+1 for i,line in enumerate(lines) if re.search(r'(?:^|[ :])(?:fatal )?error:',line)]
 return {'schema':'DISCOVERY_DIAGNOSTICS/1','original_size':len(raw),'original_sha256':sha(raw),
  'error_count':len(errors),'error_lines':errors,'scope':'Observed error:/fatal error: diagnostic syntax; original bytes retained; exit and graph gates remain independently required.'}
