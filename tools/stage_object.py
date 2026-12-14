"""One archive-free object observation. No link, materialization or execution.

The closed purpose reuses the existing direct object argv, independent owner,
file ownership and finite scratch traversal. An object is inert retained data;
even a structurally valid synthetic object grants no native/install authority.
"""
import base64,json,os,stat,struct,time
from pathlib import Path
import stage_confinement as C
import stage_discovery as D
import stage_discovery_cache as S
from stage_errors import Owner
from stage_io import require,pinned,parse,sha,absolute_real,object_id,Releases,publish_manifest
PURPOSE='object-compilation-observation'
SCHEMA='OBJECT_COMPILATION_INPUT/1'
SCHEMA_V2='OBJECT_COMPILATION_INPUT/2'
SCHEMA_V3='OBJECT_COMPILATION_INPUT/3'
PACKAGE_VERSION='1.1.61'
WORKING_SET_PROFILE='one-object-working-set/1'
# Public compatibility excludes installation-specific rendered bytes. The exact
# rendered source remains bound by registration, input_projection, pinned reads
# and source_inputs template normalization at admission and saved assessment.
NATIVE_COMPATIBILITY={'frontend':'cf81104bf554eef05e28a8bb5285c763f1323b4511b944d755d8bdd6cb8db717','sdk_settings':'7b93ad7e534cc4b31c6a4e39d19b5e0288acf2168c2649479a796d1cb51939fb','template':'bda40a07ca852e35415f70f996f988e2ce138470b9735da6fbc518fc71af4080','main':'be0fc71edcefe78c2cf3d631a259022c7d43f63fa6d5f90a350df1c7edd166ef'}

XCODE_FRONTEND = (C.XCODE_USR + '/bin/swift-frontend', 174291824,
        '448457da9a8a56741f2c8c4b8931e85b7377fc009c16918cd8ac1a8a3210ea1f', 0o755)
XCODE_SETTINGS = (C.XCODE_SDK + '/SDKSettings.json', 8018,
        '82165b15ee21419d4cffaba8895797391b908ac9499ba70f561f3e1bd16758d6', 0o644)

def check_xcode_file(ref, expected):
    path, size, content, permissions = expected
    require(ref == {'path': path, 'size': size, 'sha256': content}, 'XCODE_FILE_BINDING')
    st = absolute_real(path).stat(follow_symlinks=False)
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == permissions, 'XCODE_FILE_OBJECT')


def xcode_frontend(plan):
    return plan['profile'] == 'native15' and plan['frontend']['path'] == XCODE_FRONTEND[0]


def schema_version(schema):
 require(type(schema) is str and schema in (SCHEMA,SCHEMA_V2,SCHEMA_V3),'OBJECT_INPUT_BINDING')
 return int(schema.rsplit('/',1)[1])

def input_projection(plan):
 # Exact finite projection. Scratch and common.scratch are deliberately absent:
 # the digest binds all selected inputs without a recursive self-reference.
 keys=('purpose','schema','package_version','profile','target','sources','frontend','sdk','resource_directory','output','parent_object','argv','source')
 value={k:plan[k] for k in keys}
 value['common']={k:plan['common'][k] for k in ('wrapper','interpreter','read_roots','cwd','file_limit')}
 return value

def input_binding(plan):
 return sha(json.dumps(input_projection(plan),sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii'))

def validate_profile(plan):
 version=schema_version(plan['schema'])
 expected='COMPILER_SCRATCH/'+str(version)
 require(plan['scratch']['schema']==expected and plan['common']['scratch']==plan['scratch'],'OBJECT_SCRATCH_BINDING')
 S.validate(plan['scratch'],Path(plan['output'])/'entry',expected)
 if version>=2:
  require(plan['package_version']==PACKAGE_VERSION and plan['profile'] in ('source','native15'),'OBJECT_PACKAGE_PROFILE')
  require(plan['scratch']['input_binding_sha256']==input_binding(plan),'OBJECT_INPUT_COHORT_BINDING')
  if plan['profile']=='native15':
   actual={'frontend':plan['frontend']['sha256'],'sdk_settings':plan['sdk']['settings']['sha256'],**{k:plan['sources'][k]['sha256'] for k in ('template','main')}}
   expected = NATIVE_COMPATIBILITY
   if xcode_frontend(plan):
    expected = {**expected, 'frontend': XCODE_FRONTEND[2], 'sdk_settings': XCODE_SETTINGS[2]}
   require(actual==expected and plan['target']==D.TARGET and plan['resource_directory'] is None,'OBJECT_NATIVE_COHORT')
 return version

CHECKS=('current_capture','owner_identity','owner_outcome','physical_collection','stream_integrity','release_once','one_command','protected_command','original_ends','raw_before_assessment','source_binding','object_data','manifest_reference','required_receipt','object_only')
LIMITS={'source_bytes':65536,'object_bytes':16777216,'arguments':64,'argument_bytes':4096}
RECEIPT_CHECKS=('command_collected','command_zero','raw_before_inspection','source_unchanged','object_structure','cache_collected','cache_checkpoint_bounds','child_umask','observation_only','release_attempts')

def argv(plan):
 from stage_jobs import object_argv
 resource=[] if plan['resource_directory'] is None else ['-resource-dir',plan['resource_directory']['path']]
 role = 'combined_object' if plan['schema']==SCHEMA_V3 else 'native_object'
 return object_argv(plan['frontend']['path'],plan['sdk']['path'],Path(plan['output'])/'entry',role,resource)

def boundary(args,common,output,*,source_paths=None):
 # Reuse the literal read and anchored scratch policy, with one literal output.
 base=D.boundary(args,common);entry=Path(common['cwd'])
 paths=[str(entry/name) for name in (('NativePrestart.swift','main.swift') if source_paths is None else source_paths)]
 terms=' '.join('(literal '+json.dumps(x)+')' for x in paths)
 policy=base['policy']+('(allow file-read* '+terms+')\n' if paths else '')
 policy+='(allow file-read* file-write-create file-write-data (require-all (literal '+json.dumps(output)+') (vnode-type REGULAR-FILE)))\n'
 policy+='(deny file-map-executable (literal '+json.dumps(output)+'))\n'
 return {**base,'schema':'PUBLIC_LITERAL_OBJECT_BOUNDARY/1','policy':policy,'policy_sha256':sha(policy.encode()),'physical_argv':[C.WRAPPER,'-p',policy,*args],'output':output,'child_umask':0o077}

def validate_boundary(job):
 c=job['confinement'];require(job['role']=='native_object' and c==boundary(job['argv'],c['common'],job['output']) and len(c['policy'].encode())<=16384,'OBJECT_POLICY_BINDING')
 require(job['output']==str(Path(c['common']['cwd'])/'native_object.o'),'OBJECT_OUTPUT_BINDING')
 require(c['common']['scratch']['schema'] in ('COMPILER_SCRATCH/1','COMPILER_SCRATCH/2'),'OBJECT_SCRATCH_BINDING')
 S.validate(c['common']['scratch'],c['common']['cwd'],c['common']['scratch']['schema'])
 return c

def admit(spec,rows,existing_owned=None,*,integrated_limited=False,integrated_single=False):
 p=absolute_real(spec['stage']['admission']);require(p.stat().st_size<=65536,'OBJECT_ADMISSION_BOUND')
 plan=parse(pinned({'path':str(p),'size':p.stat().st_size,'sha256':spec['registration_sha256']},rows))
 require(type(plan) is dict,'OBJECT_INPUT_SCHEMA');version=schema_version(plan.get('schema'))
 require(set(plan)=={'schema','purpose','invocation','profile','target','sources','frontend','sdk','output','parent_object','common','source','limits','argv','scratch','resource_directory'}|({'package_version'} if version>=2 else set()),'OBJECT_INPUT_SCHEMA')
 require((plan['schema']==SCHEMA_V3)==integrated_single and plan['schema'] in (SCHEMA,SCHEMA_V2,SCHEMA_V3) and plan['purpose']==spec['stage_purpose']==PURPOSE and plan['invocation']==spec['invocation'] and plan['profile']==spec['execution_profile'] and plan['target']==D.TARGET and plan['limits']==LIMITS,'OBJECT_INPUT_BINDING')
 require(plan['output']==spec['stage']['output'],'OBJECT_OUTPUT_BINDING')
 if plan['frontend']['path'] == XCODE_FRONTEND[0]:
  require(plan['profile'] == 'native15' and integrated_limited and version in (2,3),
          'XCODE_LIMITED_INTEGRATED_REQUIRED')
 if integrated_single and plan['profile']=='native15':
  require(xcode_frontend(plan),'SINGLE_SOURCE_XCODE_REQUIRED')
 if existing_owned is None:future=C.future_entry(plan['output'],plan['parent_object'])
 else:
  C.verify_owned(existing_owned)
  require(existing_owned['output']==plan['output'] and {k:existing_owned['identities']['parent'][k] for k in ('dev','ino','uid')}==plan['parent_object'],'OBJECT_EXISTING_OWNER_BINDING')
  future={**{k:existing_owned[k] for k in ('parent','output','entry')},'parent_object':plan['parent_object']}
 entry=Path(future['entry'])
 require([r['path'] for r in plan['source']]==[str(Path(__file__).with_name(n)) for n in D.SOURCE_NAMES],'OBJECT_SOURCE_BINDING')
 for r in plan['source']:pinned(r,rows)
 D.source_inputs(plan['sources'],rows);pinned(plan['frontend'],rows)
 sdk=plan['sdk'];require(type(sdk) is dict and set(sdk)=={'path','object','settings'},'OBJECT_SDK_SCHEMA')
 path=absolute_real(sdk['path']);st=path.stat(follow_symlinks=False)
 require(stat.S_ISDIR(st.st_mode) and {k:getattr(st,'st_'+k) for k in ('dev','ino','uid')}==sdk['object'],'OBJECT_SDK_OBJECT')
 require(sdk['settings']['path']==str(path/'SDKSettings.json'),'OBJECT_SDK_SETTINGS');pinned(sdk['settings'],rows)
 c=plan['common'];require(type(c) is dict and set(c)=={'wrapper','interpreter','read_roots','cwd','file_limit','scratch'},'OBJECT_COMMON_SCHEMA')
 require(c['cwd']==str(entry) and c['file_limit']==16777216 and c['wrapper']['path']==C.WRAPPER,'OBJECT_COMMON_BINDING');pinned(c['wrapper'],rows)
 if c['interpreter'] is not None:pinned(c['interpreter'],rows)
 roots=c['read_roots'];require(type(roots) is list and 1<=len(roots)<=12 and len(roots)==len(set(roots)),'OBJECT_READ_BOUND')
 for root in roots:
  q=absolute_real(root);require(q.is_dir() and len(q.parts)>=3 and str(q) not in (str(Path.home()),str(Path.home()/'Desktop')),'OBJECT_READ_ROOT')
 required=[str(Path(plan['sources']['native']['path']).parent),sdk['path'],str(Path(plan['frontend']['path']).parent),str(Path(__file__).parent)]
 resource=plan['resource_directory']
 if resource is not None:
  require(type(resource) is dict and set(resource)=={'path','object'},'OBJECT_RESOURCE_SCHEMA');rp=absolute_real(resource['path']);rs=rp.stat()
  require(stat.S_ISDIR(rs.st_mode) and resource['object']=={k:getattr(rs,'st_'+k) for k in ('dev','ino','uid')},'OBJECT_RESOURCE_OBJECT');required.append(str(rp))
 require(all(any(Path(q).is_relative_to(Path(root)) for root in roots) for q in required),'OBJECT_REQUIRED_READ')
 require(not any(entry.is_relative_to(Path(root)) or Path(root).is_relative_to(entry) for root in roots),'OBJECT_CACHE_READ_OVERLAP')
 if xcode_frontend(plan):
  require(resource is None and c['interpreter'] is None,
          'XCODE_LIMITED_INTEGRATED_REQUIRED')
  require(sdk['path'] == C.XCODE_SDK and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o755,
          'XCODE_SDK_OBJECT')
  tool_stat = absolute_real(C.XCODE_USR).stat(follow_symlinks=False)
  require(tool_stat.st_uid == 0 and tool_stat.st_mode == 0o40755, 'XCODE_TOOL_DIRECTORY')
  check_xcode_file(c['wrapper'], (C.WRAPPER, 135136,
                   '58839ef01b4eef8aac0d2aa8f9d1c074ae45aafe3533965b030672450064acc8', 0o755))
  check_xcode_file(plan['frontend'], XCODE_FRONTEND)
  check_xcode_file(sdk['settings'], XCODE_SETTINGS)
  allowed = {C.XCODE_USR, C.XCODE_SDK, '/System/Library', '/usr/lib',
             str(Path(plan['sources']['native']['path']).parent), str(Path(__file__).parent)}
  require(set(roots) == allowed, 'OBJECT_NATIVE_READ_SCOPE')
 elif plan['profile']=='native15':
  require(plan['frontend']['path']=='/Library/Developer/CommandLineTools/usr/bin/swift-frontend' and sdk['path']=='/Library/Developer/CommandLineTools/SDKs/MacOSX27.0.sdk' and c['interpreter'] is None,'OBJECT_NATIVE_IMAGES')
  allowed={'/Library/Developer/CommandLineTools/usr',sdk['path'],'/System/Library','/usr/lib',str(Path(plan['sources']['native']['path']).parent),str(Path(__file__).parent)}
  require(set(roots)<=allowed and (resource is None or resource['path']=='/Library/Developer/CommandLineTools/usr/lib/swift'),'OBJECT_NATIVE_READ_SCOPE')
 validate_profile(plan)
 require(plan['argv']==argv(plan) and len(plan['argv'])<=64 and all(type(x) is str and len(x.encode())<=4096 for x in plan['argv']),'OBJECT_ARGV')
 if integrated_single:
  return plan, None, future
 output=str(entry/'native_object.o')
 job={'role':'native_object','argv':plan['argv'],'images':[plan['frontend']],'graph':{'processes':1,'descendants':0},'max_exec_events':2,'output':output,'confinement':boundary(plan['argv'],c,output)}
 return plan,{'purpose':PURPOSE,'jobs':[job],'plan_sha256':spec['registration_sha256'],'profile':plan['profile']},future

def copy_sources(plan,scratch,rows):
 result={};errors=Owner();owned=Releases(errors)
 try:
  for key,leaf in [('native','NativePrestart.swift'),('main','main.swift')]:
   scratch.verify();data=pinned(plan['sources'][key],rows)
   fd=owned.own('object_source:'+leaf,os.open(leaf,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=scratch.fds['entry']),os.close)
   at=0
   while at<len(data):
    scratch.tick();n=os.write(fd,data[at:]);require(n>0,'OBJECT_SOURCE_SHORT_WRITE');at+=n
   os.fsync(fd);identity=object_id(os.fstat(fd));owned.release(owned.slots[-1]);errors.raise_original()
   ref={'path':str(Path(plan['output'])/'entry'/leaf),'size':len(data),'sha256':sha(data)}
   require(pinned(ref,rows)==data and object_id(Path(ref['path']).stat(follow_symlinks=False))==identity,'OBJECT_SOURCE_COPY_BINDING')
   result[key]={'reference':ref,'object':identity}
 except BaseException as error:errors.capture('object_source_copy',error)
 finally:owned.all();rows.extend(owned.rows)
 errors.raise_original();return result

def verify_sources(plan,copies,rows):
 require(set(copies)=={'native','main'},'OBJECT_SOURCE_COPIES')
 for key,leaf in [('native','NativePrestart.swift'),('main','main.swift')]:
  item=copies[key];ref=item['reference'];require(ref=={**plan['sources'][key],'path':str(Path(plan['output'])/'entry'/leaf)},'OBJECT_SOURCE_COPY_BINDING')
  pinned(ref,rows);require(object_id(Path(ref['path']).stat(follow_symlinks=False))==item['object'],'OBJECT_SOURCE_REPLACED')
 D.source_inputs(plan['sources'],rows)

def load_commands(data, count, size, purpose):
    require(1 <= count <= 64 and 8 * count <= size <= 16384
            and 32 + size <= len(data), purpose + '_LOAD_COMMAND_BOUND')
    cursor, end = 32, 32 + size
    for _ in range(count):
        require(cursor + 8 <= end, purpose + '_LOAD_COMMAND_BOUND')
        command, length = struct.unpack_from('<2I', data, cursor)
        require(8 <= length <= end - cursor and length % 8 == 0,
                purpose + '_LOAD_COMMAND_SIZE')
        yield command, cursor, length
        cursor += length
    require(cursor == end, purpose + '_LOAD_COMMAND_BOUND')


def load_command_ids(data, count, size, purpose):
    return [command for command, _, _ in load_commands(data, count, size, purpose)]

def object_data(path,rows):
 from stage_jobs import snapshot
 data,identity=snapshot(path,16777216,rows,with_identity=True);require(len(data)>=32,'OBJECT_MACHO_HEADER')
 magic,cpu,subtype,kind,count,size,flags,reserved=struct.unpack('<8I',data[:32])
 require(magic==0xfeedfacf and cpu==0x0100000c and subtype==0 and kind==1 and reserved==0,'OBJECT_MACHO_TARGET_TYPE')
 commands=load_command_ids(data,count,size,'OBJECT')
 require(0x19 in commands,'OBJECT_SEGMENT_REQUIRED')
 return {'reference':{'path':str(path),'size':len(data),'sha256':sha(data)},'object':identity,'format':'MH_OBJECT_arm64','validation':'BOUNDED_STRUCTURE_NOT_SEMANTIC_OR_EXECUTION_AUTHORITY','load_commands':commands}

def manifest_bytes(manifest,version):
 require(type(version) is int and version in (1,2),'OBJECT_MANIFEST_VERSION')
 raw=((json.dumps(manifest,separators=(',',':')) if version==2 else json.dumps(manifest,indent=2))+'\n').encode()
 require(len(raw)<=131072,'OBJECT_MANIFEST_BOUND')
 return raw

def operate(spec,broker,errors):
 rows=[];outcomes=[];summary=None;receipt=None;scratch=None;retained={}
 try:
  parent=absolute_real(Path(spec['stage']['output']).parent);require(parent.stat().st_uid==os.getuid(),'ATTEMPT_PARENT_OWNER')
  publish_manifest({'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'state':'IN_FLIGHT_NO_REPLAY','original_end':spec['effective_end']},parent/('.stage-attempt-'+spec['invocation']+'.json'),rows)
  from stage_jobs import admit_object,collected_job
  plan,admission,future=admit_object(spec,rows);scratch=S.Scratch(plan,future,rows,spec['effective_work']);entry=Path(future['entry'])
  admission.update(owned_entry=scratch.binding['owned_entry'],scratch_binding=scratch.binding)
  objects=D.source_objects(plan);copies=copy_sources(plan,scratch,rows);job=admission['jobs'][0]
  require(not Path(job['output']).exists() and not Path(job['output']).is_symlink(),'OBJECT_OUTPUT_PREEXISTING')
  scratch.checkpoint('BEFORE_COMPILE');scratch.transition('CHILD_RUNNING');validate_boundary(job)
  verify_sources(plan,copies,rows);pinned(plan['frontend'],rows)
  if plan['common']['interpreter']:pinned(plan['common']['interpreter'],rows)
  collection=broker.command({**spec,'argv':job['argv'],'admission':admission,'job_index':0});failure=Owner()
  try:
   outcome=collected_job(collection,spec,job,0);outcomes.append(outcome)
   if not outcome['accepted']:failure.record('object_job',RuntimeError(outcome['facets'][0] if outcome['facets'] else 'OBJECT_JOB_REFUSED'))
  except BaseException as error:failure.capture('object_receipt',error)
  try:
   require(len((json.dumps(collection,indent=2)+'\n').encode())<=800000,'OBJECT_COMMAND_RAW_BOUND')
   raw=publish_manifest(collection,entry/'command-raw.json',rows);retained['command_raw']=raw
   for name in ('stdout','stderr'):
    data=base64.b64decode(collection['streams'][name],validate=True)
    require(len(data)<=262144,'OBJECT_STREAM_BOUND')
    from stage_io import file_io
    def write(f,d=data):require(f.write(d)==len(d),'OBJECT_STREAM_WRITE');f.flush();os.fsync(f.fileno())
    file_io(entry/('compile-'+name),'xb',write,rows)
    require(file_io(entry/('compile-'+name),'rb',lambda f:f.read(len(data)+1),rows)==data,'OBJECT_STREAM_READBACK')
    retained[name]={'path':str(entry/('compile-'+name)),'size':len(data),'sha256':sha(data)}
   if outcomes:outcomes[-1]['diagnostics']=retained['stderr']
  except BaseException as error:failure.capture('object_raw_publication',error)
  try:
   require(collection.get('physical_collection') is True,'OBJECT_COLLECTION_UNKNOWN');scratch.transition('CHILD_COLLECTED');scratch.verify();scratch.checkpoint('AFTER_COMPILE')
   cache=scratch.evidence()
  except BaseException as error:failure.capture('object_after_collection',error)
  try:scratch.close();scratch=None
  except BaseException as error:failure.capture('object_cache_release',error);scratch=None
  failure.raise_original()
  C.verify_owned(admission['owned_entry']);verify_sources(plan,copies,rows);require(D.source_objects(plan)==objects,'OBJECT_INPUT_REPLACED')
  product=object_data(Path(job['output']),rows);diagnostic=D.diagnostics(base64.b64decode(collection['streams']['stderr'],validate=True));require(diagnostic['error_count']==0,'OBJECT_DIAGNOSTIC_ERRORS')
  version=schema_version(plan['schema'])
  manifest={'schema':'OBJECT_OBSERVATION_MANIFEST/'+str(version),'purpose':PURPOSE,'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'registration_sha256':spec['registration_sha256'],'plan':plan,'job':job,'collection':collection,'command_raw':raw,'source_objects':objects,'source_copies':copies,'owned_entry':admission['owned_entry'],'scratch':cache,'product':product,'diagnostics':diagnostic,'installation_admitted':False,'production_admitted':False,'compilation_admitted':False,'synthetic':plan['profile']=='source','observation_only':True}
  serialized=manifest_bytes(manifest,version);summary=publish_manifest(manifest,entry/'object-observation.json',rows,compact=version==2)
  require(summary['size']==len(serialized) and summary['sha256']==sha(serialized),'OBJECT_MANIFEST_SERIALIZATION')
  receipt={'schema':'OBJECT_OBSERVATION_ASSESSMENT/'+str(version),'purpose':PURPOSE,'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'registration_sha256':spec['registration_sha256'],'manifest':summary,'PASS':True,'checks':{k:True for k in RECEIPT_CHECKS}}
  publish_manifest(receipt,entry/'object-assessment.json',rows)
 except BaseException as error:errors.capture('object_observation',error)
 finally:
  if scratch is not None:
   try:scratch.close()
   except BaseException as error:errors.capture('object_cache_partial_release',error)
 return {'kind':'complete','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'accepted':errors.primary is None,'summary':summary,'assessment':receipt,'errors':errors.wire(),'resources':rows,'job_outcomes':outcomes,'retained_evidence':retained,'scratch_disposition':'AFTER_COMPILE_INERT_RETAINED' if errors.primary is None else 'FAILED_PARTIAL_HELD'}
