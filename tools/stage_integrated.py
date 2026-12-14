"""Archive-free two-object/direct-link observation with controlled materialization.

This closed path consumes registered existing-runtime content evidence. It does
not adopt old output, install a product, run returned recipes or grant execution.
"""
import base64,json,os,struct,time
from contextlib import contextmanager, nullcontext
from pathlib import Path
import stage_object as O
import stage_discovery as D
import stage_discovery_cache as S
import stage_existing_runtime as R
import stage_confinement as C
from stage_io import require,pinned,parse,sha,absolute_real,publish_manifest
from stage_errors import Owner
PURPOSE='integrated-staging-observation'
SCHEMA='INTEGRATED_STAGING_INPUT/2'
SIGNED_SCHEMA='INTEGRATED_STAGING_INPUT/3'
LIMITED_SCHEMA='INTEGRATED_STAGING_INPUT/4'
from stage_jobs import SINGLE_SCHEMA, SINGLE_ROLES, ROLES
LIMITED_SCHEMAS=(LIMITED_SCHEMA,SINGLE_SCHEMA)
SIGNED_SCHEMAS=(SIGNED_SCHEMA,*LIMITED_SCHEMAS)

def roles_for(schema):
    require(schema in (SCHEMA,*SIGNED_SCHEMAS),'INTEGRATED_INPUT_SCHEMA')
    return SINGLE_ROLES if schema==SINGLE_SCHEMA else ROLES

CHECKS=('current_capture','owner_identity','owner_outcome','physical_collection','stream_integrity','release_once','three_commands','protected_commands','original_ends','raw_before_assessment','source_runtime_binding','materialized_products','manifest_reference','required_receipt','observation_only')
RECEIPT_CHECKS=('commands_collected','commands_zero','raw_before_inspection','source_runtime_unchanged','products_bound','six_cache_checkpoints','link_cache_readonly','child_umask','observation_only','release_attempts')

XCODE_LD_VERSION = '27106.1'
XCODE_LD = (C.XCODE_USR + '/bin/ld', 2749968,
        '7f7041b1bb30e5e6a815a55edf374065d5c82e1ab93f84d5b6ed5656ded24bcf', 0o755)
XCODE_LIBRARIES = {
    'system': (C.XCODE_SDK + '/usr/lib/libSystem.B.tbd', 348607,
        '530128010020e5d9a9f76baddabf8a93dc0607632ba3787b7e43ced0152f5df5', 0o644),
    'swift': (C.XCODE_SDK + '/usr/lib/swift/libswiftCore.tbd', 890254,
        '0846a81448783ce6702d88d5f8d4fa88bba57a81d6cbea5878cc65b8948e3cee', 0o644),
    'compatibility': (C.XCODE_USR + '/lib/swift/macosx/libswiftCompatibilityPacks.a', 26752,
        'fc2e545c2e31b96a8fb54160bf837ab660323f8684235b1f7369bc67f0a140f3', 0o755),
    'foundation': (C.XCODE_SDK + '/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation.tbd', 5637359,
        '24b69ac0ca0a11b2d20ed67e54bac7aa8834f62078fdd620881b57844e7e00df', 0o644),
    'cryptokit': (C.XCODE_SDK + '/System/Library/Frameworks/CryptoKit.framework/Versions/A/CryptoKit.tbd', 163175,
        '99f2097174e1872bb6bf0d77d05d539fcde282b18e7904576d942043f5689b01', 0o644),
}

def check_xcode_link(plan):
    require(plan['schema'] in LIMITED_SCHEMAS and plan['sdk_version'] == '27.2'
            and plan['link_runtime']['path'] == '/usr/lib/swift', 'XCODE_LINK_COHORT')
    runtime = plan['link_runtime']['object']
    require(runtime['uid'] == 0 and runtime['mode'] == (0o755 | 0o040000), 'XCODE_LINK_RUNTIME')
    O.check_xcode_file(plan['linker'], XCODE_LD)
    require(set(plan['link_inputs']) == set(XCODE_LIBRARIES), 'INTEGRATED_LINK_INPUTS')
    for role, expected in XCODE_LIBRARIES.items():
        O.check_xcode_file(plan['link_inputs'][role], expected)


def jobs(plan):
 from stage_jobs import object_argv,link_argv
 p=plan['object'];entry=Path(p['output'])/'entry'
 roles=roles_for(plan['schema']);single=roles==SINGLE_ROLES
 resource=[] if p['resource_directory'] is None else ['-resource-dir',p['resource_directory']['path']]
 tail=[plan['link_inputs'][role]['path'] for role in ('system','swift','compatibility','foundation','cryptokit')]+['-rpath',plan['link_runtime']['path']]
 result=[]
 for role in roles:
  if role=='link':
   image=plan['linker'];args=link_argv(image['path'],p['sdk']['path'],plan['sdk_version'],entry,tail,single_source=single)
  else:
   image=p['frontend'];args=object_argv(image['path'],p['sdk']['path'],entry,role,resource)
  if single:
   require(len(args)<=O.LIMITS['arguments'] and all(type(v) is str and 0<len(v.encode())<=O.LIMITS['argument_bytes'] for v in args),'SINGLE_SOURCE_ARGV_BOUND')
  output=args[args.index('-o')+1]
  conf=boundary(args,p['common'],output,role)
  if role=='link' and plan['schema'] in LIMITED_SCHEMAS:
   import stage_link_limit as L
   conf={**conf,'schema':L.BOUNDARY,'process_limit':L.job_contract(plan,conf)}
  result.append({'role':role,'argv':args,'images':[image],'graph':{'processes':1,'descendants':0},
                 'max_exec_events':2,'output':output,'confinement':conf})
 return result

def boundary(args,common,output,role):
 single=common['scratch']['schema']=='COMPILER_SCRATCH/3'
 require(not single or role in SINGLE_ROLES,'SINGLE_SOURCE_ROLE')
 inputs=None
 if single:inputs=('cli-source/main.swift',) if role=='combined_object' else ()
 b=O.boundary(args,common,output,source_paths=inputs);policy=b['policy'];entry=Path(common['cwd'])
 if single and role=='combined_object':
  policy+='(allow file-read-metadata file-test-existence (literal '+json.dumps(str(entry/'cli-source'))+'))\n'
 if role=='link':
  for rule in S.rules(common['scratch']):policy=policy.replace(rule+'\n','')
  policy+='(allow file-read* (subpath '+json.dumps(common['scratch']['root'])+'))\n'
  policy+='(deny file-write* file-link (subpath '+json.dumps(common['scratch']['root'])+'))\n'
  objects=('combined_object.o',) if single else ('native_object.o','main_object.o')
  policy+='(allow file-read* '+' '.join('(literal '+json.dumps(str(entry/n))+')' for n in objects)+')\n'
 if args[0] == (XCODE_LD[0] if role == 'link' else O.XCODE_FRONTEND[0]):
  b['developer_dir'] = C.XCODE_DEVELOPER
 return {**b,'schema':'PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1','role':role,'policy':policy,'policy_sha256':sha(policy.encode()),'physical_argv':[C.WRAPPER,'-p',policy,*args]}

def validate_boundary(job):
 b=job['confinement'];entry=Path(b['common']['cwd']);role=job['role'];outputs={'native_object':'native_object.o','main_object':'main_object.o','link':'ai-engineering-os'}
 single=b['common']['scratch']['schema']=='COMPILER_SCRATCH/3'
 if single:
  outputs={'combined_object':'combined_object.o','link':'ai-engineering-os'}
  require((role=='link')==(b['schema']=='PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'),'SINGLE_SOURCE_JOB_BOUNDARY')
  if b['common']['interpreter'] is None:
   from stage_jobs import object_argv,link_argv
   tail=[XCODE_LIBRARIES[name][0] for name in ('system','swift','compatibility','foundation','cryptokit')]+['-rpath','/usr/lib/swift']
   expected_argv=(link_argv(XCODE_LD[0],C.XCODE_SDK,'27.2',entry,tail,single_source=True) if role=='link' else
                  object_argv(O.XCODE_FRONTEND[0],C.XCODE_SDK,entry,'combined_object',[]))
   require(job['argv']==expected_argv,'SINGLE_SOURCE_XCODE_ARGV')
 require(role in outputs and job['output']==str(entry/outputs[role]),'INTEGRATED_POLICY_BINDING')
 expected=boundary(job['argv'],b['common'],job['output'],role)
 if b.get('schema')=='PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2':
  C.verify_limit_checker(b['process_limit']['declaration']['checker'],[])
  import stage_link_limit as L
  expected.update(schema=L.BOUNDARY,process_limit=L.check_boundary(b))
 require(b==expected and len(b['policy'].encode())<=16384,'INTEGRATED_POLICY_BINDING')
 S.validate(b['common']['scratch'],entry,'COMPILER_SCRATCH/3' if single else 'COMPILER_SCRATCH/2');return b

def checks_for_schema(schema):
    require(schema in (SCHEMA, *SIGNED_SCHEMAS), 'INTEGRATED_INPUT_SCHEMA')
    signed = ('linker_ad_hoc_verified',) if schema in SIGNED_SCHEMAS else ()
    checks=tuple('two_commands' if k=='three_commands' else k for k in CHECKS) if schema==SINGLE_SCHEMA else CHECKS
    return checks + signed + (('link_process_limit_verified',) if schema in LIMITED_SCHEMAS else ()) + (('wheel_cli_source_verified',) if schema==SINGLE_SCHEMA else ())


def receipt_checks(schema):
    checks=tuple('four_cache_checkpoints' if k=='six_cache_checkpoints' else k for k in RECEIPT_CHECKS) if schema==SINGLE_SCHEMA else RECEIPT_CHECKS
    return checks + (('link_process_limit_verified',) if schema in LIMITED_SCHEMAS else ()) + (('wheel_cli_source_verified',) if schema==SINGLE_SCHEMA else ())


def versioned(name, schema):
    checks_for_schema(schema)
    return name + '/' + schema.rsplit('/',1)[1]


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())


def signed_subject(plan):
    """Bind the complete proposal and the current named input objects, before output exists."""
    from stage_io import object_id
    core = plan['object']
    refs = [plan['release_manifest'], plan['runtime_objects'], plan['materialization_template'],
            plan['wheel'], plan['linker'], core['frontend'], core['sdk']['settings'],
            core['common']['wrapper'], *plan['link_inputs'].values(), *core['source']]
    refs.extend(core['sources'][k] for k in ('template', 'native', 'main'))
    refs.extend(plan['runtime'][k] for k in ('manifest', 'review'))
    if core['common']['interpreter'] is not None:
        refs.append(core['common']['interpreter'])
    if plan.get('schema')==SINGLE_SCHEMA:
        refs.append(plan['object_input'])
    if plan.get('schema') in LIMITED_SCHEMAS:
        refs.append(plan['process_limit']['checker'])
    objects = {r['path']:object_id(absolute_real(r['path']).stat(follow_symlinks=False)) for r in refs}
    objects['signature_verifier'] = object_id(Path(__file__).with_name('stage_link_signature.py').stat(follow_symlinks=False))
    proposal = {key:value for key,value in plan.items() if key != 'link_effects'}
    return digest({'plan':proposal, 'physical_inputs':objects})


def bounded_document(ref, limit, rows):
    require(type(ref) is dict and type(ref.get('size')) is int and 0 < ref['size'] <= limit,
            'LINK_REVIEW_DOCUMENT_BOUND')
    return pinned(ref, rows)


def signed_admission(spec, plan, manifest, rows, end):
    """The trusted selecting caller supplies the separate review digest out of band."""
    ref = plan['link_effects']
    require(type(ref) is dict and type(ref.get('sha256')) is str and len(ref['sha256']) == 64
            and spec.get('link_review_sha256') == ref['sha256'], 'LINK_INDEPENDENT_REVIEW_REQUIRED')
    effect = parse(bounded_document(ref, 131072, rows))
    fields = {'schema','kind','argv_sha256','subject_sha256','linker_version','signing',
              'descendants','network','unresolved','descendants_evidence','network_evidence'}
    limited = plan.get('schema') in LIMITED_SCHEMAS
    if limited:
        fields.add('process_limit_sha256')
    kind = 'synthetic' if plan['profile'] == 'source' else 'independently_reviewed_installed_linker'
    require(type(effect) is dict and set(effect) == fields and effect['schema'] == ('DIRECT_LINK_EFFECTS/3' if limited else 'DIRECT_LINK_EFFECTS/2')
            and effect['kind'] == kind and effect['signing'] == 'linker-ad-hoc'
            and type(effect['descendants']) is int and effect['descendants'] == 0
            and effect['network'] is False and effect['unresolved'] == [],
            'INTEGRATED_LINK_SAFETY_UNRESOLVED')
    job = plan['jobs'][roles_for(plan['schema']).index('link')]
    require(effect['argv_sha256'] == sha(json.dumps(job['argv'], separators=(',', ':')).encode())
            and effect['subject_sha256'] == signed_subject(plan), 'LINK_REVIEW_SUBJECT')
    if limited:
        contract=job['confinement']['process_limit']
        if plan['profile']=='source':
            fixture=absolute_real(Path(spec['stage']['admission']).parent)
            interpreter=plan['object']['common']['interpreter']
            require(interpreter is not None,'LINK_LIMIT_SOURCE_PROFILE')
            for image in (plan['object']['frontend'],plan['linker']):
                path=absolute_real(image['path'])
                require(path.is_relative_to(fixture) and image['size']<=65536
                        and pinned(image,rows).startswith(('#!'+interpreter['path']+' -B\n').encode()),
                        'LINK_LIMIT_SOURCE_PROFILE')
        require(digest(contract)==effect['process_limit_sha256'], 'LINK_LIMIT_REVIEW_BINDING')
        require(spec['ends']==contract['declaration']['request_ends'], 'LINK_REVIEWED_ENDS')
        witness=parse(bounded_document(effect['descendants_evidence'],131072,rows))
        require(type(witness) is dict and set(witness)=={'schema','kind','subject_sha256','contract_sha256','evidence'}
                and witness['schema']=='LINK_PROCESS_LIMIT_REVIEW/1' and witness['kind']==kind
                and witness['subject_sha256']==effect['subject_sha256'] and witness['contract_sha256']==digest(contract),
                'LINK_LIMIT_REVIEW_EVIDENCE')
        bounded_document(witness['evidence'],131072,rows)
    for key in ('descendants_evidence', 'network_evidence'):
        bounded_document(effect[key], 131072, rows)
    release = parse(bounded_document(plan['release_manifest'], 1048576, rows))
    wheel_name = Path(plan['wheel']['path']).name
    if plan['profile'] == 'native15':
        linker_path = '/Library/Developer/CommandLineTools/usr/bin/ld'
        if O.xcode_frontend(plan['object']):
            check_xcode_link(plan)
            require(effect['linker_version'] == XCODE_LD_VERSION, 'XCODE_LINKER_VERSION')
            linker_path = XCODE_LD[0]
        require(plan['linker']['path'] == linker_path
                and wheel_name == f'ai_engineering_os-{O.PACKAGE_VERSION}-py3-none-any.whl',
                'LINK_NATIVE_RELEASE')
    require(release['version'] == O.PACKAGE_VERSION
            and release['artifacts'].get('dist/' + wheel_name) == plan['wheel']['sha256']
            and release['source_files'].get('bridge/mac_local/data/native/NativePrestart.swift')
            == plan['materialization_template']['sha256'], 'LINK_RELEASE_BINDING')
    for item in plan['object']['source']:
        require(release['source_files'].get('tools/' + Path(item['path']).name) == item['sha256'],
                'LINK_RELEASE_SOURCE')
    if limited:
        import stage_link_limit as L
        checker=plan['process_limit']['checker']
        require(release['source_files'].get('tools/stage_link_limit.py')==checker['sha256'], 'LINK_LIMIT_RELEASE_BINDING')
        L.check_images(job['confinement']['process_limit'],rows)
    verifier = absolute_real(Path(__file__).with_name('stage_link_signature.py'))
    require(0 < verifier.stat().st_size <= 65536, 'LINK_VERIFIER_BOUND')
    pinned({'path':str(verifier), 'size':verifier.stat().st_size,
            'sha256':release['source_files']['tools/stage_link_signature.py']}, rows)
    from stage_link_signature import packed_version
    packed_version(effect['linker_version'])
    expected = parse(bounded_document(plan['runtime_objects'], 131072, rows))
    current = R.current(plan['runtime'], manifest, rows, end)
    require(R.F.objects(current, plan['runtime']['manifest']['sha256']) == expected, 'LINK_RUNTIME_OBJECTS')
    return {'review':ref, 'linker_version':effect['linker_version'], 'sdk':plan['sdk_version'],
            'subject_sha256':effect['subject_sha256']}


def link_observation(manifest, review):
    extra={'process_limit':manifest['link_process_limit']} if 'link_process_limit' in manifest else {}
    return digest({**extra,'invocation':manifest['invocation'], 'registration':manifest['registration_sha256'],
                   'review':review, 'owned_entry':manifest['owned_entry'], 'jobs':manifest['jobs_sha256'],
                   'raw':manifest['command_raw'], 'products':manifest['products'],
                   'materialization':manifest['materialization']})

def admit(spec,rows,existing_owned=None,*,end=None):
 p=absolute_real(spec['stage']['admission']);require(p.stat().st_size<=131072,'INTEGRATED_INPUT_BOUND')
 plan=parse(pinned({'path':str(p),'size':p.stat().st_size,'sha256':spec['registration_sha256']},rows))
 keys={'schema','purpose','invocation','profile','package_version','object','object_input','runtime','wheel','owner_uid','linker','link_inputs','link_runtime','sdk_version','link_effects','jobs'}
 require(type(plan) is dict and plan.get('schema') in (SCHEMA,*SIGNED_SCHEMAS) and plan.get('purpose')==spec['stage_purpose']==PURPOSE,'INTEGRATED_INPUT_SCHEMA')
 single=plan['schema']==SINGLE_SCHEMA
 require(single==(spec.get('integrated_input_schema')==SINGLE_SCHEMA),'INTEGRATED_GRAPH_SELECTION')
 signed=plan['schema'] in SIGNED_SCHEMAS
 if plan['schema'] in LIMITED_SCHEMAS:keys.add('process_limit')
 allowed=(keys|{'materialization_template','release_manifest','runtime_objects'},) if signed else (keys,keys|{'materialization_template'})
 require(set(plan) in allowed and (signed or 'link_review_sha256' not in spec),'INTEGRATED_INPUT_SCHEMA')
 require(plan['invocation']==spec['invocation'] and plan['profile']==spec['execution_profile'] and plan['package_version']==O.PACKAGE_VERSION,'INTEGRATED_INPUT_BINDING')
 require(type(plan['owner_uid']) is int and plan['owner_uid']==os.getuid(),'INTEGRATED_OWNER_BINDING')
 core_ref=plan['object_input'];require(type(core_ref['size']) is int and 0<core_ref['size']<=65536,'INTEGRATED_OBJECT_INPUT_BOUND')
 core=parse(pinned(core_ref,rows));require(core==plan['object'] and core['schema']==(O.SCHEMA_V3 if single else O.SCHEMA_V2) and core['output']==spec['stage']['output'] and core['invocation']==plan['invocation'] and core['profile']==plan['profile'],'INTEGRATED_OBJECT_INPUT_BINDING')
 inner={**spec,'stage_purpose':O.PURPOSE,'registration_sha256':core_ref['sha256'],'stage':{**spec['stage'],'admission':core_ref['path']}}
 _,_,future=O.admit(inner,rows,existing_owned,integrated_limited=plan['schema'] in LIMITED_SCHEMAS,integrated_single=single)
 if O.xcode_frontend(core):
  check_xcode_link(plan)
 else:
  require(plan['linker']['path'] != XCODE_LD[0], 'XCODE_LINK_COHORT')
 runtime_manifest=R.admitted(plan['runtime'],plan['profile'],rows)
 R.preflight(plan,runtime_manifest,rows)
 require(type(plan['wheel']['size']) is int and 0<plan['wheel']['size']<=8388608,'INTEGRATED_WHEEL_BOUND');pinned(plan['wheel'],rows);pinned(plan['linker'],rows)
 require(type(plan['sdk_version']) is str and plan['sdk_version'].replace('.','').isdigit() and len(plan['sdk_version'])<=16,'INTEGRATED_SDK_VERSION')
 require(parse(pinned(core['sdk']['settings'],rows)).get('Version')==plan['sdk_version'],'INTEGRATED_SDK_VERSION')
 libs=plan['link_inputs'];require(type(libs) is dict and set(libs)=={'system','swift','compatibility','foundation','cryptokit'} and len({x['path'] for x in libs.values()})==5,'INTEGRATED_LINK_INPUTS')
 runtime=plan['link_runtime'];require(type(runtime) is dict and set(runtime)=={'path','object'},'INTEGRATED_LINK_RUNTIME_SCHEMA')
 rp=absolute_real(runtime['path']);rs=rp.stat(follow_symlinks=False);require(rp.is_dir() and runtime['object']=={k:getattr(rs,'st_'+k) for k in ('dev','ino','uid','mode')} and not rs.st_mode&0o022,'INTEGRATED_LINK_RUNTIME_OBJECT')
 require(any(rp.is_relative_to(Path(r)) for r in core['common']['read_roots']),'INTEGRATED_LINK_RUNTIME_SCOPE')
 for role,ref in libs.items():
  require(type(ref['size']) is int and 0<ref['size']<=16777216,'INTEGRATED_LINK_BOUND');pinned(ref,rows)
  require(Path(ref['path']).is_relative_to(Path(core['sdk']['path'])) or (role=='compatibility' and Path(ref['path']).is_relative_to(Path(core['frontend']['path']).parent.parent/'lib/swift')),'INTEGRATED_LINK_SCOPE')
 require(any(Path(plan['linker']['path']).is_relative_to(Path(r)) for r in core['common']['read_roots']),'INTEGRATED_LINKER_SCOPE')
 if plan['schema'] in LIMITED_SCHEMAS:
  checker=plan['process_limit']['checker']
  release=parse(bounded_document(plan['release_manifest'],1048576,rows))
  require(release['source_files'].get('tools/stage_link_limit.py')==checker['sha256'],'LINK_LIMIT_RELEASE_BINDING')
  C.verify_limit_checker(checker,rows)
 expected=jobs(plan);require(plan['jobs']==expected,'INTEGRATED_JOBS_BINDING')
 admission={'purpose':PURPOSE,'jobs':expected,'plan_sha256':spec['registration_sha256'],'profile':plan['profile']}
 if single:admission['input_schema']=SINGLE_SCHEMA
 if signed:
  admission['link_review']=signed_admission(spec,plan,runtime_manifest,rows,end if end is not None else spec['effective_work'])
 else:
  effect=parse(pinned(plan['link_effects'],rows));require(type(effect) is dict and set(effect)=={'schema','kind','argv_sha256','signing','descendants','network','unresolved'} and effect['schema']=='DIRECT_LINK_EFFECTS/1' and effect['kind']==('synthetic' if plan['profile']=='source' else 'independently_reviewed_installed_linker') and effect['argv_sha256']==sha(json.dumps(expected[2]['argv'],separators=(',',':')).encode()) and effect['signing']=='none' and effect['descendants']==0 and type(effect['descendants']) is int and effect['network'] is False and effect['unresolved']==[],'INTEGRATED_LINK_SAFETY_UNRESOLVED')
 return plan,admission,future

def product(job,rows,review=None):
 from stage_jobs import snapshot
 if job['role']!='link':return O.object_data(Path(job['output']),rows)
 data,identity=snapshot(job['output'],16777216,rows,with_identity=True);require(len(data)>=32,'INTEGRATED_LINK_HEADER')
 magic,cpu,subtype,kind,count,size,flags,reserved=struct.unpack('<8I',data[:32]);require(magic==0xfeedfacf and cpu==0x0100000c and subtype==0 and kind==2 and reserved==0,'INTEGRATED_LINK_TYPE')
 if review is not None:
  from stage_link_signature import linker_signature
  signature=linker_signature(data,Path(job['output']).name,review['sdk'],review['linker_version'])
  return {'reference':{'path':job['output'],'size':len(data),'sha256':sha(data)},'object':identity,'format':'MH_EXECUTE_arm64','signature':signature}
 commands=O.load_command_ids(data,count,size,'INTEGRATED_LINK')
 require(0x1d not in commands,'INTEGRATED_EMBEDDED_SIGNATURE')
 require(0x8000001d not in commands,'INTEGRATED_SIGNATURE_COMMAND_INDETERMINATE')
 return {'reference':{'path':job['output'],'size':len(data),'sha256':sha(data)},'object':identity,'format':'MH_EXECUTE_arm64','validation':'BOUNDED_LOAD_COMMAND_TABLE','embedded_signature_command':'ABSENT'}

def cache_assess(plan,evidence,rows,end):
 core=plan['object'];b=evidence['binding'];owned=b['owned_entry'];future={**{k:owned[k] for k in ('parent','output','entry')},'parent_object':core['parent_object']};scratch=None;errors=Owner()
 try:
  require(evidence['schema']=='INTEGRATED_CACHE_CHECKPOINTS/1' and evidence['execution_authority'] is False and evidence['transient_peak']=='NOT_MEASURED','INTEGRATED_CACHE_SCHEMA')
  roles=roles_for(plan['schema']);count=len(roles);refs=evidence['checks'];require(type(refs) is list and len(refs)==2*count,'INTEGRATED_CACHE_REFERENCE_COUNT')
  points=[]
  for i,ref in enumerate(refs):
   require(ref['path']==str(Path(core['output'])/'entry'/('cache-'+str(i)+'.json')) and type(ref['size']) is int and 0<ref['size']<=131072,'INTEGRATED_CACHE_REFERENCE_SCOPE');points.append(parse(pinned(ref,rows)))
  require(type(points) is list and len(points)==2*count and [x['phase'] for x in points]==[label+'_'+str(i) for i in range(count) for label in ('before','after')],'INTEGRATED_CACHE_PHASE')
  require(len(points[0]['inventory']['objects'])==1 and all(points[2*i-1]['inventory']==points[2*i]['inventory'] for i in range(1,count)) and points[-2]['inventory']==points[-1]['inventory'],'INTEGRATED_CACHE_STABILITY')
  scratch=S.Scratch(core,future,rows,end,False,b);require(scratch.scan()==points[-1]['inventory'],'SCRATCH_POST_COLLECTION_MUTATION')
 except BaseException as e:errors.capture('integrated_cache_assessment',e)
 finally:
  if scratch is not None:
   try:scratch.close()
   except BaseException as e:errors.capture('integrated_cache_close',e)
 errors.raise_original()

def verify_single_entry(plan, completed, rows, end, *, saved=False, partial=False):
    roles=roles_for(plan['schema'])
    require(roles==SINGLE_ROLES and 0<=completed<=len(roles),'SINGLE_SOURCE_GRAPH')
    entry=Path(plan['object']['output'])/'entry'
    names={'cli-source','module-cache','runtime.prestart','NativePrestart.swift','main.swift','runtime-materialization.json'}
    for index,job in enumerate(plan['jobs'][:completed]):
        names.update((Path(job['output']).name,'job-'+str(index)+'-raw.json'))
    names.update('cache-'+str(i)+'.json' for i in range(2*completed))
    if partial and completed:
        last=Path(plan['jobs'][completed-1]['output'])
        if not os.path.lexists(last):names.remove(last.name)
    if saved:
        names.update(('integrated-staging.json','integrated-assessment.json'))
    require(R.directory_members(entry.parent,rows,end)==['entry','install','runtime']
            and R.directory_members(entry,rows,end)==sorted(names),'SINGLE_SOURCE_ENTRY_SET')


def publish_cache_checkpoint(entry, index, checkpoint, rows):
 require(len(json.dumps(checkpoint,separators=(',',':')).encode())+1<=131072,'INTEGRATED_CACHE_MANIFEST_BOUND')
 return publish_manifest(checkpoint,entry/('cache-'+str(index)+'.json'),rows,compact=True)


@contextmanager
def retain_prelaunch(entry, ordinal, checkpoint, references, rows):
    """Keep a completed scan across refusal and preserve the physical validation error."""
    publication_error = None
    try:
        references.append(publish_cache_checkpoint(entry, ordinal, checkpoint, rows))
    except BaseException as error:
        publication_error = error
    try:
        yield
    except BaseException as validation_error:
        if publication_error is None:
            raise
        failure = Owner()
        failure.capture('integrated_prelaunch', validation_error)
        failure.capture('integrated_before_publication', publication_error)
        failure.raise_original()
    if publication_error is not None:
        raise publication_error


def check_diagnostics(collection):
    stderr = base64.b64decode(collection['streams']['stderr'], validate=True)
    require(D.diagnostics(stderr)['error_count']==0, 'INTEGRATED_DIAGNOSTIC_ERRORS')


def publish_raw_job(entry, index, collection, rows):
 require(len(json.dumps(collection).encode())<=800000,'INTEGRATED_RAW_BOUND')
 return publish_manifest(collection,entry/('job-'+str(index)+'-raw.json'),rows,compact=True)


def operate(spec,broker,errors):
 rows=[];outcomes=[];summary=None;receipt=None;scratch=None;retained=[];cache_refs=[];single=False
 try:
  parent=absolute_real(Path(spec['stage']['output']).parent)
  publish_manifest({'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'state':'IN_FLIGHT_NO_REPLAY','original_end':spec['effective_end']},parent/('.stage-attempt-'+spec['invocation']+'.json'),rows)
  plan,admission,future=admit(spec,rows);core=plan['object'];scratch=S.Scratch(core,future,rows,spec['effective_work']);entry=Path(future['entry'])
  admission.update(owned_entry=scratch.binding['owned_entry'],scratch_binding=scratch.binding)
  limit_observation=None
  material,mref=R.materialize(plan,scratch,rows);checks=[];products=[]
  review=admission.get('link_review')
  if review is not None:
   require(material['input_objects']==parse(bounded_document(plan['runtime_objects'],131072,rows)),'LINK_RUNTIME_OBJECTS')
  from stage_jobs import collected_job, read_collected_job
  single=plan['schema']==SINGLE_SCHEMA
  def recheck_single(completed,*,partial=False):
   reread,reopened,_=admit(spec,rows,admission['owned_entry'],end=spec['effective_work'])
   require(reread==plan and reopened['jobs']==admission['jobs'] and reopened['link_review']==review,'SINGLE_SOURCE_AT_USE')
   require(parse(bounded_document(mref,131072,rows))==material,'CLI_MATERIALIZATION_RECEIPT')
   verify_single_entry(plan,completed,rows,spec['effective_work'],partial=partial)
   require(len(cache_refs)==len(checks)==2*completed,'SINGLE_SOURCE_CACHE_OCCURRENCES')
   for checkpoint,pin in zip(checks,cache_refs):
    require(parse(bounded_document(pin,131072,rows))==checkpoint,'SINGLE_SOURCE_CACHE_CHECKPOINT')
  for index,job in enumerate(admission['jobs']):
   if single:recheck_single(index)
   scratch.verify();before=scratch.scan();checks.append({'phase':'before_'+str(index),'inventory':before})
   evidence=retain_prelaunch(entry,2*index,checks[-1],cache_refs,rows) if single else nullcontext()
   with evidence:
    if index:require(before==checks[-2]['inventory'],'INTEGRATED_CACHE_STABILITY')
    R.verify(plan,material,rows,spec['effective_work'])
    if O.xcode_frontend(core):
     require(review is not None and signed_subject(plan)==review['subject_sha256'], 'LINK_REVIEW_SUBJECT')
     for ref in (material['descriptor'], material['sources']['native'], material['sources']['main']):
      require(absolute_real(ref['path']).stat(follow_symlinks=False).st_uid==plan['owner_uid'], 'MATERIALIZED_SOURCE_OWNER')
    for prior,prod in zip(admission['jobs'],products):require(product(prior,rows)==prod,'INTEGRATED_PRODUCT_CHANGED')
    if review is not None and job['role']=='link' and not single:
     require(signed_subject(plan)==review['subject_sha256'],'LINK_REVIEW_SUBJECT')
     for ref in [plan['object']['sdk']['settings'],*plan['link_inputs'].values()]:pinned(ref,rows)
     if plan['schema'] in LIMITED_SCHEMAS:
      import stage_link_limit as L
      require(review==signed_admission(spec,plan,R.admitted(plan['runtime'],plan['profile'],rows),rows,spec['effective_work']), 'LINK_LIMIT_REVIEW_BINDING')
    for image in job['images']:pinned(image,rows)
    require(not Path(job['output']).exists() and not Path(job['output']).is_symlink(),'INTEGRATED_OUTPUT_PREEXISTING');validate_boundary(job)
   if single and index == 1:
    # The prior collection came directly from the owner socket in this invocation.
    read_collected_job(spec, admission['jobs'][0], 0, retained[0], collection,
                       collection['handoff_argv'], rows)
   collection=broker.command({**spec,'argv':job['argv'],'admission':admission,'job_index':index});failure=Owner()
   try:
    outcome=collected_job(collection,spec,job,index);outcomes.append(outcome)
    if outcome['accepted'] and job['role']=='link' and plan['schema'] in LIMITED_SCHEMAS:
     import stage_link_limit as L
     limit_observation=L.collected(collection,job,spec['effective_end'])
    if not outcome['accepted']:failure.record('integrated_job',RuntimeError(outcome['facets'][0] if outcome['facets'] else 'INTEGRATED_JOB_REFUSED'))
   except BaseException as e:failure.capture('integrated_job_receipt',e)
   if single:
    try:retained.append(publish_raw_job(entry,index,collection,rows))
    except BaseException as e:failure.capture('integrated_raw_publication',e)
    try:check_diagnostics(collection)
    except BaseException as e:failure.capture('integrated_diagnostics',e)
    try:
     require(collection.get('physical_collection') is True,'INTEGRATED_COLLECTION_UNKNOWN')
     scratch.verify();after=scratch.scan();checks.append({'phase':'after_'+str(index),'inventory':after})
     cache_refs.append(publish_cache_checkpoint(entry,2*index+1,checks[-1],rows))
     if job['role']=='link':require(after==before,'INTEGRATED_LINK_CACHE_CHANGED')
    except BaseException as e:failure.capture('integrated_cache_after_collection',e)
   try:
    if not single:
     retained.append(publish_raw_job(entry,index,collection,rows));check_diagnostics(collection)
     require(collection.get('physical_collection') is True,'INTEGRATED_COLLECTION_UNKNOWN');scratch.verify();after=scratch.scan();checks.append({'phase':'after_'+str(index),'inventory':after})
     if job['role']=='link':require(after==before,'INTEGRATED_LINK_CACHE_CHANGED')
    if single:
     recheck_single(index+1,partial=failure.primary is not None)
     R.verify(plan,material,rows,spec['effective_work'])
     for prior,prod in zip(admission['jobs'],products):require(product(prior,rows)==prod,'INTEGRATED_PRODUCT_CHANGED')
   except BaseException as e:failure.capture('integrated_postcollection',e)
   failure.raise_original()
   products.append(product(job,rows,review))
  if not single:
   cache_refs=[publish_cache_checkpoint(entry,i,checkpoint,rows) for i,checkpoint in enumerate(checks)]
  cache={'schema':'INTEGRATED_CACHE_CHECKPOINTS/1','binding':scratch.binding,'checks':cache_refs,'transient_peak':'NOT_MEASURED','execution_authority':False};scratch.close();scratch=None
  R.verify(plan,material,rows,spec['effective_work']);cache_assess(plan,cache,rows,spec['effective_work'])
  if review is not None:
   require(product(admission['jobs'][-1],rows,review)==products[-1],'INTEGRATED_PRODUCT_CHANGED')
  manifest={'schema':versioned('INTEGRATED_STAGING_MANIFEST',plan['schema']),'purpose':PURPOSE,'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'registration_sha256':spec['registration_sha256'],'plan_reference':{'path':spec['stage']['admission'],'size':Path(spec['stage']['admission']).stat().st_size,'sha256':spec['registration_sha256']},'jobs_sha256':sha(json.dumps(admission['jobs'],separators=(',',':')).encode()),'command_raw':retained,'products':products,'materialization':mref,'owned_entry':admission['owned_entry'],'cache':cache,'synthetic':plan['profile']=='source','installation_admitted':False,'production_admitted':False,'execution_admitted':False}
  if plan['schema'] in LIMITED_SCHEMAS:
   require(limit_observation is not None,'LINK_PROCESS_LIMIT_READBACK')
   manifest['link_process_limit']=limit_observation
  require(len(json.dumps(manifest,separators=(',',':')).encode())+1<=131072,'INTEGRATED_MANIFEST_BOUND');summary=publish_manifest(manifest,entry/'integrated-staging.json',rows,compact=True)
  receipt={'schema':versioned('INTEGRATED_STAGING_ASSESSMENT',plan['schema']),'purpose':PURPOSE,'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'registration_sha256':spec['registration_sha256'],'manifest':summary,'PASS':True,'checks':{k:True for k in receipt_checks(plan['schema'])}}
  if plan['schema'] in LIMITED_SCHEMAS:receipt['link_process_limit']=limit_observation
  if plan['schema']==SINGLE_SCHEMA:receipt['single_source_sha256']=digest(material['cli_source'])
  if review is not None:receipt['link_observation_sha256']=link_observation(manifest,review['review'])
  require(all(r['attempts']==1 and r['state']=='RELEASED' for r in rows),'INTEGRATED_RELEASE_UNKNOWN');publish_manifest(receipt,entry/'integrated-assessment.json',rows)
 except BaseException as e:errors.capture('integrated_staging',e)
 finally:
  if scratch is not None:
   try:scratch.close()
   except BaseException as e:errors.capture('integrated_partial_close',e)
 return {'kind':'complete','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'accepted':errors.primary is None,'summary':summary,'assessment':receipt,'errors':errors.wire(),'resources':R.F.release_table(rows),'job_outcomes':outcomes,'retained_evidence':retained+cache_refs if single and errors.primary is not None else retained,'disposition':'COLLECTED_INERT_CANDIDATE' if errors.primary is None else 'FAILED_PARTIAL_HELD'}

def assessed_public_response(config, receipt, rows):
    """Recover the public owner response named by an already verified fixed receipt."""
    from stage_capture import observed
    from stage_result import required_summary

    def document(path, digest, cap):
        path = absolute_real(path)
        return parse(bounded_document({'path': str(path), 'size': path.lstat().st_size,
                                       'sha256': digest}, cap, rows))

    binding = receipt['binding']
    require(receipt['PASS'] is True, 'ASSESSED_RECEIPT_REQUIRED')
    registration = document(config['registration'], binding['registration'], 1048576)
    require(registration['assessor'] == binding['assessor'], 'ASSESSED_REGISTRATION')
    matches = [row for row in registration['rows'] if row['config_value'] == config
               and row['mode'] == receipt['mode'] and row['assessor_invocation'] == binding['invocation']]
    require(len(matches) == 1, 'ASSESSED_REGISTERED_ROW')
    # discovery_required.py preserves exactly the packet hashed in the fixed receipt.
    packet = document(Path(matches[0]['oracle_dir']) / 'raw.json', binding['raw_sha256'], 131072)
    require(packet['kind'] == 'compiler_route' and packet['config'] == config
            and packet['mode'] == receipt['mode'], 'ASSESSED_PACKET_BINDING')
    returns = packet['tool_returns']
    require(returns and returns[-1]['exit_code'] == 0 and not returns[-1].get('session_id'),
            'ASSESSED_PUBLIC_TERMINAL')
    reference = parse(''.join(item['output'] for item in returns).encode())
    _, capture = observed(reference, config, rows, packet['ends'])
    public = capture['result']
    owner = public['record']
    require(public['code'] == 0 and owner['schema'] == 'FIXED_SUPERVISION_RETURN/1'
            and owner['invocation'] == config['invocation'] and owner['accepted'] is True
            and owner['registration_sha256'] == config['admission']['sha256'], 'ASSESSED_PUBLIC_OWNER')
    response, summary = required_summary(owner, True)
    require(response['accepted'] is True and response['invocation'] == owner['invocation']
            and response['input_sha256'] == owner['input_sha256'] and response['assessment']['PASS'] is True
            and response['assessment']['manifest'] == summary == parse(public['stdout'].encode())['manifest'],
            'ASSESSED_MANIFEST_BINDING')
    return response


def verify_product_snapshot(path, recorded, rows):
    """Match a reopened regular file to the identity and bytes in the accepted record."""
    from stage_jobs import snapshot

    reference = recorded['reference']
    size = reference['size']
    require(reference['path'] == str(path) and type(size) is int and 0 < size <= 16777216,
            'INTEGRATED_PRODUCT_CHANGED')
    data, identity = snapshot(path, size, rows, with_identity=True)
    require(recorded['object'] == identity and reference == {'path': str(path), 'size': len(data),
            'sha256': sha(data)}, 'INTEGRATED_PRODUCT_CHANGED')


def _read_assessment_manifest(path, bounded, rows):
    """Read the physical assessment that supplies the manifest locator."""
    if bounded:
        from stage_jobs import snapshot
        data = snapshot(path, 65536, rows)
    else:
        from stage_io import file_io
        data = file_io(path, 'rb', lambda f: f.read(), rows)
    return json.loads(data)['manifest']


def _read_next_candidate(config, receipt, rows):
    path = Path(config['output']) / 'entry/integrated-assessment.json'
    manifest = _read_assessment_manifest(path, config['input_schema'] == SINGLE_SCHEMA, rows)
    return _next_candidate(config, receipt, manifest, rows)


def next_candidate(config,receipt,manifest):
    rows = []
    try:
        return _next_candidate(config, receipt, manifest, rows)
    except BaseException as error:
        errors = Owner()
        errors.rows = rows
        errors.capture('next_candidate', error)
        errors.raise_original()


def _next_candidate(config,receipt,manifest,rows):
 # Invoked only after the ordinary caller has validated the actual fixed Node
 # owner, complete gate return and exact saved receipt. No execution follows.
 require(type(receipt) is dict and receipt.get('PASS') is True and set(receipt.get('checks',{}))==set(checks_for_schema(config['input_schema']))|{'true_tool_terminal'} and all(x is True for x in receipt['checks'].values()),'INTEGRATED_NEXT_REQUIRED')
 require(('link_process_limit' in receipt)==(config['input_schema'] in LIMITED_SCHEMAS),'LINK_LIMIT_RECEIPT_BINDING')
 require(manifest['path']==str(Path(config['output'])/'entry/integrated-staging.json'),'INTEGRATED_NEXT_REFERENCE')
 data=bounded_document(manifest,131072,rows) if config['input_schema']==SINGLE_SCHEMA else pinned(manifest,rows)
 m=parse(data);require(m['invocation']==config['invocation'] and m['plan_reference']==config['admission'] and m['execution_admitted'] is False and m['installation_admitted'] is False,'INTEGRATED_NEXT_BINDING')
 require(m['schema']==versioned('INTEGRATED_STAGING_MANIFEST',config['input_schema']),'INTEGRATED_NEXT_BINDING')
 if config['input_schema'] in SIGNED_SCHEMAS:
  from stage_jobs import snapshot
  accepted=parse(snapshot(Path(config['output'])/'entry/integrated-assessment.json',65536,rows))
  plan=parse(pinned(config['admission'],rows))
  require(accepted['schema']==versioned('INTEGRATED_STAGING_ASSESSMENT',config['input_schema']) and accepted['manifest']==manifest and plan['link_effects']['sha256']==config['link_review_sha256'] and accepted['link_observation_sha256']==link_observation(m,plan['link_effects']),'LINK_RECEIPT_BINDING')
  if config['input_schema'] in LIMITED_SCHEMAS:
   obs=m['link_process_limit']
   single=config['input_schema']==SINGLE_SCHEMA
   if single:
    bound=parse(bounded_document(m['materialization'],131072,rows))
    require(receipt.get('single_source_sha256')==accepted.get('single_source_sha256')==digest(bound['cli_source']),'CLI_SOURCE_RECEIPT')
   require(receipt.get('schema')==('MATRIX_ASSESSMENT/4' if single else 'MATRIX_ASSESSMENT/3') and obs['contract_sha256']==config['link_limit_sha256']
           and digest(receipt.get('link_process_limit'))==digest(obs)==digest(accepted.get('link_process_limit')), 'LINK_LIMIT_RECEIPT_BINDING')
 if config['input_schema']==SINGLE_SCHEMA:
  response=assessed_public_response(config,receipt,rows)
  require(response['summary']==manifest and response['assessment']==accepted,'INTEGRATED_FINAL_OWNER_BINDING')
  require(len(m['products'])==2 and tuple(j['role'] for j in plan['jobs'])==SINGLE_ROLES,'INTEGRATED_COMPLETE_GRAPH')
  for job,recorded in zip(plan['jobs'],m['products']):
   verify_product_snapshot(job['output'],recorded,rows)
 return {'schema':versioned('INTEGRATED_NEXT_ORDINARY_STAGE',config['input_schema']),'manifest':manifest,'state':'AWAITING_DISTINCT_REVIEW','execution_admitted':False,'installation_admitted':False,'resources':rows}
