"""The finite two-object/one-link route; unresolved installed facts refuse.

This is a recipe, not a driver planner or a general process scheduler. The same
owner runs each direct job only after its predecessor has been collected.
"""
from pathlib import Path
import json,os,stat,sys,base64
from stage_io import require,pinned,parse,file_io,sha,absolute_real,object_id,Releases
from stage_errors import Owner

ROLES=('native_object','main_object','link')
SINGLE_ROLES = ('combined_object', 'link')
SINGLE_SCHEMA = 'INTEGRATED_STAGING_INPUT/5'
SINGLE_PURPOSE = 'single-source-staging-observation'
TARGET='arm64-apple-macosx13.0'

def object_argv(frontend,sdk,entry,primary,resource_argv):
    if primary == 'combined_object':
        require(not resource_argv, 'COMBINED_RESOURCE_OVERRIDE')
        return [frontend,'-frontend','-c','-primary-file',str(entry/'cli-source/main.swift'),
                '-module-name','AIEngineeringNative','-swift-version','5','-target',TARGET,'-sdk',sdk,
                '-module-cache-path',str(entry/'module-cache'),'-o',str(entry/'combined_object.o')]
    sources=[str(entry/'NativePrestart.swift'),str(entry/'main.swift')]
    index=0 if primary=='native_object' else 1
    sources.insert(index,'-primary-file')
    return [frontend,'-frontend','-c',*sources,'-module-name','AIEngineeringNative',
            '-swift-version','5','-target',TARGET,'-sdk',sdk,*resource_argv,
            '-module-cache-path',str(entry/'module-cache'),'-o',str(entry/(ROLES[index]+'.o'))]

def link_argv(linker,sdk,sdk_version,entry,tail,*,single_source=False):
    objects = ('combined_object.o',) if single_source else ('native_object.o','main_object.o')
    return [linker,'-arch','arm64','-platform_version','macos','13.0',sdk_version,'-syslibroot',sdk,'-o',str(entry/'ai-engineering-os'),*(str(entry/name) for name in objects),*tail]

def admit(plan,spec,rows):
    c=plan['compiler'];out=Path(spec['stage']['output']);entry=out/'entry'
    require(set(c)=={'kind','frontend','linker','sdk','resolved_inputs','link_tail','jobs','evidence','confinement'},'STAGED_COMPILER_SCHEMA')
    require(c['kind']=='two-swift-objects-direct-link/1','STAGED_RECIPE_REQUIRED')
    require(spec['execution_profile']==plan['execution_profile'] and plan['execution_profile'] in ['source','native15'],'STAGED_PROFILE')
    for key in ['frontend','linker','sdk','evidence']:pinned(c[key],rows)
    require(Path(c['sdk']['path']).name=='SDKSettings.json','SDK_SETTINGS_BINDING')
    sdk=str(Path(c['sdk']['path']).parent)
    settings=parse(pinned(c['sdk'],rows));sdk_version=settings.get('Version')
    require(type(sdk_version) is str and sdk_version.replace('.','').isdigit(),'SDK_VERSION_UNRESOLVED')
    import stage_inputs,stage_confinement
    future=stage_confinement.future_entry(out,plan['output']['parent_object'])
    stage_confinement.validate_common(c['confinement'],entry,rows,future)
    resolved=stage_inputs.admit(c['resolved_inputs'],c,plan['recipe'],rows,plan['purpose'])
    tail=c['link_tail'];require(type(tail) is list and 0<len(tail)<=40 and all(type(x) is str and x and not x.startswith('@') for x in tail),'LINK_ARGUMENTS_UNRESOLVED')
    expected=[object_argv(c['frontend']['path'],sdk,entry,r,resolved['resource_argv']) for r in ROLES[:2]]
    expected.append(link_argv(c['linker']['path'],sdk,sdk_version,entry,tail))
    jobs=c['jobs'];require(type(jobs) is list and len(jobs)==3,'STAGED_JOB_COUNT')
    for i,j in enumerate(jobs):
        require(set(j)=={'role','argv','images','graph','max_exec_events','output','inputs','confinement'},'STAGED_JOB_SCHEMA')
        require(j['role']==ROLES[i] and j['argv']==expected[i],'STAGED_PROTECTED_ARGV')
        image=c['linker'] if i==2 else c['frontend']
        require(j['images']==[image] and j['graph']=={'processes':1,'descendants':0} and j['max_exec_events']==2,'STAGED_JOB_GRAPH')
        stage_confinement.validate(j)
        require(j['confinement']['common']==c['confinement'],'JOB_BOUNDARY_BINDING')
        inputs=[str(entry/'NativePrestart.swift'),str(entry/'main.swift')] if i<2 else [str(entry/'native_object.o'),str(entry/'main_object.o')]
        require(j['inputs']==inputs and j['output']==expected[i][expected[i].index('-o')+1],'STAGED_FILE_BINDING')
    evidence=parse(pinned(c['evidence'],rows))
    require(set(evidence)=={'schema','kind','jobs','execution_profile','file_scope','complete','unresolved','resolved_inputs','purpose','safety_complete','safety_unresolved'},'STAGED_EVIDENCE_SCHEMA')
    require(evidence['schema']=='COMPILER_GRAPH_EVIDENCE/4' and evidence['kind']=='reviewed_explicit_jobs' and evidence['jobs']==jobs and evidence['execution_profile']==plan['execution_profile'] and evidence['resolved_inputs']==c['resolved_inputs'],'STAGED_EVIDENCE_BINDING')
    require(evidence['purpose']==plan['purpose']==resolved['purpose'] and evidence['safety_complete'] is True and evidence['safety_unresolved']==resolved['safety_unresolved']==[] and evidence['unresolved']==resolved['runtime_questions'] and type(evidence['complete']) is bool and evidence['complete']==(not evidence['unresolved']) and evidence['file_scope']=={'output_root':str(out),'external_writes':False},'STAGED_GRAPH_NOT_ADMITTED')
    return {'sdk':c['sdk'],'future_entry':future,'purpose':plan['purpose'],'graph':{'processes':1,'descendants':0},'jobs':jobs,'plan_sha256':spec['registration_sha256'],'profile':plan['execution_profile'],'resolved_inputs':resolved,'materialization':{'archive':plan['archive'],'wheel':plan['wheel'],'bounds':plan['materialization_bounds']}}

def snapshot(path,cap,rows,*,with_identity=False):
    p=absolute_real(path);errors=Owner();owned=Releases(errors);data=None
    try:
        fd=owned.own(str(p),os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),os.close);before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid() and before.st_nlink==1 and 0<before.st_size<=cap,'STAGED_FILE_OBJECT')
        chunks=[];remaining=before.st_size+1
        while remaining:
            b=os.read(fd,min(65536,remaining))
            if not b:break
            chunks.append(b);remaining-=len(b)
        data=b''.join(chunks)
        require(len(data)==before.st_size and object_id(before)==object_id(os.fstat(fd))==object_id(p.stat(follow_symlinks=False)),'STAGED_FILE_CHANGED')
    except BaseException as error:errors.capture('staged_snapshot',error)
    finally:owned.all()
    rows.extend(owned.rows);errors.raise_original()
    return (data,object_id(before)) if with_identity else data

def generated_inputs(output,rows):
    entry=Path(output)/'entry';intent=parse(snapshot(entry/'compile-intent.json',65536,rows))
    sources={str(entry/n):sha(snapshot(entry/n,1048576,rows)) for n in ['NativePrestart.swift','main.swift']}
    require(intent['sources']==sources,'GENERATED_INPUT_CHANGED')
    return sources

def read_collected_job(spec, job, index, reference, protected, handoff_argv, rows, *, owner_pid=None):
    """Reopen the retained record against the broker return or the captured owner node."""
    if spec['stage_purpose'] == 'integrated-staging-observation':
        leaf = f'job-{index}-raw.json'
        scope = 'INTEGRATED'
    else:
        require(spec['stage_purpose'] == 'dependency-discovery' and index == 0, 'STAGED_RAW_PURPOSE')
        leaf = 'command-raw.json'
        scope = 'DISCOVERY'
    path = Path(spec['stage']['output']) / 'entry' / leaf
    require(reference['path'] == str(path) and type(reference['size']) is int
            and 0 < reference['size'] <= 800000, scope + '_RAW_SCOPE')
    saved = parse(pinned(reference, rows))
    fields = ('pid', 'acquired', 'exit', 'streams', 'eof', 'group_absent',
              'physical_collection', 'refusal', 'images', 'signals', 'streams_closed')
    require(all(saved[key] == protected[key] for key in fields)
            and saved['handoff_argv'] == handoff_argv, scope + '_RAW_OWNER_BINDING')
    if owner_pid is None:
        # A live broker returns the full typed receipt. A saved owner node has its own schema.
        require(saved == protected, scope + '_RAW_OWNER_BINDING')
    outcome = collected_job(saved, spec, job, index, owner_pid)
    require(outcome['accepted'], scope + '_JOB_OUTCOME')
    return saved


def collected_job(result,spec,job,index,owner_pid=None):
    keys={'pid','acquired','exit','streams','eof','group_absent','physical_collection','refusal','images','signals','schema','invocation','registration_sha256','protected_argv_sha256','handoff_argv','streams_closed','job_index','accepted','confinement','deadline_stop'}
    limited=job['confinement'].get('schema')=='PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'
    if limited:keys.add('parent_process_limit')
    require(type(result) is dict and set(result)==keys,'STAGED_JOB_RECEIPT_SCHEMA')
    require(result['schema']==('STAGED_JOB_RETURN/3' if limited else 'STAGED_JOB_RETURN/2') and result['invocation']==spec['invocation'] and result['registration_sha256']==spec['registration_sha256'] and result['protected_argv_sha256']==sha(json.dumps(job['argv'],separators=(',',':')).encode()),'STAGED_JOB_RECEIPT_BINDING')
    require(type(result['job_index']) is int and result['job_index']==index and all(type(result[k]) is bool for k in ['accepted','physical_collection','streams_closed','group_absent','deadline_stop']) and (result['exit'] is None or type(result['exit']) is int) and (result['refusal'] is None or type(result['refusal']) is str) and type(result['eof']) is list,'STAGED_JOB_RECEIPT_FIELDS')
    identity=result['acquired']
    require(type(identity) is dict and identity['pid']==result['pid']==identity['pgid'] and identity['ppid']==(os.getppid() if owner_pid is None else owner_pid) and result['pid']!=spec['protected_pid'],'STAGED_JOB_OWNERSHIP')
    handoff=result['handoff_argv']
    require(type(handoff) is list and len(handoff)==5 and handoff[:3]==[sys.executable,'-B',str(Path(__file__).with_name('stage_exec.py'))] and handoff[3].isdigit() and handoff[4]==json.dumps(job['confinement'],separators=(',',':')) and result['confinement']==job['confinement'],'STAGED_HANDOFF_BINDING')
    require(type(result['streams']) is dict and set(result['streams'])=={'stdout','stderr'},'STAGED_STREAM_SCHEMA')
    for name in ['stdout','stderr']:
        require(type(result['streams'][name]) is str and len(base64.b64decode(result['streams'][name],validate=True))<=spec['stream_cap'],'STAGED_STREAM_BOUND')
    collected=result['physical_collection'] and result['streams_closed'] and result['group_absent'] and result['exit'] is not None and result['eof']==['stderr','stdout']
    facets=[]
    if result['deadline_stop'] or result['refusal'] in ['COMMAND_WORK_END','ORIGINAL_WORK_END','ORIGINAL_OUTER_END']:facets.append('ORIGINAL_END_EXPIRED')
    if result['exit'] is not None and result['exit']!=0:facets.append('COMPILER_EXIT_NONZERO')
    if not collected:facets.append('COLLECTION_INCOMPLETE_OR_UNKNOWN')
    if result['refusal'] is not None:facets.append('COMMAND_REFUSED')
    if result['accepted'] is not (collected and result['exit']==0 and result['refusal'] is None and not result['deadline_stop']):facets.append('JOB_RECEIPT_INVALID_OR_UNKNOWN')
    if not facets and 'developer_dir' in job['confinement']:
        from stage_confinement import ENV_KEYS, tool_environment
        extra = tool_environment(job['confinement'])
        stream = base64.b64decode(result['streams']['stderr'], validate=True).splitlines()
        proofs = [parse(line) for line in stream if line.startswith(b'{"kind":"PUBLIC_CONFINEMENT_HANDOFF"')]
        require(len(proofs) == 1 and proofs[0]['pid'] == result['pid']
                and proofs[0].get('developer_dir') == extra['DEVELOPER_DIR']
                and proofs[0]['environment_keys'] == sorted((*ENV_KEYS, *extra)), 'XCODE_ENVIRONMENT_HANDOFF')
    return {'schema':'COMPILER_JOB_OUTCOME/1','job_index':index,'pid':result['pid'],'invocation':spec['invocation'],'registration_sha256':spec['registration_sha256'],'argv_sha256':result['protected_argv_sha256'],'authenticated':True,'accepted':not facets,'exit':result['exit'],'physical_collection':collected,'deadline_stop':result['deadline_stop'],'refusal':result['refusal'],'facets':facets,'diagnostics':None}

def run(argv,spec,admission,broker,rows,lifecycle,attempts=None):
    if attempts is None:attempts=[]
    require(argv==spec['expected_argv'],'STAGED_CALLBACK_BINDING')
    import stage_confinement,stage_cache
    cache=stage_cache.Checkpoints(Path(spec['stage']['output'])/'entry',admission['jobs'][0]['confinement']['common'],rows)
    admission['owned_entry']=lifecycle.binding()
    source_hashes=generated_inputs(spec['stage']['output'],rows);completed=[]
    for index,job in enumerate(admission['jobs']):
        context={'phase':'before','job_index':index,'invocation':spec['invocation'],'registration_sha256':spec['registration_sha256'],'argv_sha256':sha(json.dumps(job['argv'],separators=(',',':')).encode()),'source_hashes':source_hashes,'sdk':admission['sdk']}
        cache.scan(context)
        for image in job['images']:pinned(image,rows)
        require(not Path(job['output']).exists() and not Path(job['output']).is_symlink(),'STAGED_OUTPUT_NOT_ABSENT')
        inputs=[]
        for name in job['inputs']:
            b=snapshot(name,16777216,rows);require(0<len(b)<=16777216,'STAGED_INPUT_BOUND')
            digest=sha(b)
            if index<2:require(digest==source_hashes[name],'GENERATED_INPUT_CHANGED')
            else:require(digest==completed[len(inputs)]['output']['sha256'],'OBJECT_CHANGED')
            inputs.append({'path':name,'size':len(b),'sha256':digest})
        stage_confinement.validate(job)
        lifecycle.check('before_'+str(index))
        result=broker.command({**spec,'argv':job['argv'],'admission':admission,'job_index':index})
        try:outcome=collected_job(result,spec,job,index)
        except BaseException:
         attempts.append({'schema':'COMPILER_JOB_OUTCOME/1','job_index':index,'authenticated':False,'accepted':False,'facets':['JOB_RECEIPT_INVALID_OR_UNKNOWN'],'diagnostics':None});raise
        attempts.append(outcome)
        # Capture the primary outcome before any fallible diagnostic publication.
        failure=Owner()
        if not outcome['accepted']:failure.record('compiler_job',RuntimeError(outcome['facets'][0]))
        import base64
        try:
         for stream in ['stdout','stderr']:
             data=base64.b64decode(result['streams'][stream],validate=True);require(len(data)<=spec['stream_cap'],'STAGED_STREAM_BOUND')
             p=Path(spec['stage']['output'])/'entry'/('job-'+str(index)+'-'+stream)
             def write(f,b=data):require(f.write(b)==len(b),'STAGED_SHORT_WRITE');f.flush();os.fsync(f.fileno())
             file_io(p,'xb',write,rows);require(file_io(p,'rb',lambda f:f.read(len(data)+1),rows)==data,'STAGED_STREAM_READBACK')
         outcome['diagnostics']={stream:{'path':str(Path(spec['stage']['output'])/'entry'/('job-'+str(index)+'-'+stream)),'size':len(base64.b64decode(result['streams'][stream],validate=True)),'sha256':sha(base64.b64decode(result['streams'][stream],validate=True))} for stream in ['stdout','stderr']}
        except BaseException as error:failure.capture('job_diagnostic_publication',error)
        failure.raise_original()
        cache.scan({**context,'phase':'after'})
        lifecycle.check('after_'+str(index))
        b=snapshot(job['output'],16777216,rows);require(0<len(b)<=16777216,'STAGED_OUTPUT_BOUND')
        completed.append({'role':job['role'],'argv':job['argv'],'inputs':inputs,'output':{'path':job['output'],'size':len(b),'sha256':sha(b)},'collection':result})
    return {'schema':'STAGED_COMPILER_RESULT/1','entry_lifecycle':lifecycle.result(),'jobs':completed,'all_collected':True,'purpose':admission['purpose'],'resolved_inputs':admission['resolved_inputs'],'cache_checkpoints':cache.scans,'cache_contract':cache.contract}


def admit_object(spec,rows):
 from stage_object import admit
 return admit(spec,rows)

def observe_object(spec,broker,errors):
 from stage_object import operate
 return operate(spec,broker,errors)
