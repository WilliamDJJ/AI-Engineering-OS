"""Saved public discovery acceptance, data only; caller still requires true tool return."""
import base64,json,time
from pathlib import Path
from stage_io import pinned,parse,require,sha
from stage_discovery import CHECKS,PURPOSE,source_inputs,logical_argv,boundary,SOURCE_NAMES,source_objects,diagnostics
from stage_discovery_graph import graph
import stage_confinement as C
from stage_result import facets,required_summary,record_binding

def checks_for(registered):
 if registered.get('purpose')=='integrated-staging-observation':
  from stage_integrated import checks_for_schema
  return checks_for_schema(registered.get('input_schema'))
 if registered.get('purpose',PURPOSE)==PURPOSE:return CHECKS
 from stage_object import PURPOSE as OP,CHECKS as OC,SCHEMA,SCHEMA_V2
 require(registered.get('purpose')==OP and registered.get('input_schema') in (SCHEMA,SCHEMA_V2),'ASSESSMENT_PURPOSE_CORRELATION')
 return OC

def assess(value,registered,raw_sha):
 if registered.get('purpose')=='integrated-staging-observation':
  from stage_integrated_assessment import assess as integrated
  return integrated(value,registered,raw_sha)
 if registered.get('purpose',PURPOSE)!=PURPOSE:return assess_object(value,registered,raw_sha)
 checks={k:False for k in CHECKS};rows=[];error=None
 try:
  require(type(raw_sha) is str and len(raw_sha)==64,'CAPTURE_RAW_DIGEST')
  r=value['result'];o=r['record'];p=registered;nodes=o['nodes']
  plan=parse(pinned(p['admission'],rows));require(plan['purpose']==PURPOSE and plan['invocation']==p['invocation'] and plan['output']==p['output'],'ASSESSMENT_PLAN_BINDING')
  from stage_native import discovery_request
  spec=discovery_request(p['output'],p['admission']['path'],p['admission']['sha256'],p['invocation'],p['protected_pid'],plan['profile'],value['request_ends'])
  expected_input=sha(json.dumps(spec,separators=(',',':')).encode())
  checks['current_capture']=value['schema']=='DISCOVERY_PUBLIC_CAPTURE/2' and r['capture_errors']['primary'] is None and r['capture_errors']['secondaries']==[] and all(x['state']=='RELEASED' and x['attempts']==1 for x in r['capture_releases']) and r['code']==0 and r['public_pipe_eof'] is True and r['owned_pipe_ends_closed']==2 and r['saved_fd_closed']==1
  checks['owner_identity']=o['schema']=='FIXED_SUPERVISION_RETURN/1' and o['invocation']==p['invocation'] and o['registration_sha256']==p['admission']['sha256'] and o['input_sha256']==expected_input
  response,summary=required_summary(o,record_binding(value,registered,plan,expected_input));public=parse(r['stdout'].encode())
  checks['owner_outcome']=o['accepted'] is True and o['errors']['primary'] is None and o['errors']['secondaries']==[] and o['response']['accepted'] is True and not o['deadline_stop']
  checks['physical_collection']=set(nodes)=={'operation','command_0'} and o['physical_collection'] is True and all(type(n['exit']) is int and n['exit']==0 and n['physical_collection'] is True and n['group_absent'] is True and n['acquired']['pid']==n['pid']==n['acquired']['pgid'] and n['acquired']['ppid']==n['parent'] and n['pid']!=p['protected_pid'] for n in nodes.values())
  checks['stream_integrity']=all(sorted(n['eof']+n.get('forwarded',[]))==['stderr','stdout'] and all(sha(base64.b64decode(n['streams'][k],validate=True))==n['streams_sha256'][k] for k in ('stdout','stderr')) for n in nodes.values())
  checks['release_once']=len(o['releases'])==10 and all(q['attempts']==1 and q['state']=='RELEASED' for q in o['releases']+o['response']['resources'])
  checks['one_command']=o['completed_jobs']==['command_0'] and len(o['job_plan']['jobs'])==1 and o['job_plan']['jobs'][0]['role']=='dependency_scan'
  job=o['job_plan']['jobs'][0];require(job['argv']==plan['argv']==logical_argv(plan),'ASSESSMENT_ARGV_BINDING')
  require(job['confinement']==boundary(plan['argv'],plan['common']),'ASSESSMENT_POLICY_BINDING')
  from stage_jobs import collected_job,snapshot
  require(summary['path']==str(Path(p['output'])/'entry/discovery.json') and 0<summary['size']<=1048576,'DISCOVERY_MANIFEST_BOUND')
  m=parse(pinned(summary,rows));require(m['plan']==plan and m['job']==job and m['sources']==plan['sources'],'MANIFEST_PLAN_BINDING')
  raw=m['command_raw'];require(raw['path']==str(Path(p['output'])/'entry/command-raw.json') and 0<raw['size']<=800000,'DISCOVERY_RAW_SCOPE')
  rawbytes=pinned(raw,rows);saved=parse(rawbytes);require(saved==m['collection'],'RAW_DECODED_BINDING')
  outcome=collected_job(saved,spec,job,0,nodes['operation']['parent'])
  n=nodes['command_0'];require(all(saved[k]==n[k] for k in ('pid','acquired','exit','streams','eof','group_absent','physical_collection','refusal','images','signals','streams_closed')) and saved['handoff_argv']==n['argv'],'RAW_OWNER_BINDING')
  checks['protected_command']=outcome['accepted'] and o['job_plan']['plan_sha256']==p['admission']['sha256'] and o['job_plan']['purpose']==PURPOSE and o['job_plan']['profile']==plan['profile']
  stream=pinned(m['stdout'],rows);require(m['stdout']['path']==str(Path(p['output'])/'entry/scan-stdout') and stream==base64.b64decode(saved['streams']['stdout'],validate=True),'RAW_STDOUT_BINDING')
  checks['raw_before_assessment']=True
  require(source_objects(plan)==m['source_objects'],'ASSESSMENT_SOURCE_REPLACED')
  checks['source_binding']=source_inputs(plan['sources'],rows)=={k:plan['sources'][k] for k in ('template','native','main')}
  require([r['path'] for r in plan['source']]==[str(Path(__file__).with_name(n)) for n in SOURCE_NAMES],'ASSESSMENT_SOURCE_LIST')
  for ref in plan['source']+[plan['frontend'],plan['sdk']['settings'],plan['common']['wrapper']]:pinned(ref,rows)
  if plan['common']['interpreter']:pinned(plan['common']['interpreter'],rows)
  checks['graph_data']=diagnostics(base64.b64decode(saved['streams']['stderr'],validate=True))==m['diagnostics'] and m['diagnostics']['error_count']==0 and graph(stream,plan,rows)==m['graph'] and m['graph']['recipes_executable'] is False and m['graph']['publication_authority'] is False
  C.verify_owned(m['owned_entry']);require(m['owned_entry']==o['job_plan']['owned_entry'] and m['checkpoints']==[{'phase':x,'binding':m['owned_entry']} for x in ('before_0','after_0')],'DISCOVERY_LIFECYCLE')
  extended=plan['schema']=='DEPENDENCY_DISCOVERY_INPUT/2'
  require(m['schema']==('DEPENDENCY_DISCOVERY_MANIFEST/2' if extended else 'DEPENDENCY_DISCOVERY_MANIFEST/1'),'DISCOVERY_MANIFEST_SCHEMA')
  if extended:
   from stage_discovery_cache import assess as assess_scratch
   from stage_discovery_observation import SCHEMA as OBSERVATION_SCHEMA
   require(m['scratch']['binding']==o['job_plan']['scratch_binding'] and m['observation_schema']==OBSERVATION_SCHEMA and m['graph']['schema']==OBSERVATION_SCHEMA,'DISCOVERY_OBSERVATION_BINDING')
   assess_scratch(plan,m['scratch'],rows,o['outer_end'])
  checks['manifest_reference']=public['manifest']==summary and public['invocation']==p['invocation'] and public['operation_accepted'] is True and m['registration_sha256']==p['admission']['sha256'] and m['input_sha256']==expected_input
  receipt=o['response']['assessment'];stored=parse(snapshot(Path(p['output'])/'entry/discovery-assessment.json',65536,rows))
  checks['required_receipt']=stored==receipt and receipt['schema']==('DISCOVERY_ASSESSMENT/2' if extended else 'DISCOVERY_ASSESSMENT/1') and receipt['purpose']==PURPOSE and receipt['invocation']==p['invocation'] and receipt['input_sha256']==expected_input==o['response']['input_sha256'] and receipt['registration_sha256']==p['admission']['sha256'] and receipt['manifest']==summary and receipt['PASS'] is True and set(receipt['checks'])=={'command_collected','command_zero','raw_before_parse','source_unchanged','graph_closed','data_only','release_attempts'}|({'scratch_collected','scratch_checkpoint_bounds','observation_only'} if extended else set()) and all(x is True for x in receipt['checks'].values()) and o['response']['public_output']['complete'] is True and o['response']['public_output']['sha256']==sha(r['stdout'].encode())
  checks['original_ends']=o['within_original_end'] is True and o['finished']<o['outer_end'] and o['work_end']<=o['outer_end']-1 and all(o['outer_end']<=o['end_sources']['translated'][k]+1e-6 for k in ('outer_wall_ms','batch_wall_ms')) and value['finished_wall_ms']<min(value['request_ends']['outer_wall_ms'],value['request_ends']['batch_wall_ms'])
  checks['discovery_only']=all(v['purpose']==PURPOSE and v['installation_admitted'] is False and v['production_admitted'] is False for v in (m,public)) and m['recipes_executable'] is False and m['compilation_admitted'] is False and set(nodes)=={'operation','command_0'}
 except (ValueError,KeyError,TypeError,OSError,OverflowError) as e:error=str(e)[:256]
 return {'schema':'DISCOVERY_SAVED_ASSESSMENT/1','purpose':PURPOSE,'invocation':registered['invocation'],'admission':registered['admission'],'raw_sha256':raw_sha,'checks':checks,'PASS':all(x is True for x in checks.values()),'error':error,'facets':facets(value,record_binding(value,registered,locals().get('plan'),locals().get('expected_input',locals().get('expected')))),'resources':rows,'compilation_admitted':False,'installation_admitted':False,'production_admitted':False}


def assess_object(value,registered,raw_sha):
 import stage_object as O
 from stage_jobs import collected_job,snapshot
 from stage_native import object_request
 from stage_discovery_cache import assess as cache_assess
 from stage_capture import contract
 checks={k:False for k in O.CHECKS};rows=[];error=None
 try:
  require(checks_for(registered)==O.CHECKS,'OBJECT_CHECK_SET')
  require(type(raw_sha) is str and len(raw_sha)==64,'CAPTURE_RAW_DIGEST')
  r=value['result'];o=r['record'];p=registered;nodes=o['nodes']
  plan=parse(pinned(p['admission'],rows))
  require(plan['schema']==p['input_schema'] and plan['purpose']==O.PURPOSE and plan['invocation']==p['invocation'] and plan['output']==p['output'],'OBJECT_ASSESSMENT_PLAN')
  version=O.validate_profile(plan)
  spec=object_request(p['output'],p['admission']['path'],p['admission']['sha256'],p['invocation'],p['protected_pid'],plan['profile'],value['request_ends'])
  expected=sha(json.dumps(spec,separators=(',',':')).encode())
  checks['current_capture']=value['schema']==contract(p)[1] and r['code']==0 and r['capture_errors']['primary'] is None and r['capture_errors']['secondaries']==[] and all(x['state']=='RELEASED' and x['attempts']==1 for x in r['capture_releases']) and r['public_pipe_eof'] is True and r['owned_pipe_ends_closed']==2 and r['saved_fd_closed']==1
  checks['owner_identity']=o['schema']=='FIXED_SUPERVISION_RETURN/1' and o['invocation']==p['invocation'] and o['registration_sha256']==p['admission']['sha256'] and o['input_sha256']==expected
  response,summary=required_summary(o,record_binding(value,registered,plan,expected))
  public=parse(r['stdout'].encode());require(type(public) is dict,'OBJECT_PUBLIC_SCHEMA')
  checks['owner_outcome']=o['accepted'] is True and o['errors']['primary'] is None and o['errors']['secondaries']==[] and response['accepted'] is True and not o['deadline_stop']
  checks['physical_collection']=set(nodes)=={'operation','command_0'} and o['physical_collection'] is True and all(type(n['exit']) is int and n['exit']==0 and n['physical_collection'] is True and n['group_absent'] is True and n['acquired']['pid']==n['pid']==n['acquired']['pgid'] and n['acquired']['ppid']==n['parent'] and n['pid']!=p['protected_pid'] for n in nodes.values())
  checks['stream_integrity']=all(sorted(n['eof']+n.get('forwarded',[]))==['stderr','stdout'] and all(sha(base64.b64decode(n['streams'][k],validate=True))==n['streams_sha256'][k] for k in ('stdout','stderr')) for n in nodes.values())
  checks['release_once']=len(o['releases'])==10 and all(q['attempts']==1 and q['state']=='RELEASED' for q in o['releases']+response['resources'])
  jobs=o['job_plan']['jobs'];checks['one_command']=o['completed_jobs']==['command_0'] and len(jobs)==1 and jobs[0]['role']=='native_object'
  require(checks['one_command'],'OBJECT_ONE_COMMAND');job=jobs[0]
  require(job['argv']==plan['argv']==O.argv(plan) and job['confinement']==O.boundary(plan['argv'],plan['common'],str(Path(plan['output'])/'entry/native_object.o')),'OBJECT_ASSESSMENT_ARGV_POLICY')
  O.validate_boundary(job)
  require(summary['path']==str(Path(p['output'])/'entry/object-observation.json') and type(summary['size']) is int and 0<summary['size']<=131072,'OBJECT_MANIFEST_BOUND')
  m=parse(pinned(summary,rows))
  require(type(m) is dict and set(m)=={'schema','purpose','invocation','input_sha256','registration_sha256','plan','job','collection','command_raw','source_objects','source_copies','owned_entry','scratch','product','diagnostics','installation_admitted','production_admitted','compilation_admitted','synthetic','observation_only'},'OBJECT_MANIFEST_SCHEMA')
  require(m['schema']=='OBJECT_OBSERVATION_MANIFEST/'+str(version) and m['purpose']==O.PURPOSE and m['plan']==plan and m['job']==job,'OBJECT_MANIFEST_BINDING')
  raw=m['command_raw'];require(raw['path']==str(Path(p['output'])/'entry/command-raw.json') and type(raw['size']) is int and 0<raw['size']<=800000,'OBJECT_RAW_SCOPE')
  saved=parse(pinned(raw,rows));require(saved==m['collection'],'OBJECT_RAW_DECODED_BINDING')
  outcome=collected_job(saved,spec,job,0,nodes['operation']['parent']);n=nodes['command_0']
  require(all(saved[k]==n[k] for k in ('pid','acquired','exit','streams','eof','group_absent','physical_collection','refusal','images','signals','streams_closed')) and saved['handoff_argv']==n['argv'],'OBJECT_RAW_OWNER_BINDING')
  proofs=[parse(x) for x in base64.b64decode(n['streams']['stderr'],validate=True).splitlines() if x.startswith(b'{"kind":"PUBLIC_CONFINEMENT_HANDOFF"')]
  require(len(proofs)==1 and proofs[0].get('child_umask')==0o077 and proofs[0]['policy_sha256']==job['confinement']['policy_sha256'],'OBJECT_UMASK_HANDOFF')
  checks['protected_command']=outcome['accepted'] and o['job_plan']['plan_sha256']==p['admission']['sha256'] and o['job_plan']['purpose']==O.PURPOSE and o['job_plan']['profile']==plan['profile']
  for name in ('stdout','stderr'):
   data=base64.b64decode(saved['streams'][name],validate=True);path=Path(p['output'])/'entry'/('compile-'+name)
   require(pinned({'path':str(path),'size':len(data),'sha256':sha(data)},rows)==data,'OBJECT_RETAINED_STREAM')
  checks['raw_before_assessment']=True
  require(source_objects(plan)==m['source_objects'],'OBJECT_ASSESSMENT_SOURCE_REPLACED');O.verify_sources(plan,m['source_copies'],rows)
  require([r['path'] for r in plan['source']]==[str(Path(__file__).with_name(n)) for n in SOURCE_NAMES],'OBJECT_ASSESSMENT_SOURCE_LIST')
  for ref in plan['source']+[plan['frontend'],plan['sdk']['settings'],plan['common']['wrapper']]:pinned(ref,rows)
  if plan['common']['interpreter']:pinned(plan['common']['interpreter'],rows)
  checks['source_binding']=True
  C.verify_owned(m['owned_entry']);require(m['owned_entry']==o['job_plan']['owned_entry'] and m['scratch']['binding']==o['job_plan']['scratch_binding'],'OBJECT_LIFECYCLE')
  cache_assess(plan,m['scratch'],rows,o['outer_end'])
  require(O.object_data(Path(job['output']),rows)==m['product'],'OBJECT_PRODUCT_REPLACED')
  checks['object_data']=diagnostics(base64.b64decode(saved['streams']['stderr'],validate=True))==m['diagnostics'] and m['diagnostics']['error_count']==0
  checks['manifest_reference']=public['manifest']==summary and public['purpose']==O.PURPOSE and public['invocation']==p['invocation'] and public['operation_accepted'] is True and m['registration_sha256']==p['admission']['sha256'] and m['input_sha256']==expected
  receipt=response['assessment'];stored=parse(snapshot(Path(p['output'])/'entry/object-assessment.json',65536,rows))
  checks['required_receipt']=stored==receipt and receipt['schema']=='OBJECT_OBSERVATION_ASSESSMENT/'+str(version) and receipt['purpose']==O.PURPOSE and receipt['invocation']==p['invocation'] and receipt['input_sha256']==expected==response['input_sha256'] and receipt['registration_sha256']==p['admission']['sha256'] and receipt['manifest']==summary and receipt['PASS'] is True and set(receipt['checks'])==set(O.RECEIPT_CHECKS) and all(x is True for x in receipt['checks'].values()) and response['public_output']['complete'] is True and response['public_output']['sha256']==sha(r['stdout'].encode())
  require(checks['required_receipt'],'OBJECT_REQUIRED_RECEIPT')
  checks['original_ends']=o['within_original_end'] is True and o['finished']<o['outer_end'] and o['work_end']<=o['outer_end']-1 and all(o['outer_end']<=o['end_sources']['translated'][k]+1e-6 for k in ('outer_wall_ms','batch_wall_ms')) and value['finished_wall_ms']<min(value['request_ends']['outer_wall_ms'],value['request_ends']['batch_wall_ms'])
  checks['object_only']=all(v['purpose']==O.PURPOSE and v['installation_admitted'] is False and v['production_admitted'] is False for v in (m,public)) and m['observation_only'] is True and m['compilation_admitted'] is False and m['synthetic'] is (plan['profile']=='source')
 except (ValueError,KeyError,TypeError,OSError,OverflowError) as e:error=str(e)[:256]
 return {'schema':'OBJECT_SAVED_ASSESSMENT/'+registered['input_schema'].rsplit('/',1)[1],'purpose':O.PURPOSE,'invocation':registered['invocation'],'admission':registered['admission'],'raw_sha256':raw_sha,'checks':checks,'PASS':all(x is True for x in checks.values()),'error':error,'facets':facets(value,record_binding(value,registered,locals().get('plan'),locals().get('expected_input',locals().get('expected')))),'resources':rows,'compilation_admitted':False,'installation_admitted':False,'production_admitted':False}

def assess_reference(reference,registered,ends):
 """The fixed consumer emits an explicit failed assessment for bad transport."""
 from stage_capture import observed
 from stage_errors import Owner
 rows=[];errors=Owner()
 try:
  raw,value=observed(reference,registered,rows,ends)
  result=assess(value,registered,sha(raw));result['transport_resources']=rows
  return result
 except (ValueError,KeyError,TypeError,OSError,OverflowError) as e:
  errors.capture('discovery_capture_reference',e)
  return {'schema':'PUBLIC_REFERENCE_REFUSAL/1','purpose':registered.get('purpose',PURPOSE),'invocation':registered['invocation'],
   'admission':registered['admission'],'raw_sha256':None,'checks':{k:False for k in checks_for(registered)},'PASS':False,
   'error':str(e)[:256],'errors':errors.wire(),'resources':rows,'compilation_admitted':False,
   'installation_admitted':False,'production_admitted':False}


SAVED_LIMIT = 65536
SAVED_WIRE = 'SAVED_ASSESSMENT_WIRE/1'
RELEASE_FIELDS = ('name', 'state', 'attempts')


def _release_row(row):
    from stage_runtime_format import RELEASE_STATES
    require(type(row) is list and len(row) == len(RELEASE_FIELDS), 'SAVED_RELEASE_ROW')
    name, state, attempts = row
    require(type(name) is str and type(state) is str and state in RELEASE_STATES
            and type(attempts) is int and attempts in (0, 1), 'SAVED_RELEASE_ROW')
    return dict(zip(RELEASE_FIELDS, row))


def _saved_binding(value, config):
    from stage_object import PURPOSE as OBJECT_PURPOSE, SCHEMA, SCHEMA_V2
    purpose = config.get('purpose', PURPOSE)
    require(type(value) is dict and value.get('purpose') == purpose
            and value.get('invocation') == config['invocation']
            and value.get('admission') == config['admission'], 'SAVED_ASSESSMENT_BINDING')
    flags = ('compilation_admitted', 'installation_admitted', 'production_admitted')
    require(all(value.get(k) is False for k in flags), 'SAVED_ASSESSMENT_AUTHORITY')
    checks = value.get('checks')
    require(type(checks) is dict and set(checks) == set(checks_for(config))
            and all(type(v) is bool for v in checks.values())
            and value.get('PASS') is all(checks.values()), 'SAVED_ASSESSMENT_CHECKS')
    required = {'schema', 'purpose', 'invocation', 'admission', 'raw_sha256', 'checks',
                'PASS', 'error', 'resources', *flags}
    if value.get('schema') == 'PUBLIC_REFERENCE_REFUSAL/1':
        require(set(value) == required | {'errors'} and value['raw_sha256'] is None
                and value['PASS'] is False and not any(checks.values()), 'SAVED_REFERENCE_REFUSAL')
        return
    expected = 'DISCOVERY_SAVED_ASSESSMENT/1'
    if purpose == 'integrated-staging-observation':
        from stage_integrated import versioned
        expected = versioned('INTEGRATED_SAVED_ASSESSMENT', config['input_schema'])
        if expected=='INTEGRATED_SAVED_ASSESSMENT/5':
            required.add('single_source_sha256')
            digest=value.get('single_source_sha256')
            require((type(digest) is str and len(digest)==64 and all(c in '0123456789abcdef' for c in digest))
                    if checks['wheel_cli_source_verified'] else digest is None,'CLI_SOURCE_SAVED_RECEIPT')
        if expected in ('INTEGRATED_SAVED_ASSESSMENT/4','INTEGRATED_SAVED_ASSESSMENT/5'):
            required.add('link_process_limit')
            if checks['link_process_limit_verified']:
                observation=value.get('link_process_limit')
                require(type(observation) is dict and observation.get('contract_sha256')==config['link_limit_sha256']
                        and observation.get('invocation')==config['invocation'], 'LINK_LIMIT_SAVED_BINDING')
    elif purpose == OBJECT_PURPOSE:
        version = config.get('input_schema')
        require(version in (SCHEMA, SCHEMA_V2), 'SAVED_OBJECT_VERSION')
        expected = 'OBJECT_SAVED_ASSESSMENT/' + version.rsplit('/', 1)[1]
    raw_hash = value.get('raw_sha256')
    require(value.get('schema') == expected and set(value) in
            (required | {'facets'}, required | {'facets', 'transport_resources'})
            and type(value['facets']) is dict and value['facets'].get('acceptance_authority') is False
            and type(raw_hash) is str and len(raw_hash) == 64
            and all(c in '0123456789abcdef' for c in raw_hash), 'SAVED_ASSESSMENT_SCHEMA')


def _replace_operations(value, operations):
    facets = value['facets']
    return {**value, 'facets': {**facets, 'release_evidence':
            {**facets['release_evidence'], 'operation': operations}}}


def _logical_rows(rows):
    require(type(rows) is list, 'SAVED_RELEASE_ROWS')
    for row in rows:
        require(type(row) is dict and set(row) == set(RELEASE_FIELDS), 'SAVED_RELEASE_FIELDS')
        _release_row([row[k] for k in RELEASE_FIELDS])


def _check_release_claim(rows, claimed, *, owner_count=None):
    if rows is not None:
        _logical_rows(rows)
    if claimed:
        require(rows is not None, 'SAVED_RELEASE_MISSING')
        require((owner_count is None or len(rows) == owner_count) and
                all(row['attempts'] == 1 and row['state'] == 'RELEASED' for row in rows),
                'SAVED_RELEASE_CLAIM')


def _saved_operations(value, config):
    """Validate the logical representation before packing or after decoding."""
    if value['schema'] == 'PUBLIC_REFERENCE_REFUSAL/1':
        return None
    ev = value['facets'].get('release_evidence')
    require(type(ev) is dict, 'SAVED_RELEASE_EVIDENCE')
    release_claim = value['checks']['release_once']
    capture_claim = value['checks']['current_capture']
    if value['schema'] in ('INTEGRATED_SAVED_ASSESSMENT/2', 'INTEGRATED_SAVED_ASSESSMENT/3', 'INTEGRATED_SAVED_ASSESSMENT/4','INTEGRATED_SAVED_ASSESSMENT/5'):
        from stage_capture import INDEX
        require(set(ev) == {'owner_capture','owner_sha256','owner_field','operation_field','capture'}
                and ev['owner_field'] == ['releases']
                and ev['operation_field'] == ['response','resources'], 'SAVED_RELEASE_REFERENCE')
        ref = ev['owner_capture']
        digest = ev['owner_sha256']
        if ref is None and digest is None:
            require(value['PASS'] is False and not release_claim and
                    value['facets'].get('record_binding') == 'UNKNOWN',
                    'SAVED_RELEASE_REFERENCE')
        else:
            from stage_runtime_format import OBJECT_FIELDS
            def hash64(x):
                return type(x) is str and len(x) == 64 and all(c in '0123456789abcdef' for c in x)
            require(type(ref) is dict and set(ref) == {'schema','reference','object'}
                    and ref['schema'] == 'DISCOVERY_CAPTURE_REFERENCE/1' and hash64(digest),
                    'SAVED_RELEASE_REFERENCE')
            pin, obj = ref['reference'], ref['object']
            expected_path = Path(config['admission']['path']).parent / 'capture/owner.json'
            require(type(pin) is dict and set(pin) == {'path','size','sha256'}
                    and pin['path'] == str(expected_path) and hash64(pin['sha256'])
                    and type(pin['size']) is int and 0 < pin['size'] <= INDEX
                    and type(obj) is dict and set(obj) == set(OBJECT_FIELDS)
                    and all(type(obj[k]) is int and obj[k] >= 0 for k in OBJECT_FIELDS)
                    and obj['size'] == pin['size'], 'SAVED_RELEASE_REFERENCE')
        _check_release_claim(ev['capture'], capture_claim)
        return None
    require(set(ev) == {'owner','operation','capture'}, 'SAVED_RELEASE_EVIDENCE')
    _check_release_claim(ev['owner'], release_claim, owner_count=10)
    _check_release_claim(ev['operation'], release_claim)
    _check_release_claim(ev['capture'], capture_claim)
    return ev['operation']


def check_saved_release_origin(value, original):
    """Bind the decoded evidence to the separately authenticated original capture."""
    if value['schema'] in ('INTEGRATED_SAVED_ASSESSMENT/2', 'INTEGRATED_SAVED_ASSESSMENT/3', 'INTEGRATED_SAVED_ASSESSMENT/4','INTEGRATED_SAVED_ASSESSMENT/5'):
        from stage_integrated_assessment import bounded_facets
        original_facets = bounded_facets(original, False)
    else:
        original_facets = facets(original, False)
    require(value['facets']['release_evidence'] == original_facets['release_evidence'],
            'SAVED_RELEASE_ORIGIN')


def assessment_representation(value, config):
    from stage_io import encode
    _saved_binding(value, config)
    operations = _saved_operations(value, config)
    if operations is None:
        wire = value
    else:
        rows = [[original[k] for k in RELEASE_FIELDS] for original in operations]
        table = {'fields': list(RELEASE_FIELDS), 'rows': rows}
        wire = {'schema': SAVED_WIRE, 'logical_sha256': sha(encode(value)),
                'assessment': _replace_operations(value, table)}
    require(len(encode(wire)) <= SAVED_LIMIT, 'SAVED_ASSESSMENT_BOUND')
    return wire


def publish_saved_assessment(value, config, path, rows):
    from stage_io import publish_manifest
    return publish_manifest(assessment_representation(value, config), path, rows, compact=True)


def decode_saved_assessment(raw, config):
    from stage_io import encode
    require(type(raw) is bytes and 0 < len(raw) <= SAVED_LIMIT, 'SAVED_ASSESSMENT_BOUND')
    wire = parse(raw)
    require(type(wire) is dict, 'SAVED_ASSESSMENT_WIRE')
    if wire.get('schema') == SAVED_WIRE:
        require(set(wire) == {'schema', 'logical_sha256', 'assessment'}
                and type(wire['assessment']) is dict, 'SAVED_ASSESSMENT_WIRE')
        body = wire['assessment']
        facets = body.get('facets')
        require(type(facets) is dict and type(facets.get('release_evidence')) is dict, 'SAVED_RELEASE_TABLE')
        table = facets['release_evidence'].get('operation')
        require(type(table) is dict and set(table) == {'fields','rows'}
                and table['fields'] == list(RELEASE_FIELDS) and type(table['rows']) is list,
                'SAVED_RELEASE_TABLE')
        body = _replace_operations(body, [_release_row(row) for row in table['rows']])
        require(wire['logical_sha256'] == sha(encode(body)), 'SAVED_LOGICAL_DIGEST')
    else:
        body = wire
    _saved_binding(body, config)
    _saved_operations(body, config)
    return body


def read_saved_assessment(path, config, resources):
    from stage_jobs import snapshot
    return decode_saved_assessment(snapshot(path, SAVED_LIMIT, resources), config)
