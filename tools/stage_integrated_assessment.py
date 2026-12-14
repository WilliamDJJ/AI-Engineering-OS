"""Fixed saved assessor for the closed three-command integrated observation."""
import base64,json
from pathlib import Path
import stage_integrated as I
import stage_existing_runtime as R
import stage_object as O
import stage_discovery as D
import stage_confinement as C
from stage_io import require,pinned,parse,sha
from stage_result import facets,required_summary

def bounded_facets(value,authenticated):
 v=facets(value,authenticated)
 # Full original release occurrences are already durable in the bound owner
 # capture. This purpose uses that exact reference, never a truncated list.
 v['schema']='INTEGRATED_RESULT_FACETS/1'
 v['release_evidence']={'owner_capture':value.get('owner_reference'),'owner_sha256':value.get('owner_sha256'),'owner_field':['releases'],'operation_field':['response','resources'],'capture':value.get('result',{}).get('capture_releases')}
 return v

def assess(value,p,raw_sha):
 checks={k:False for k in I.checks_for_schema(p['input_schema'])};rows=[];error=None;authenticated=False
 schema=p['input_schema'];roles=I.roles_for(schema);single=schema==I.SINGLE_SCHEMA
 limited=schema in I.LIMITED_SCHEMAS;limit_observation=None;source_digest=None
 commands=['command_'+str(i) for i in range(len(roles))];required_nodes={'operation',*commands}
 try:
  from stage_capture import contract
  from stage_native import integrated_request
  from stage_jobs import read_collected_job,snapshot
  require(type(raw_sha) is str and len(raw_sha)==64,'CAPTURE_RAW_DIGEST')
  r=value['result'];o=r['record'];nodes=o['nodes'];plan=parse(pinned(p['admission'],rows));core=plan['object']
  require(plan['schema']==p['input_schema'] and plan['purpose']==p['purpose']==I.PURPOSE and plan['invocation']==p['invocation'] and core['output']==p['output'],'INTEGRATED_ASSESSMENT_PLAN')
  require(parse(pinned(plan['object_input'],rows))==core and core['invocation']==plan['invocation'] and core['profile']==plan['profile'],'INTEGRATED_OBJECT_INPUT_BINDING');O.validate_profile(core)
  spec=integrated_request(p['output'],p['admission']['path'],p['admission']['sha256'],p['invocation'],p['protected_pid'],plan['profile'],value['request_ends'],p.get('link_review_sha256'),single_source=single);expected=sha(json.dumps(spec,separators=(',',':')).encode())
  checks['current_capture']=value['schema']==contract(p)[1] and r['code']==0 and r['capture_errors']['primary'] is None and r['capture_errors']['secondaries']==[] and all(x['state']=='RELEASED' and x['attempts']==1 for x in r['capture_releases']) and r['public_pipe_eof'] is True and r['owned_pipe_ends_closed']==2 and r['saved_fd_closed']==1
  checks['owner_identity']=o['schema']=='FIXED_SUPERVISION_RETURN/1' and o['invocation']==p['invocation'] and o['registration_sha256']==p['admission']['sha256'] and o['input_sha256']==expected
  authenticated=checks['owner_identity'] and set(nodes)<=required_nodes and 'operation' in nodes and all(n['acquired']['pid']==n['pid']==n['acquired']['pgid'] and n['acquired']['ppid']==n['parent'] and n['pid']!=p['protected_pid'] for n in nodes.values())
  response,summary=required_summary(o,authenticated);public=parse(r['stdout'].encode())
  reread,admission,_=I.admit(spec,rows,o['job_plan']['owned_entry'],end=o['outer_end']);require(reread==plan and admission['jobs']==o['job_plan']['jobs'],'INTEGRATED_FIXED_ADMISSION')
  review=admission.get('link_review')
  require(review==o['job_plan'].get('link_review'),'LINK_REVIEW_SUBJECT')
  checks['owner_outcome']=o['accepted'] is True and o['errors']['primary'] is None and o['errors']['secondaries']==[] and response['accepted'] is True and not o['deadline_stop']
  checks['physical_collection']=set(nodes)==required_nodes and o['physical_collection'] is True and all(type(n['exit']) is int and n['exit']==0 and n['physical_collection'] is True and n['group_absent'] is True for n in nodes.values())
  checks['stream_integrity']=all(sorted(n['eof']+n.get('forwarded',[]))==['stderr','stdout'] and all(sha(base64.b64decode(n['streams'][k],validate=True))==n['streams_sha256'][k] for k in ('stdout','stderr')) for n in nodes.values())
  checks['release_once']=len(o['releases'])==5*(len(roles)+1) and all(x['attempts']==1 and x['state']=='RELEASED' for x in o['releases']+R.F.release_rows(response['resources']))
  jobs=I.jobs(plan);require(plan['jobs']==jobs and o['job_plan']['jobs']==jobs,'INTEGRATED_JOBS_BINDING')
  checks['two_commands' if single else 'three_commands']=o['completed_jobs']==commands and tuple(j['role'] for j in jobs)==roles
  require(summary['path']==str(Path(p['output'])/'entry/integrated-staging.json') and type(summary['size']) is int and 0<summary['size']<=131072,'INTEGRATED_MANIFEST_BOUND');m=parse(pinned(summary,rows))
  require(type(m) is dict and set(m)==({'link_process_limit'} if limited else set())|{'schema','purpose','invocation','input_sha256','registration_sha256','plan_reference','jobs_sha256','command_raw','products','materialization','owned_entry','cache','synthetic','installation_admitted','production_admitted','execution_admitted'} and m['schema']==I.versioned('INTEGRATED_STAGING_MANIFEST',plan['schema']) and m['plan_reference']==p['admission'] and m['jobs_sha256']==sha(json.dumps(jobs,separators=(',',':')).encode()),'INTEGRATED_MANIFEST_BINDING')
  require(len(m['command_raw'])==len(m['products'])==len(roles),'INTEGRATED_COMPLETE_GRAPH')
  for i,job in enumerate(jobs):
   I.validate_boundary(job);n=nodes['command_'+str(i)]
   saved=read_collected_job(spec,job,i,m['command_raw'][i],n,n['argv'],rows,
                            owner_pid=nodes['operation']['parent'])
   if limited and roles[i]=='link':
    import stage_link_limit as L
    c=job['confinement']['process_limit']
    images=(c['gate'],c['declaration']['checker'],c['wrapper'],c['linker'])
    require(saved.get('parent_process_limit')==n.get('parent_process_limit')
            and [x['name'] for x in n.get('limit_image_releases',())]==[ref['path'] for ref in images] and all(x['state']=='RELEASED' and x['attempts']==1 for x in n['limit_image_releases']), 'LINK_LIMIT_OWNER_RECORD')
    limit_observation=L.collected(saved,job,o['outer_end'])
    require(L.digest(limit_observation)==L.digest(m['link_process_limit']) and
            limit_observation['contract_sha256']==p['link_limit_sha256'], 'LINK_LIMIT_MANIFEST_BINDING')
   proofs=[parse(x) for x in base64.b64decode(n['streams']['stderr'],validate=True).splitlines() if x.startswith(b'{"kind":"PUBLIC_CONFINEMENT_HANDOFF"')]
   require(len(proofs)==1 and ('process_limit' in proofs[0])==(limited and roles[i]=='link') and proofs[0].get('child_umask')==0o077 and proofs[0]['policy_sha256']==job['confinement']['policy_sha256'],'INTEGRATED_UMASK_HANDOFF')
   require(D.diagnostics(base64.b64decode(saved['streams']['stderr'],validate=True))['error_count']==0,'INTEGRATED_DIAGNOSTIC_ERRORS')
   require(I.product(job,rows,review)==m['products'][i],'INTEGRATED_PRODUCT_CHANGED')
  checks['protected_commands']=o['job_plan']['plan_sha256']==p['admission']['sha256'] and o['job_plan']['purpose']==I.PURPOSE and o['job_plan']['profile']==plan['profile']
  checks['raw_before_assessment']=True
  require([r['path'] for r in core['source']]==[str(Path(__file__).with_name(n)) for n in D.SOURCE_NAMES],'INTEGRATED_SOURCE_LIST')
  for ref in core['source']+[core['frontend'],core['sdk']['settings'],core['common']['wrapper'],plan['linker'],plan['link_effects'],plan['wheel'],*plan['link_inputs'].values()]:pinned(ref,rows)
  if core['common']['interpreter']:pinned(core['common']['interpreter'],rows)
  D.source_inputs(core['sources'],rows)
  mr=m['materialization'];require(mr['path']==str(Path(p['output'])/'entry/runtime-materialization.json') and type(mr['size']) is int and 0<mr['size']<=131072,'MATERIALIZATION_MANIFEST_BOUND');material=parse(pinned(mr,rows));R.verify(plan,material,rows,o['outer_end']);checks['source_runtime_binding']=True
  if review is not None:require(material['input_objects']==parse(I.bounded_document(plan['runtime_objects'],131072,rows)),'LINK_RUNTIME_OBJECTS')
  C.verify_owned(m['owned_entry']);require(m['owned_entry']==o['job_plan']['owned_entry'] and m['cache']['binding']==o['job_plan']['scratch_binding'],'INTEGRATED_LIFECYCLE');I.cache_assess(plan,m['cache'],rows,o['outer_end']);checks['materialized_products']=True
  checks['manifest_reference']=public['manifest']==summary and public['invocation']==p['invocation'] and public['operation_accepted'] is True and m['registration_sha256']==p['admission']['sha256'] and m['input_sha256']==expected and m['invocation']==p['invocation']
  receipt=response['assessment'];stored=parse(snapshot(Path(p['output'])/'entry/integrated-assessment.json',65536,rows))
  require(stored==receipt and ('link_process_limit' in receipt)==limited,'INTEGRATED_RECEIPT_NOT_EQUAL')
  if review is not None:
   require(receipt.get('link_observation_sha256')==I.link_observation(m,review['review']),'LINK_RECEIPT_BINDING')
   checks['linker_ad_hoc_verified']=True
  if limited:
   require(I.digest(receipt.get('link_process_limit'))==I.digest(limit_observation),'LINK_LIMIT_RECEIPT_BINDING')
   checks['link_process_limit_verified']=True
  if single:
   I.verify_single_entry(plan,len(roles),rows,o['outer_end'],saved=True)
   verified=I.digest(material['cli_source'])
   require(receipt.get('single_source_sha256')==verified,'CLI_SOURCE_RECEIPT')
   checks['wheel_cli_source_verified']=True
   source_digest=verified
  checks['required_receipt']=stored==receipt and receipt['schema']==I.versioned('INTEGRATED_STAGING_ASSESSMENT',plan['schema']) and receipt['purpose']==I.PURPOSE and receipt['invocation']==p['invocation'] and receipt['input_sha256']==expected==response['input_sha256'] and receipt['registration_sha256']==p['admission']['sha256'] and receipt['manifest']==summary and receipt['PASS'] is True and set(receipt['checks'])==set(I.receipt_checks(plan['schema'])) and all(x is True for x in receipt['checks'].values()) and response['public_output']['complete'] is True and response['public_output']['sha256']==sha(r['stdout'].encode())
  checks['original_ends']=o['within_original_end'] is True and o['finished']<o['outer_end'] and o['work_end']<=o['outer_end']-1 and all(o['outer_end']<=o['end_sources']['translated'][k]+1e-6 for k in ('outer_wall_ms','batch_wall_ms')) and value['finished_wall_ms']<min(value['request_ends']['outer_wall_ms'],value['request_ends']['batch_wall_ms'])
  checks['observation_only']=all(v['purpose']==I.PURPOSE and v['installation_admitted'] is False and v['production_admitted'] is False for v in (m,public)) and m['execution_admitted'] is False and m['synthetic'] is (plan['profile']=='source')
 except (ValueError,KeyError,TypeError,OSError,OverflowError) as e:error=str(e)[:256]
 return {**({'single_source_sha256':source_digest} if single else {}),**({'link_process_limit':limit_observation} if limited else {}),'schema':I.versioned('INTEGRATED_SAVED_ASSESSMENT',p['input_schema']),'purpose':I.PURPOSE,'invocation':p['invocation'],'admission':p['admission'],'raw_sha256':raw_sha,'checks':checks,'PASS':all(x is True for x in checks.values()),'error':error,'facets':bounded_facets(value,authenticated),'resources':R.F.release_table(rows),'compilation_admitted':False,'installation_admitted':False,'production_admitted':False}
