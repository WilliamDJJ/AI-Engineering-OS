#!/usr/bin/env python3
"""One finite ordinary discovery test family, using real Python and Node.

Synthetic Darwin policy inputs only. Three serial inner owners retain peak2;
the ordinary caller's owned owner makes complete nested peak3. Original ends
are never restarted. Receipt mutations are explicitly labeled saved-data tests.
"""
import argparse,base64,copy,json,os,sys,time,uuid
from pathlib import Path


def _complete_fixed_row(row, receipt, end, final_read):
    """Retain fixed acceptance; publish the row only after its last read finishes."""
    from stage_errors import Owner
    row['required'] = receipt
    resources = []
    wall_end = min(row['ends']['outer'], row['ends']['batch'])

    def check_end():
        if time.monotonic() >= end or time.time() * 1000 >= wall_end:
            raise TimeoutError('ORIGINAL_OUTER_END')

    try:
        check_end()
        completed = final_read(resources)
        check_end()
    except BaseException as error:
        errors = Owner()
        errors.rows = resources
        errors.capture('final_read', error)
        row.update(state='STOPPED_CONSUMED', error=str(error), errors=errors.wire(),
                   resources=resources, following_submissions=0)
        errors.raise_original()
    row.update(completed, state='PASS')


def _finish_family(record, errors, batch_end):
    record['finished_ms'] = time.time() * 1000
    if record['finished_ms'] >= record['batch_end_ms'] or time.monotonic() >= batch_end:
        errors.record('batch_end', TimeoutError('ORIGINAL_BATCH_END'))
    if errors.primary is None:
        record['state'] = 'BUILDER_SOURCE_PASS'
    else:
        record.update(state='STOPPED_CONSUMED', failure=str(errors.primary[1]), errors=errors.wire())

def main():
 sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'tests/discovery_support'),str(Path(__file__).resolve().parent)]
 from stage_errors import Owner
 from wheel_source_cases import FAMILIES as SINGLE_FAMILIES, CHECKPOINT_CASES, checkpoint_observer
 p=argparse.ArgumentParser(description=__doc__)
 for name in ('root','python','node','selection-file','selection-sha256','selection-id'):p.add_argument('--'+name,required=True)
 p.add_argument('--protected-pid',required=True,type=int);p.add_argument('--family',choices=('link_limit_normal','link_limit_admission','link_limit_saved','diagnostic_sdk_mismatch','diagnostic_header_alias','signature_output','signature_saved','signature_adhoc_output','signature_adhoc_saved','signature_adhoc_binding','layout_bound','layout_empty','layout_full','layout_negatives','runtime_input_bytes_correction','runtime_input_ids','runtime_input_bytes','runtime_objects','runtime_saved','runtime_scale','integrated_receipts','integrated_lifetime','integrated_saved','integrated_normal','integrated_policy','integrated_binding','integrated_failstop','cohort_normals','cohort_bindings','working_manifest','working_references','working_shared','working_limits','working_contracts','working_lifetime','working_results','working_normals','object_references','object_final_results','object_normal','object_policy','object_input','object_results','object_saved','object_saved_correction','multiplicity_normal','multiplicity_counts','multiplicity_binding','normal','capture','required','ends','sdk_positive','sdk_binding','sdk_consumer','sdk_original','grammar_normal','grammar_bounds','grammar_operands','grammar_binding','grammar_original','grammar_saved_repair',*SINGLE_FAMILIES),default='normal')
 p.add_argument('--batch-end-ms',type=float);p.add_argument('--outer-end-ms',type=float)
 p.add_argument('--layout-file',type=Path);p.add_argument('--layout-sha256')
 a=p.parse_args();origin=time.monotonic();start=time.time()*1000;batch=min(start+35000,a.batch_end_ms or start+35000);root=Path(a.root).absolute()
 if root.resolve()!=root or root.exists() or root.is_symlink():raise RuntimeError('TEST_ROOT_NOT_ABSENT_CANONICAL')
 root.mkdir(mode=0o700)
 batch_end=origin+(batch-start)/1000;family_errors=Owner()
 def save(path,v):
  with path.open('x') as f:json.dump(v,f,indent=2,allow_nan=False);f.write('\n')
 record={'schema':'ORDINARY_DISCOVERY_EXECUTION/1','start_ms':start,'batch_end_ms':batch,'rows':[],'state':'PREPARING','native':0,'whole_host_tail':'UNKNOWN'}
 try:
  if sys.platform!='darwin':raise RuntimeError('DARWIN_POLICY_INTEGRATION_REQUIRED')
  support=Path(__file__).resolve().parents[1]/'tests/discovery_support';sys.path[:0]=[str(support),str(support.parent)]
  import fixtures as F,test_ordinary_discovery as T,ordinary_capture as H
  python=str(Path(a.python).resolve(strict=True));node=str(Path(a.node).resolve(strict=True))
  if python!=str(Path(sys.executable).resolve()) or not os.access(node,os.X_OK):raise RuntimeError('EXECUTABLE_BINDING')
  selection=F.ref(Path(a.selection_file).absolute())
  if selection['size']>32768 or selection['sha256']!=a.selection_sha256:raise RuntimeError('SELECTION_BINDING')
  for x in (selection,F.ref(python),F.ref(node)):H.pinned(x)
  modes=T.FAMILIES[a.family];inventory=[(m,m not in ('blocked_output','blocked_close'),1 if m in ('blocked_output','blocked_close') else 0,1,None) for m in modes]
  from sdk_interfaces import CASES as SDK_CASES
  from header_grammar import CASES as HEADER_CASES
  from object_cases import CASES as OBJECT_CASES
  from integrated_cases import CASES as INTEGRATED_CASES
  CASES={**SDK_CASES,**HEADER_CASES,**OBJECT_CASES,**INTEGRATED_CASES}
  inventory=[(m,*CASES[m]) if m in CASES else row for row in inventory for m in [row[0]]]
  layout=None
  if a.family.startswith('layout_'):
   from layout_cases import read_layout
   if a.layout_file is None or not a.layout_file.is_absolute() or a.layout_file.stat().st_size>131072:raise ValueError('LAYOUT_FIXTURE_BOUND')
   layout=read_layout({'path':str(a.layout_file),'size':a.layout_file.stat().st_size,'sha256':a.layout_sha256})
  limited_ends=None
  single=a.family in SINGLE_FAMILIES
  if single or a.family.startswith('link_limit_'):
   outer=min(start+5000,batch-500,a.outer_end_ms or batch)
   limited_ends={'work_wall_ms':min(start+3000,outer-1000),'outer_wall_ms':outer,'batch_wall_ms':batch,'end':None}
  R=F.prepare(root/'evidence',root/'fixtures',a.family,python,a.protected_pid,inventory,required=True,layout=layout,limited_ends=limited_ends)
  R.update(schema='PUBLIC_DISCOVERY_MATRIX/4' if single else 'PUBLIC_DISCOVERY_MATRIX/3',selection=a.selection_id,ordinary={'selection_id':a.selection_id,'body':selection,'node':F.ref(node),'inner_peak_children':2,'notice_bytes':4096})
  n=len(modes);extra=(1 if single else 2)*sum(m.startswith('integrated_') for m in modes);R['graph']={'owners':1+3*n,'children':9*n+extra,'supervision_output_pipes':20*n+2*extra,'public_capture_pipes':n,'peak_children':3,'command_descendants':0}
  R['fit']='One caller plus three serial existing owners per row; nine cumulative children/20 pipes for one command, ten/22 for two, eleven/24 for three, plus one public capture. Original35s family, inner2/full3 peak.'
  for row in R['rows']:row.update(node_invocation=str(uuid.uuid4()),node_output=str(Path(row['oracle_dir']).parent/'node-owner'),expected_host_refusal=row['mode'] in T.REFUSALS)
  registration=root/'evidence/registration.json';registration.rename(root/'evidence/fixture-preparation.json');F.write(registration,R);rh=F.ref(registration)['sha256']
  hostpins=[F.ref(python),F.ref(support/'ordinary_capture.py'),F.ref(support/'discovery_entry.py'),F.ref(support/'run_discovery_fixture.py'),F.ref(support/'accepted/host_collection.py')]
  nodepins=[F.ref(x) for x in sorted((support/'accepted').glob('*.py'))]+[F.ref(python),F.ref(node),F.ref(support/'gate_adapter.js'),F.ref(support/'receipt_gate.js'),F.ref(support/'registration_transport.js')]
  assert len(R['pins'])<=20 and len(nodepins)<=20 and R['graph']['supervision_output_pipes']<=256
  save(root/'registration.json',{'selection':selection,'selection_id':a.selection_id,'registration':F.ref(registration),'argv':sys.argv,'python':F.ref(python),'node':F.ref(node),'host_pins':hostpins,'node_pins':nodepins,'graph':R['graph'],'ends':{'batch':batch,'inherited_outer':a.outer_end_ms},'extra_fds':{'host_steady_with_publication':6,'host_launch_transient_max':10,'notice_owner':1,'scratch_operation':9,'capture':4},'substitutions':'Synthetic SDK/source/frontend; labeled saved receipt/gate mutations.'})
  record.update(state='IN_FLIGHT',registration_sha256=rh,graph_max=R['graph'])
  def selected(s,e):return {**s,'ends':{'work_wall_ms':e['work'],'outer_wall_ms':e['outer'],'batch_wall_ms':e['batch'],'end':None},'registration_sha256':rh}
  def spec(argv,inv,out,pins,fault=None):
   return {'mode':'oracle','purpose':'inert_control','invocation':inv,'argv':argv,'expected_argv':argv,'pins':pins,'cwd':str(support),'output':out,'fault':fault,'graph':{'operation':1,'command':1,'descendants':0},'daemon_pid':a.protected_pid,'protected_identity':R['protected_identity'],'allowed_images':[python,node],'max_exec_events':1,'stream_cap':262144,'environment':{}}
  for row in R['rows']:
   mode=row['mode'];now=time.time()*1000;e={'work':now+3000,'outer':min(now+5000,batch-500,a.outer_end_ms or batch),'batch':batch}
   if limited_ends is not None:
    e={'work':limited_ends['work_wall_ms'],'outer':limited_ends['outer_wall_ms'],'batch':limited_ends['batch_wall_ms']}
    if mode in ('integrated_adhoc_limit_deadline','integrated_adhoc_single_deadline'):e['work']-=1
   if mode=='inherited_end':e.update(work=now+1500,outer=min(e['outer'],now+3000))
   if mode=='expired':e['work']=now-10
   current={'mode':mode,'ends':e,'calls':[],'state':'IN_FLIGHT'};record['rows'].append(current)
   row_end=min(batch_end,H.finite_end(e))
   def call(argv,inv,expected,role,limits,pins,fault=None):
    item={'role':role,'argv':argv,'returns':[],'terminal':None};current['calls'].append(item)
    try:v,t=H.capture(argv,str(support),limits,R['protected_identity'],inv,expected,pins,root/(mode+'-'+role),fault,expected_children=(3 if single else 4) if role=='public' and mode.startswith('integrated_') else 2,fixture_observer=checkpoint_observer(row['config_value']) if role=='public' and mode in CHECKPOINT_CASES else None)
    except BaseException as error:
     item['collection_error']=str(error);raise
    item.update(returns=[v],terminal=t)
    if not t['accepted']:raise RuntimeError('HOST_CAPTURE_REFUSAL:'+role)
    return v
   try:
    entry='discovery_entry.py' if mode in ('normal','inherited_end','object_normal','object_v2_normal','object_cohort_first','object_cohort_second') or (mode.startswith('integrated_') and not mode.startswith(('integrated_saved_','integrated_adhoc_saved_')) and mode not in ('integrated_collection_unknown','integrated_close_unknown','integrated_blocked_output','integrated_blocked_close')) else 'run_discovery_fixture.py';arg=H.wire(row['config']) if entry=='discovery_entry.py' else row['config']['path']
    public=call([python,'-B',str(support/entry),arg,H.wire(e)],row['config_value']['invocation'],None,'public',e,hostpins,mode if mode in ('capture_close_after','collection_unknown') else None)
    packet={'kind':'compiler_route','mode':mode,'config':row['config_value'],'tool_returns':[public],'ends':e,'source_sha256':R['source_sha256'],'registered_source_sha256':R['source_sha256']}
    meta={'invocation':row['assessor_invocation'],'registration':rh};argv=[python,'-B',str(support/'discovery_required.py'),row['oracle_dir'],H.wire(packet),H.wire(meta)]
    ae={'work':min(time.time()*1000+3000,e['outer']-1000),'outer':e['outer'],'batch':batch}
    s=spec(argv,meta['invocation'],row['assessor_output'],R['pins'],{'required_read_block':'blocked_readback','required_close_block':'blocked_close'}.get(mode));literal=H.wire(selected(s,ae))
    actual=call([python,'-B',str(support/'accepted/owner_entry.py'),literal],s['invocation'],H.sha(literal.encode()),'assessor',ae,hostpins)
    used=copy.deepcopy(actual)
    if mode in ('missing_receipt','empty_receipt','malformed_receipt','failed_receipt','stale_receipt','wrong_receipt_binding'):
     v=json.loads(used['output']);q=json.loads(base64.b64decode(v['nodes']['command']['streams']['stdout']))
     if mode=='missing_receipt':v['response']['assessment']=None
     else:
      if mode=='failed_receipt':q['PASS']=False
      if mode=='stale_receipt':q['binding']['invocation']='SYNTHETIC_STALE'
      if mode=='wrong_receipt_binding':q['binding']['registration']='0'*64
      b=b'' if mode=='empty_receipt' else b'{broken' if mode=='malformed_receipt' else H.wire(q).encode()
      v['nodes']['command']['streams']['stdout']=base64.b64encode(b).decode();v['nodes']['command']['streams_sha256']['stdout']=H.sha(b)
     used['output']=H.wire(v);current['receipt_mutation']={'mode':mode,'original_sha256':H.sha(actual['output'].encode()),'derivative_sha256':H.sha(used['output'].encode())}
    request={'gate_sha256':F.ref(support/'receipt_gate.js')['sha256'],'transport_sha256':F.ref(support/'registration_transport.js')['sha256'],'registration_path':str(registration),'bundle':{'sha256':rh,'workspace':str(support),'evidence':str(root/'evidence'),'python':python},'returns':[used],'packet':packet,'spec':s,'ends':ae}
    request_path=root/(mode+'-gate-input.json');F.write(request_path,request)
    if request_path.stat().st_size>131072:raise ValueError('ADAPTER_INPUT_CAP')
    ne={'work':min(time.time()*1000+3000,e['outer']-1000),'outer':e['outer'],'batch':batch}
    ns=spec([node,str(support/'gate_adapter.js'),str(request_path)],row['node_invocation'],row['node_output'],nodepins);nl=H.wire(selected(ns,ne))
    nr=call([python,'-B',str(support/'accepted/owner_entry.py'),nl],ns['invocation'],H.sha(nl.encode()),'node',ne,[*hostpins,F.ref(node)],'capture_close_after' if mode=='gate_close_after' else None)
    v=json.loads(nr['output']);current['node_result']=v
    if v.get('schema')!='FIXED_SUPERVISION_RETURN/2' or v.get('invocation')!=ns['invocation'] or v.get('input_sha256')!=H.sha(nl.encode()) or v.get('registration_sha256')!=rh or v.get('accepted') is not True or v.get('physical_collection') is not True or v.get('within_original_end') is not True or v['errors']['primary'] or v['errors']['secondaries']:raise RuntimeError('NODE_REQUIRED_REFUSAL')
    for child in v['nodes'].values():
     if child['exit']!=0 or not child['physical_collection'] or not child['group_absent'] or child['eof']!=['stderr','stdout']:raise RuntimeError('NODE_COLLECTION_REFUSAL')
     for k,b in child['streams'].items():
      if H.sha(base64.b64decode(b))!=child['streams_sha256'][k]:raise RuntimeError('NODE_STREAM_BINDING')
    if any(r['attempts']!=1 or r['state']!='RELEASED' for r in v['releases']):raise RuntimeError('NODE_RELEASE_REFUSAL')
    if sorted(r['name'] for r in v['releases'])!=sorted(R['protocol']['owner_release_names']):raise RuntimeError('NODE_RELEASE_SCHEMA')
    response=v.get('response');inner=response.get('assessment') if type(response) is dict else None
    if type(inner) is not dict or inner.get('schema')!='SUPERVISION_ASSESSMENT/1' or inner.get('invocation')!=ns['invocation'] or inner.get('input_sha256')!=H.sha(nl.encode()) or inner.get('PASS') is not True or set(inner.get('checks',{}))!=set(R['protocol']['owner_checks']) or any(x is not True for x in inner['checks'].values()) or response.get('invocation')!=ns['invocation'] or response.get('input_sha256')!=H.sha(nl.encode()) or response.get('accepted') is not True:raise RuntimeError('NODE_INNER_ASSESSMENT')
    command=v['nodes']['command'];prefix=command['argv_prefix'];binding=command['argv_binding']
    handed=H.wire([*prefix,H.wire(ns['argv'])]).encode();protected=H.wire(ns['argv']).encode()
    if set(binding)!=set(R['protocol']['owner_argv_keys']) or len(prefix)!=4 or prefix[:3]!=[python,'-B',str(support/'accepted/exec_handoff.py')] or not prefix[3].isdecimal() or binding!={'size':len(handed),'sha256':H.sha(handed),'protected_size':len(protected),'protected_sha256':H.sha(protected)}:raise RuntimeError('NODE_FULL_HANDOFF')
    original=base64.b64decode(v['nodes']['command']['streams']['stdout']);g=json.loads(original)
    if mode.startswith('gate_') and mode!='gate_close_after':
     current['gate_mutation']={'mode':mode,'original_sha256':H.sha(original)}
     if mode=='gate_empty':g=None
     elif mode=='gate_malformed':g='malformed'
     elif mode=='gate_failed':g['PASS']=False
     elif mode=='gate_stale':g['receipt']['binding']['invocation']='SYNTHETIC_STALE'
     elif mode=='gate_wrong_binding':g['registration_sha256']='0'*64
    fixed=json.loads(base64.b64decode(json.loads(actual['output'])['nodes']['command']['streams']['stdout']))
    if type(g) is not dict or set(g)!= {'PASS','receipt','gate_sha256','registration_sha256'} or g['PASS'] is not True or g['gate_sha256']!=request['gate_sha256'] or g['registration_sha256']!=rh or g['receipt']!=fixed or fixed.get('PASS') is not True:raise RuntimeError('GATE_RESULT_REFUSAL')
    def final_read(reads):
     if mode in T.REFUSALS:raise RuntimeError('EXPECTED_REFUSAL_NOT_OBSERVED')
     if not mode.startswith('integrated_'):return {}
     from stage_integrated import _read_next_candidate
     completed={'next_ordinary_stage':_read_next_candidate(row['config_value'],fixed,reads)}
     if mode in ('integrated_adhoc_limit_normal','integrated_adhoc_single_normal'):
      from adhoc_cases import _verify_benign
      completed['benign_after_exec']=_verify_benign(row['config_value'],json.loads(public['output']),e,fixed,reads)
     return completed
    final_end=min(row_end,*(call['terminal']['outer_end'] for call in current['calls']))
    _complete_fixed_row(current,fixed,final_end,final_read)
   except BaseException as error:
    if 'required' in current:raise
    message=str(error);current['error']=message;calls=current['calls']
    if mode=='expired':causal=message=='HOST_EXPIRED_END' and len(calls)==1 and not calls[0]['returns'] and calls[0]['terminal'] is None
    elif mode in ('host_output_block','host_output_oversize','capture_close_after','collection_unknown'):causal=message=='HOST_CAPTURE_REFUSAL:public' and len(calls)==1
    elif mode=='gate_close_after':causal=message=='HOST_CAPTURE_REFUSAL:node' and len(calls)==3
    elif mode.startswith('gate_'):causal=message=='GATE_RESULT_REFUSAL' and len(calls)==3 and 'gate_mutation' in current
    else:causal=message=='NODE_REQUIRED_REFUSAL' and len(calls)==3
    if mode in CASES and not CASES[mode][0] and causal:
     from stage_jobs import snapshot
     er=[];end=H.finite_end(e)
     if time.monotonic()>=end:raise TimeoutError('INTERFACE_ORACLE_END')
     from stage_discovery_assessment import read_saved_assessment,check_saved_release_origin
     assessment=read_saved_assessment(Path(row['oracle_dir'])/'saved-assessment.json',row['config_value'],er)
     from stage_capture import observed
     from stage_io import parse
     rr=[];reference=parse(public['output'].encode())
     if mode.replace('object_v2_','object_',1) in ('object_reference_hash','object_reference_missing','object_reference_stale'):
      # The fixed consumer already used and refused the wrong reference. This
      # oracle independently inspects the retained original index to classify
      # the synthetic mutation; it never replaces the reference sent to the gate.
      from stage_io import object_id
      ip=Path(row['config_value']['admission']['path']).parent/'capture/observed.json'
      ib=snapshot(ip,131072,rr)
      reference={'schema':'DISCOVERY_CAPTURE_REFERENCE/1','reference':{'path':str(ip),'size':len(ib),'sha256':H.sha(ib)},'object':object_id(ip.stat(follow_symlinks=False))}
      current['reference_mutation_oracle']={'actual_bad_reference':parse(public['output'].encode()),'retained_original_index_sha256':H.sha(ib),'used_for_acceptance':False}
     original_bytes,original=observed(reference,row['config_value'],rr,e)
     if assessment['schema']!='PUBLIC_REFERENCE_REFUSAL/1':
      if assessment['raw_sha256']!=H.sha(original_bytes):raise RuntimeError('SAVED_CAPTURE_BINDING')
      check_saved_release_origin(assessment,original)
     oo=original['result']['record'];expected=CASES[mode]
     reason=expected[3];causal=assessment['PASS'] is False and (reason in json.dumps(oo) or reason in str(assessment['error'])) and original['result']['code']==expected[1] and len([k for k in oo['nodes'] if k.startswith('command')])==expected[2] and all(n['physical_collection'] and n['group_absent'] for n in oo['nodes'].values())
     if time.monotonic()>=end:raise TimeoutError('INTERFACE_ORACLE_END')
     if (mode in CHECKPOINT_CASES or mode in ('integrated_adhoc_single_frontend_fail','integrated_adhoc_single_link_fail')) and causal:
      from wheel_source_cases import partial_check
      current['partial_wheel_job_receipts']=partial_check(row['config_value'],oo,expected[2],rr,calls[0]['terminal'].get('fixture_observation'))
     if mode.startswith('object_v2_') and mode in ('object_v2_count192','object_v2_count193','object_v2_bytes_over'):
      f=assessment['facets'];causal=causal and f['record_binding']=='VALIDATED' and f['command_success']=='OBSERVED_TRUE' and f['diagnosis']=='OPERATION_FAILED_AFTER_COMMAND_SUCCESS_MANIFEST_NOT_PRODUCED'
     current['interface_refusal']={'reason':reason,'saved_error':assessment['error'],'original_sha256':H.sha(original_bytes),'resources':er+rr,'actual_public_code':original['result']['code']}
    if causal and mode in ('host_output_block','host_output_oversize','capture_close_after','collection_unknown','gate_close_after'):
     t=calls[-1]['terminal'];causal=t['physical_collection'] is True and t['children_collected'] is True and t['within_original_end'] is True
     if mode=='host_output_block':
      witness=Path(calls[-1]['returns'][0]['host_terminal']).parent/'stderr'
      causal=causal and b'REACHED_HOST_OUTPUT_BLOCK' in witness.read_bytes() and bool(t['signals']) and t['errors']['primary']['step']=='host_report_end'
     elif mode=='host_output_oversize':causal=causal and t['seen_bytes']['stdout']>262144 and t['errors']['primary']['step']=='host_stream_bound'
     elif mode=='collection_unknown':causal=causal and t.get('synthetic_collection_refusal',{}).get('original_physical_collection') is True and t['errors']['primary']['step']=='host_collection_unknown'
     else:causal=causal and any(r['state']=='UNKNOWN_AFTER_RELEASE_ERROR' and r['attempts']==1 for r in t['releases']) and t['errors']['primary']['step']=='release:stdout'
    if causal and mode in ('blocked_output','blocked_close','required_read_block','required_close_block'):
     # These are genuine blocked operation outcomes, not a uniform-exit oracle.
     # A record producer may exit0 while its refused command exits1.
     t=calls[0 if mode.startswith('blocked_') else 1]['terminal']
     causal=t['physical_collection'] is True and t['children_collected'] is True and t['within_original_end'] is True
     if mode.startswith('required_'):
      v=json.loads(calls[1]['returns'][0]['output'])
      causal=causal and v['deadline_stop'] is True and v['response'] is None and bool(v['signals']) and b'BLOCKED_BOUNDARY' in base64.b64decode(v['nodes']['operation']['streams']['stdout'])
     else:
      v=t['collection_notice']
      causal=causal and v['deadline_stop'] is True and v['response_absent'] is True and any(n['blocked_witness'] for n in v['nodes'])
    if mode in ('integrated_blocked_output','integrated_blocked_close') and causal:
     notice=calls[0]['terminal']['collection_notice'];causal=notice['deadline_stop'] is True and notice['response_absent'] is True and any(n['blocked_witness'] for n in notice['nodes']) and calls[0]['terminal']['children_collected'] is True
    if mode in T.REFUSALS and causal:current.update(state='EXPECTED_REFUSAL',following_submissions=0)
    else:raise
 except BaseException as error:family_errors.capture('ordinary_family',error)
 _finish_family(record,family_errors,batch_end)
 save(root/'execution.json',record);print(json.dumps({'state':record['state'],'groups':len(record['rows']),'elapsed_ms':record['finished_ms']-start,'failure':record.get('failure'),'evidence':str(root)}))
 return 0 if record['state']=='BUILDER_SOURCE_PASS' else 1
if __name__=='__main__':raise SystemExit(main())
