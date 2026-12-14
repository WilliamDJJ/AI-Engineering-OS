"""Current saved public capture plus explicit expected-refusal controls."""
import base64,copy,hashlib,json,os,runpy,sys
from pathlib import Path
W=Path(__file__).resolve().parent;sys.path.insert(0,str(W.parents[1]/'tools'))
from stage_io import pinned,parse,sha,publish_manifest
from stage_discovery_assessment import assess,assess_reference,publish_saved_assessment
from stage_capture import observed as read_capture
from stage_discovery import CHECKS
RC=runpy.run_path(str(W/'accepted/bound_imports.py'))['module']('receipt_contract')
out=Path(sys.argv[1]);out.mkdir();raw=sys.argv[2].encode();packet=parse(raw);meta=parse(sys.argv[3]);rows=[]
with (out/'raw.json').open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
assert (out/'raw.json').read_bytes()==raw
c=packet['config'];r=parse(''.join(x['output'] for x in packet['tool_returns']))
observed,value=read_capture(r,c,rows,packet['ends']);(out/'observed.json').write_bytes(observed);original=copy.deepcopy(value);o=original['result']['record'];nodes=o['nodes'];mode=packet['mode']
registration_bytes=Path(c['registration']).read_bytes();assert sha(registration_bytes)==meta['registration'];reg=parse(registration_bytes)
# Mutations are derivative saved-evidence negatives, never relabeled tool outcomes.
if mode=='response_absent':value['result']['record'].pop('response',None)
if mode=='response_null':value['result']['record']['response']=None
if mode=='response_list':value['result']['record']['response']=[]
if mode=='response_string':value['result']['record']['response']='invalid synthetic response'
if mode=='receipt_missing':value['result']['record']['response'].pop('assessment',None)
if mode=='receipt_stale':value['result']['record']['response']['assessment']['invocation']='stale'
if mode=='receipt_binding':value['result']['record']['registration_sha256']='0'*64
if mode=='unknown_outcome':value['result']['record']['accepted']=None
if mode=='collection_unknown':value['result']['record']['nodes']['command_0']['physical_collection']=None
if mode=='raw_binding':value['result']['record']['nodes']['command_0']['streams_sha256']['stdout']='0'*64
transport_error=None;transport_assessment=None
if mode.startswith('ref_'):
 from stage_capture import observed as read_again
 changed=copy.deepcopy(r)
 if mode=='ref_missing':changed['reference']['path']=str(Path(c['admission']['path']).parent/'capture/absent.json')
 if mode=='ref_wrong_hash':changed['reference']['sha256']='0'*64
 if mode=='ref_outside':changed['reference']['path']=str(Path(c['admission']['path']).parent/'outside.json')
 if mode in ('ref_truncated','ref_replaced','ref_alias','ref_invocation','ref_ends','ref_source','ref_owner_mismatch'):
  index=Path(r['reference']['path']);before=index.read_bytes();(out/'original-index.json').write_bytes(before)
  if mode=='ref_truncated':index.write_bytes(before[:-3])
  elif mode=='ref_replaced':index.rename(index.with_suffix('.original'));index.write_bytes(before)
  elif mode=='ref_alias':index.rename(index.with_suffix('.original'));index.symlink_to(index.with_suffix('.original'))
  else:
   v=parse(before)
   if mode=='ref_invocation':v['binding']['invocation']='wrong'
   if mode=='ref_ends':v['binding']['request_ends']['outer_wall_ms']+=1
   if mode=='ref_source':v['binding']['source']='0'*64
   if mode=='ref_owner_mismatch':
    # Mutate exact captured original bytes and rebind only their own transport;
    # the independently persisted original owner must still reject the change.
    data=copy.deepcopy(value);data['result']['record']['accepted']=None
    payload=json.dumps(data,separators=(',',':')).encode();assert len(v['parts'])==1 and len(payload)<=262144
    q=Path(v['parts'][0]['reference']['path']);(out/'original-observed.raw').write_bytes(q.read_bytes());q.write_bytes(payload)
    from stage_io import object_id
    v['parts'][0]={'reference':{'path':str(q),'size':len(payload),'sha256':sha(payload)},'object':object_id(q.stat())};v['size']=len(payload);v['sha256']=sha(payload)
   data=json.dumps(v,separators=(',',':')).encode();index.write_bytes(data)
   from stage_io import object_id
   changed['reference']={'path':str(index),'size':len(data),'sha256':sha(data)};changed['object']=object_id(index.stat())
 original_open,original_read,original_close=os.open,os.read,os.close;fault_fds=set();attempts=[];repeated=OSError('INJECTED_REPEATED_OCCURRENCE')
 def opened(path,*args,**kwargs):
  fd=original_open(path,*args,**kwargs)
  if str(path).endswith('/observed-0.raw'):fault_fds.add(fd)
  return fd
 def read_fault(fd,n):
  if fd in fault_fds and mode in ('ref_read_failure','ref_read_close_failure','ref_repeated_failure'):raise repeated if mode=='ref_repeated_failure' else OSError('INJECTED_CAPTURE_READ_FAILURE')
  return original_read(fd,n)
 def close_fault(fd):
  selected=fd in fault_fds;fault_fds.discard(fd);original_close(fd)
  if selected and mode in ('ref_close_failure','ref_read_close_failure','ref_repeated_failure'):attempts.append(fd);raise repeated if mode=='ref_repeated_failure' else OSError('INJECTED_CAPTURE_CLOSE_UNKNOWN')
 try:
  if mode in ('ref_read_failure','ref_close_failure','ref_read_close_failure','ref_repeated_failure'):os.open,os.read,os.close=opened,read_fault,close_fault
  transport_assessment=assess_reference(changed,c,packet['ends']);transport_error=transport_assessment['error']
 except (ValueError,KeyError,TypeError,OSError) as e:transport_error=str(e)
 finally:os.open,os.read,os.close=original_open,original_read,original_close
 if mode in ('ref_close_failure','ref_read_close_failure','ref_repeated_failure'):assert len(attempts)==1
 if mode in ('ref_read_close_failure','ref_repeated_failure'):
  wire=transport_assessment['errors'];assert 'pinned_read' in wire['primary']['step'] and len(wire['secondaries'])==1 and 'release:' in wire['secondaries'][0]['step']
saved=assess(value,c,sha(observed))
if mode.startswith('ref_'):
 saved=transport_assessment if transport_assessment is not None else saved
 publish_manifest({'original_reference':r,'tested_reference':changed,'assessment':saved,'close_fault_attempts':attempts},out/'reference-fault.json',rows)
publish_saved_assessment(saved,c,out/'saved-assessment.json',rows)
commands=[k for k in nodes if k.startswith('command')]
checks={
 'true_terminal':packet['tool_returns'][-1]['exit_code']==0 and not packet['tool_returns'][-1].get('session_id'),
 'expected_public':original['result']['code']==c['expected_code'] and o['accepted'] is (c['expected_code']==0),
 'expected_saved':saved['PASS'] is c['positive'] and set(saved['checks'])==set(CHECKS),
 'physical_collection':all(n['physical_collection'] is True and n['group_absent'] is True and n['exit'] is not None for n in nodes.values()),
 'identity':all(n['acquired']['pid']==n['pid']==n['acquired']['pgid'] and n['acquired']['ppid']==n['parent'] and n['pid']!=c['protected_pid'] for n in nodes.values()),
 'streams':all(sorted(n['eof']+n.get('forwarded',[]))==['stderr','stdout'] and all(sha(base64.b64decode(n['streams'][s]))==n['streams_sha256'][s] for s in ('stdout','stderr')) for n in nodes.values()),
 'releases':all(q['attempts']==1 and q['state']=='RELEASED' for q in o.get('releases',[])),
 'command_bound':commands==['command_0'][:c['commands']],
 'original_ends':not nodes or o['within_original_end'] is True and o['finished']<o['outer_end'] and o['work_end']<=o['outer_end']-1,
 'public_pipe':original['result']['public_pipe_eof'] and original['result']['owned_pipe_ends_closed']==2 and original['result']['saved_fd_closed']==1,
 'raw_first':(out/'raw.json').read_bytes()==raw and sha((out/'observed.json').read_bytes())==sha(observed),
 'source_epoch':all(sha(Path(v['path']).read_bytes())==v['sha256'] for v in reg['source']+reg['helpers']),
 'causal_refusal':(not mode.startswith('ref_') or transport_error is not None) and (c['reason'] is None or c['reason'] in json.dumps(o)+str(saved['error'])),
 'no_following':len(commands)<=1 and saved['compilation_admitted'] is False and saved['installation_admitted'] is False and saved['production_admitted'] is False,
 'reentry':True,'confinement':True,'no_native':value['native']==0,
}
response=o.get('response')
schema_ref=response.get('summary') if type(response) is dict else None
if mode=='entry_swap_after' and schema_ref is not None:
 # The product saved consumer already refused the missing original path.
 # Test only the retained original bytes for the separate fixture-schema oracle.
 schema_ref={**schema_ref,'path':str(Path(c['output'])/'retained-entry/discovery.json')}
checks['actual_schema']=parse(Path(c['admission']['path']).read_bytes())['schema']==c['expected_schema'] and (c['expected_code']!=0 or schema_ref is not None and parse(pinned(schema_ref,rows))['plan']['schema']==c['expected_schema'])
checks['policy_witness']=c.get('witness') is None or c['witness'] in base64.b64decode(nodes.get('command_0',{}).get('streams',{}).get('stderr','')).decode()
if mode=='post_cache_mutation':checks['causal_refusal']=saved['error']=='SCRATCH_POST_COLLECTION_MUTATION'
if mode in ('capture_close_failure','capture_combined_failure'):
 capture=original['result'];rr=capture['capture_releases'];ee=capture['capture_errors']
 checks['public_pipe']=capture['public_pipe_eof'] is True and len(rr)==3 and all(x['attempts']==1 for x in rr) and sum(x['state']=='UNKNOWN_AFTER_RELEASE_ERROR' for x in rr)==1 and sum(x['state']=='RELEASED' for x in rr)==2
 if mode=='capture_combined_failure':checks['causal_refusal']=checks['causal_refusal'] and 'PUBLICATION_ACK' in ee['primary']['error'] and len(ee['secondaries'])==1 and 'PUBLIC_CLOSE' in ee['secondaries'][0]['error']
 else:checks['causal_refusal']='PUBLIC_CLOSE' in ee['primary']['error'] and not ee['secondaries']
if mode=='reentry':
 a=original['reentry'];checks['reentry']=a['code']==1 and not any(k.startswith('command') for k in a['record']['nodes']) and all(n['physical_collection'] is True for n in a['record']['nodes'].values())
if mode.startswith('blocked_'):
 checks['causal_refusal']=('REACHED_'+mode) in base64.b64decode(nodes['operation']['streams']['stderr']).decode() and o['deadline_stop'] and nodes['operation']['exit']==-9
if commands:
 b=o['job_plan']['jobs'][0]['confinement'];lines=base64.b64decode(nodes['command_0']['streams']['stderr']).decode().splitlines();proof=[json.loads(x) for x in lines if x.startswith('{"kind":"PUBLIC_CONFINEMENT_HANDOFF"')]
 checks['confinement']=len(proof)==1 and proof[0]['policy_sha256']==b['policy_sha256'] and proof[0]['logical_sha256']==sha(json.dumps(b['logical_argv'],separators=(',',':')).encode()) and proof[0]['physical_sha256']==sha(json.dumps(b['physical_argv'],separators=(',',':')).encode()) and b==__import__('stage_discovery').boundary(b['logical_argv'],b['common'])
binding={'invocation':meta['invocation'],'registration':meta['registration'],'assessor':reg['assessor'],'protected_argv_sha256':sha(json.dumps(sys.argv,separators=(',',':')).encode()),'raw_sha256':sha(raw)}
# Protected argv includes interpreter and -B, as in the actual registered owner.
binding['protected_argv_sha256']=sha(json.dumps([sys.executable,'-B',*sys.argv],separators=(',',':')).encode())
receipt=RC.receipt(mode,binding,checks);publish_manifest(receipt,out/'assessment.json',rows)
print(json.dumps(receipt,separators=(',',':')))
sys.exit(0 if receipt['PASS'] else 1)
