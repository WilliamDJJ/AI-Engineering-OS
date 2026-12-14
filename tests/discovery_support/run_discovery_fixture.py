"""Actual public discovery entry; synthetic frontend only, disclosed fault hooks."""
import base64,json,os,sys,time,hashlib
from pathlib import Path
W=Path(__file__).resolve().parent;sys.path.insert(0,str(W.parents[1]/'tools'))
import stage_native
from public_capture import capture
c=json.loads(Path(sys.argv[1]).read_bytes());ends=json.loads(sys.argv[2])
if c['mode'].startswith('object_cohort_'):
 from cohort_cases import before
 before(c)
if c['mode'] in ('integrated_collection_unknown','integrated_close_unknown'):
 import stage_owner
 os.environ['OBJECT_TEST_FAULT']='object_collection_unknown' if c['mode']=='integrated_collection_unknown' else 'object_close_error'
 stage_owner.operation_path=lambda:W/'object_operation_fixture.py'
if c['mode'] in ('blocked_output','blocked_close','integrated_blocked_output','integrated_blocked_close'):
 import stage_owner
 os.environ['DISCOVERY_TEST_FAULT']=c['mode'].removeprefix('integrated_')
 stage_owner.operation_path=lambda:W/'discovery_operation_fixture.py'
if c['mode']=='shorter_end':os.environ['AIEB_PARENT_DEADLINE']=str(time.monotonic()+1.7)
if c['mode'].replace('object_v2_','object_',1) in ('object_summary_null','object_old_receipt','object_receipt_invalid','object_collection_unknown','object_close_error'):
 import stage_owner
 os.environ['OBJECT_TEST_FAULT']=c['mode'].replace('object_v2_','object_',1);stage_owner.operation_path=lambda:W/'object_operation_fixture.py'
from discovery_entry import execute
c['scope']='inert_source_fixture'
if c['mode'] in ('publication_failure','capture_close_failure','capture_combined_failure'):
 from stage_capture import Publication
 original_save=Publication.save
 original_close=os.close;close_state={'active':False,'attempts':0}
 def close_once(fd):
  original_close(fd)
  if close_state['active'] and not close_state['attempts']:
   close_state['attempts']+=1;raise OSError('INJECTED_PUBLIC_CLOSE_UNKNOWN')
 if c['mode']!='publication_failure':os.close=close_once
 def save_failure(self,kind,value):
  if kind=='owner':
   result=original_save(self,kind,value)
   # Failure after durable original publication, before transport acknowledgement.
   if c['mode']!='publication_failure':close_state['active']=True
   if c['mode']!='capture_close_failure':raise OSError('INJECTED_OWNER_PUBLICATION_ACK_FAILURE')
   return result
  return original_save(self,kind,value)
 Publication.save=save_failure

value,publication=execute(c,ends);value.update(native=0,substitution='Pinned inert frontend; actual public entry, owner, policy, raw and saved assessment; no archive or native command.')
if c['mode'] in ('sdk_after_link','sdk_after_object'):
 from sdk_interfaces import after
 after(json.loads(Path(c['admission']['path']).read_bytes()),c['mode'])
if c['mode'] in ('header_after','recipe_after','multiplicity_segment_after','multiplicity_recipe_after'):
 from header_grammar import after as grammar_after
 grammar_after(json.loads(Path(c['admission']['path']).read_bytes()),c['mode'])
if c['mode']=='root_swap_after':
 root=Path(c['output'])/'entry/scanner-cache';root.rename(root.with_name('retained-original'));root.mkdir(mode=0o700)
if c['mode']=='entry_swap_after':
 root=Path(c['output'])/'entry';root.rename(root.with_name('retained-entry'));root.mkdir(mode=0o700)
if c['mode']=='header_swap_after':
 plan=json.loads(Path(c['admission']['path']).read_bytes());q=Path(plan['observation']['interfaces'][0]['path']);data=q.read_bytes();q.rename(q.with_suffix('.retained'));q.write_bytes(data)
if c['mode']=='post_cache_mutation':
 (Path(c['output'])/'entry/scanner-cache/d/b').write_bytes(b'post_collection_mutation')
if c['mode']=='reentry':
 args=['--purpose','dependency-discovery','--execution-profile','source','--output',c['output'],'--admission',c['admission']['path'],'--admission-sha256',c['admission']['sha256'],'--invocation',c['invocation'],'--protected-pid',str(c['protected_pid']),'--work-end-ms',str(ends['work']),'--outer-end-ms',str(ends['outer']),'--batch-end-ms',str(ends['batch'])]
 value['reentry']=capture(stage_native,args)
if c['mode'].startswith(('integrated_saved_','integrated_adhoc_saved_')):
 from integrated_cases import after as integrated_after
 integrated_after(c)
from object_cases import after as object_after
object_after(value,c)
from accepted.host_collection import notify
notify(value['result']['record'])
if c['mode']=='host_output_block':
 import signal
 signal.signal(signal.SIGTERM,signal.SIG_IGN)
 sys.stderr.write('REACHED_HOST_OUTPUT_BLOCK\n');sys.stderr.flush()
 while True:time.sleep(.05)
if c['mode']=='host_output_oversize':
 sys.stdout.buffer.write(b'x'*262145);sys.stdout.buffer.flush()
reference=publication.save('observed',value)
if c['mode'].replace('object_v2_','object_',1)=='object_reference_hash':reference['reference']['sha256']='0'*64
if c['mode'].replace('object_v2_','object_',1)=='object_reference_missing':reference['reference']['path']=str(Path(c['admission']['path']).parent/'capture/missing.json')
if c['mode'].replace('object_v2_','object_',1)=='object_reference_stale':reference['object']['ino']+=1
print(json.dumps(reference,separators=(',',':')))
