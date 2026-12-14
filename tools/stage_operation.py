"""The sole fallible staging operation; only its sibling owner creates a child."""
import base64,json,os,sys,uuid
from pathlib import Path
import stage_broker as BC
import stage_native
from stage_admission import admit
from stage_errors import Owner
from stage_io import require,encode,sha,file_io,publish_manifest,absolute_real

def operate(spec,broker,errors):
 if spec.get('stage_purpose')=='integrated-staging-observation':
  from stage_integrated import operate as integrated
  return integrated(spec,broker,errors)
 if spec.get('stage_purpose')=='object-compilation-observation':
  from stage_jobs import observe_object
  return observe_object(spec,broker,errors)
 if spec.get('stage_purpose')=='dependency-discovery':
  from stage_discovery import operate as discovery
  return discovery(spec,broker,errors)
 rows=[];result=None;summary=None;command=None;attempts=[]
 if spec.get('information') is not None:
  info=spec['information']
  require(info['kind'] in ['help','usage'] and info['exit_code']==(0 if info['kind']=='help' else 2),'INFORMATION_CONTRACT')
  require(type(info['text']) is str and len(info['text'].encode())<=6000,'INFORMATION_BOUND')
  return {'kind':'complete','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'accepted':True,'summary':None,'information':info,'errors':errors.wire(),'resources':rows}
 try:
  if spec.get('diagnostic') is not None:raise ValueError(spec['diagnostic'])
  require(str(uuid.UUID(spec['invocation']))==spec['invocation'],'INVOCATION_UUID')
  parent=absolute_real(Path(spec['stage']['output']).parent)
  require(parent.stat().st_uid==os.getuid(),'ATTEMPT_PARENT_OWNER')
  publish_manifest({'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'state':'IN_FLIGHT_NO_REPLAY','original_end':spec['effective_end']},parent/('.stage-attempt-'+spec['invocation']+'.json'),rows)
  admission=admit(spec,Path(stage_native.__file__),rows)
  import stage_confinement
  lifecycle=stage_confinement.EntryLifecycle(admission['future_entry'],admission['jobs'][0]['confinement']['common'],rows)
  def compile_command(argv):
   nonlocal command
   require(command is None and argv==spec['expected_argv'],'ONCE_ONLY_PROTECTED_COMPILE')
   if 'jobs' in admission:
    import stage_jobs
    staged=stage_jobs.run(argv,spec,admission,broker,rows,lifecycle,attempts)
    command={'physical_collection':staged['all_collected'],'exit':0,'refusal':None,'staged':staged}
    return staged
   command=broker.command({**spec,'argv':argv,'admission':admission})
   require(command['physical_collection'] and command['exit']==0 and command['refusal'] is None,'COMPILER_OUTCOME_UNKNOWN_OR_FAILED')
   for name in ['stdout','stderr']:
    raw=base64.b64decode(command['streams'][name],validate=True);require(len(raw)<=spec['stream_cap'],'COMPILER_OUTPUT_CAP')
    target=Path(spec['stage']['output'])/'entry'/('compile-'+name)
    def write_stream(f,b=raw):
     require(f.write(b)==len(b),'SHORT_COMPILER_WRITE');f.flush();os.fsync(f.fileno())
    file_io(target,'xb',write_stream,rows)
    require(file_io(target,'rb',lambda f,n=len(raw):f.read(n+1),rows)==raw,'COMPILER_STREAM_READBACK')
  s=spec['stage']
  result=stage_native.materialize(Path(s['archive']),Path(s['wheel']),Path(s['output']),s['wheel_sha256'],compile_command=compile_command,input_plan=admission['materialization'],input_rows=rows,purpose=admission['purpose'],entry_lifecycle=lifecycle)
  require(command is not None,'COMPILER_REQUIRED')
  path=Path(s['output'])/'entry/materialization.json'
  expected=(json.dumps(result,indent=2)+'\n').encode();actual=file_io(path,'rb',lambda f:f.read(len(expected)+1),rows)
  require(actual==expected,'COMPLETE_MANIFEST_READBACK')
  summary={'schema':'MATERIALIZATION_REFERENCE/1','purpose':admission['purpose'],'installation_admitted':False,'production_admitted':False,'path':str(path),'size':len(actual),'sha256':sha(actual),'descriptor_sha256':result['descriptor_sha256'],'launcher_sha256':result['launcher_sha256']}
  require(len(encode(summary))<=4096,'MANIFEST_REFERENCE_BOUND')
  publish_manifest(summary,path.with_name('materialization-summary.json'),rows)
 except BaseException as error:errors.capture('staging_operation',error)
 # Required receipt/readback remains in this independently bounded process.
 response={'kind':'complete','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'accepted':False,'summary':summary,'errors':errors.wire(),'resources':rows,'job_outcomes':attempts}
 if errors.primary is None:
  try:
   receipt={'schema':'STAGE_ASSESSMENT/2','purpose':admission['purpose'],'installation_admitted':False,'production_admitted':False,'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'registration_sha256':spec['registration_sha256'],'manifest':summary,'checks':{'compiler_collected':command['physical_collection'],'compiler_exit':command['exit']==0,'manifest_complete':True,'cache_checkpoints':len(result['cache_checkpoints'])==6,'entry_lifecycle':stage_confinement.validate_lifecycle(result['entry_lifecycle'],Path(s['output'])/'entry'),'summary_bound':True,'release_attempts':all(r['attempts']==1 and r['state']=='RELEASED' for r in rows)},'PASS':True}
   require(all(receipt['checks'].values()),'REQUIRED_ASSESSMENT_FAILED')
   publish_manifest(receipt,Path(spec['stage']['output'])/'entry/stage-assessment.json',rows)
   response.update(accepted=True,assessment=receipt)
  except BaseException as error:errors.capture('required_receipt_publication',error);response.update(accepted=False,errors=errors.wire(),state='UNKNOWN_REQUIRED_EVIDENCE')
 return response

def public_output(spec,response,errors):
 # This is the actual descriptor inherited from the advertised CLI, not a
 # StringIO or internal evidence file. The sibling owner remains active.
 stream=None;rows=[];payload=None
 try:
  value={'schema':'STAGE_RESULT/2','state':'PROVISIONAL_REQUIRE_EXIT_ZERO','purpose':spec['stage_purpose'],'installation_admitted':False,'production_admitted':False,'invocation':spec['invocation'],'operation_accepted':response['accepted'],'manifest':response['summary'],'errors':errors.wire(),'job_outcomes':response.get('job_outcomes',[])}
  if response.get('information') is not None:
   value={'schema':'STAGE_INFORMATION/1','state':'PROVISIONAL_REQUIRE_DECLARED_EXIT','invocation':spec['invocation'],**response['information'],'staging_admitted':False,'errors':errors.wire()}
  payload=encode(value)+b'\n';require(len(payload)<=(4096 if spec.get('stage_purpose')=='object-compilation-observation' else 8192),'PUBLIC_OUTPUT_BOUND')
  stream=os.fdopen(1,'wb',buffering=0,closefd=True)
  require(stream.write(payload)==len(payload),'SHORT_PUBLIC_WRITE');stream.flush()
 except BaseException as error:errors.capture('public_output',error)
 finally:
  # fd1 is already owned at entry, including fdopen failure.
  row={'name':'public_stdout','attempts':1,'state':'RELEASE_ATTEMPTED'};rows.append(row)
  try:
   if stream is None:os.close(1)
   else:stream.close()
   row['state']='RELEASED'
  except BaseException as error:errors.record('public_stdout_close',error);row['state']='UNKNOWN_AFTER_RELEASE_ERROR'
 return {'complete':errors.primary is None,'size':len(payload) if payload is not None else None,'sha256':sha(payload) if payload is not None else None,'releases':rows,'semantics':'provisional until collected process exit0'}

def main():
 errors=Owner();broker=None
 try:
  broker=BC.Broker(int(sys.argv[1]));message=broker.receive();require(message['kind']=='start','START_REQUIRED')
  spec=message['spec'];response=operate(spec,broker,errors)
  broker.send({**response,'kind':'prepared','authority':'PROVISIONAL_NOT_ACCEPTED'})
  output=public_output(spec,response,errors)
  response.update(public_output=output,accepted=response['accepted'] and output['complete'],errors=errors.wire())
  broker.send(response)
 except BaseException as error:errors.capture('operation_channel',error)
 finally:
  if broker is not None:
   try:broker.socket.close()
   except BaseException as error:errors.record('operation_channel_close',error)
 return 0 if errors.primary is None else 1
if __name__=='__main__':os._exit(main())
