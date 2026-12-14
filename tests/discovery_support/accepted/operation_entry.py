"""Fixed fallible operation process; creates no process and owns required files."""
import hashlib,json,os,runpy,signal,sys,time
from pathlib import Path
import runpy
BOUND = runpy.run_path(str(Path(__file__).with_name('bound_imports.py')))
BC = BOUND['module']('broker_context')
M = BOUND['module']('command_supervision')

def main():
 fd=int(sys.argv[1]);BC.CURRENT=BC.Broker(fd);message=BC.CURRENT.receive()
 if message['kind']!='start':raise ValueError('START_REQUIRED')
 spec=message['spec']
 if spec['mode']=='original_repro':
  root=Path(spec['output']);root.mkdir();base=dict(spec)
  with (root/'execution-registration-v1.json').open('x') as f:json.dump({'cases':[{'mode':'positive','spec':base}]},f)
  saved=sys.argv
  sys.argv=[str(Path(__file__).parent.parent/'original_fault_control_final.py'),str(root),json.dumps({'registration':spec['registration_sha256'],'ends':spec['ends']})]
  try:runpy.run_path(sys.argv[0],run_name='__original_reproduction__',init_globals={'SOURCE_ROOT':str(Path(__file__).parent)})
  finally:sys.argv=saved
  raw=(root/'fault-raw.json').read_bytes();v=json.loads(raw)
  saved=sys.argv;sys.argv=[str(Path(__file__).parent.parent/'assess_original_fault.py'),str(root)]
  try:
   try:runpy.run_path(sys.argv[0],run_name='__main__')
   except SystemExit as end:
    if end.code!=0:raise RuntimeError('ORIGINAL_ORACLE_FAILED')
  finally:sys.argv=saved
  assessment=json.loads((root/'fault-assessment.json').read_bytes())
  result={'kind':'complete','accepted':assessment['PASS'],'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'assessment':assessment,'original_repro':v}
 else:
  try:M.compile_command(spec['argv'],spec)
  except BaseException as primary:
   if M.LAST is None:raise
   # Propagate the actual already-owned occurrence; no new occurrence recorded.
   if M.LAST['owner'].primary[1] is not primary:raise RuntimeError('PRIMARY_IDENTITY_LOST')
   M.LAST['result']['callback_primary_identity']=True
  result=M.publish(spec,M.LAST['result'])
 BC.CURRENT.send(result)
 # This close and this process's actual exit are part of owner collection.
 BC.CURRENT.socket.close()
if __name__=='__main__':main()
