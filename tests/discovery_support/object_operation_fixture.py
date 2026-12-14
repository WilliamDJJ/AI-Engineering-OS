"""Disclosed post-operation summary/receipt faults; real product work runs first."""
import os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
import stage_operation
mode=os.environ['OBJECT_TEST_FAULT']
if mode in ('object_receipt_invalid','object_collection_unknown'):
 import stage_broker
 original_command=stage_broker.Broker.command
 def changed(self,spec):
  result=original_command(self,spec)
  result=dict(result);result['accepted' if mode=='object_receipt_invalid' else 'physical_collection']=None
  return result
 stage_broker.Broker.command=changed
if mode=='object_close_error':
 original_close=os.close;attempted=False
 def uncertain(fd):
  global attempted
  selected=False
  try:
   import stat
   st=os.fstat(fd)
   if stat.S_ISDIR(st.st_mode):
    import fcntl
    path=fcntl.fcntl(fd,50,b'\0'*1024).split(b'\0',1)[0].decode()
    selected=path.endswith('/entry/module-cache')
  except OSError:pass
  original_close(fd)
  if selected and not attempted:
   attempted=True;raise OSError('INJECTED_OBJECT_CACHE_CLOSE_UNKNOWN')
 os.close=uncertain
original=stage_operation.operate
def faulty(spec,broker,errors):
 result=original(spec,broker,errors)
 if result['accepted'] is True:
  if os.environ['OBJECT_TEST_FAULT']=='object_summary_null':result['summary']=None
  elif os.environ['OBJECT_TEST_FAULT']=='object_old_receipt':result['assessment']['schema']='DISCOVERY_ASSESSMENT/2'
 return result
stage_operation.operate=faulty
os._exit(stage_operation.main())
