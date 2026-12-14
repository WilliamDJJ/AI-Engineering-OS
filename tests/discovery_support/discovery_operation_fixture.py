"""Only output/close fault injection. The complete actual operation executes first."""
import os,sys,time,signal
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
import stage_operation
original=stage_operation.public_output
def blocked(spec,response,errors):
 mode=os.environ['DISCOVERY_TEST_FAULT']
 signal.signal(signal.SIGTERM,signal.SIG_IGN)
 if mode=='blocked_close':
  original(spec,response,errors)
 os.write(2,('REACHED_'+mode+'\n').encode())
 while True:time.sleep(.05)
stage_operation.public_output=blocked
os._exit(stage_operation.main())
