"""Same-PID gated exec; close inherited capabilities before literal-policy exec."""
import hashlib,json,os,sys,runpy
from pathlib import Path
env=os.environ.copy()
fd=int(sys.argv[1]);argv=json.loads(sys.argv[2]);permit=os.read(fd,1);os.close(fd)
if permit!=b'G':raise RuntimeError('NO_EXEC_PERMIT')
if argv[0]=='/usr/bin/sandbox-exec':
 if len(argv)<4 or argv[1]!='-p':raise ValueError('LITERAL_POLICY_REQUIRED')
 C=runpy.run_path(str(Path(__file__).with_name('confinement.py')))
 env={k:os.environ[k] for k in C['ENV_KEYS']}
 env['__CF_USER_TEXT_ENCODING']=hex(os.getuid())+':0:0'
 # listdir closes its own directory FD; ignore only EBADF for that stale entry.
 for name in os.listdir('/dev/fd'):
  number=int(name)
  if number<=2:continue
  try:os.close(number)
  except OSError as e:
   if e.errno!=9:raise
 proof={'kind':'CONFINEMENT_HANDOFF','pid':os.getpid(),'policy_sha256':hashlib.sha256(argv[2].encode()).hexdigest(),'argv_sha256':hashlib.sha256(json.dumps(argv,separators=(',',':')).encode()).hexdigest(),'environment_keys':sorted(env),'inherited_end':os.environ['AIEB_PARENT_DEADLINE']}
 os.write(2,(json.dumps(proof,separators=(',',':'))+'\n').encode())
os.execve(argv[0],argv,env)
