"""Same-PID gate, explicit environment, closed descriptors, literal policy."""
import hashlib,json,os,sys,resource
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from stage_confinement import ENV_KEYS, tool_environment
fd=int(sys.argv[1]);c=json.loads(sys.argv[2]);permit=os.read(fd,1);os.close(fd)
if permit!=b'G':raise RuntimeError('NO_EXEC_PERMIT')
argv=c['physical_argv'];inner=c['logical_argv']
if argv!=['/usr/bin/sandbox-exec','-p',c['policy'],*inner] or hashlib.sha256(c['policy'].encode()).hexdigest()!=c['policy_sha256']:raise ValueError('PHYSICAL_ARGV_BINDING')
env={k:os.environ[k] for k in ENV_KEYS}
for key,value in tool_environment(c).items():
 if os.environ.get(key)!=value:raise ValueError('XCODE_DEVELOPER_ENVIRONMENT')
 env[key]=value
for name in os.listdir('/dev/fd'):
 n=int(name)
 if n>2:
  try:os.close(n)
  except OSError as e:
   if e.errno!=9:raise
resource.setrlimit(resource.RLIMIT_FSIZE,(c['common']['file_limit'],c['common']['file_limit']))
resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
proof={'kind':'PUBLIC_CONFINEMENT_HANDOFF','pid':os.getpid(),'policy_sha256':c['policy_sha256'],'physical_sha256':hashlib.sha256(json.dumps(argv,separators=(',',':')).encode()).hexdigest(),'logical_sha256':hashlib.sha256(json.dumps(inner,separators=(',',':')).encode()).hexdigest(),'environment_keys':sorted(env),'inherited_end':env['AIEB_PARENT_DEADLINE']}
if 'DEVELOPER_DIR' in env:proof['developer_dir']=env['DEVELOPER_DIR']
if c['schema'] in ('PUBLIC_LITERAL_OBJECT_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'):
 if c.get('child_umask')!=0o077 or os.umask(0o077)!=0o077:raise ValueError('CHILD_UMASK_BINDING')
 proof['child_umask']=0o077
if c['schema']=='PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2':
 from stage_confinement import verify_limit_checker
 verify_limit_checker(c['process_limit']['declaration']['checker'],[])
 from stage_link_limit import apply
 proof['process_limit']=apply(c,env['AIEB_PARENT_DEADLINE'])
os.write(2,(json.dumps(proof,separators=(',',':'))+'\n').encode())
os.execve(argv[0],argv,env)
