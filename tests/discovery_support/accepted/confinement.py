"""Private selected metadata boundary. Literal policy; no alternative execution."""
import hashlib,json,os
from pathlib import Path
WRAPPER='/usr/bin/sandbox-exec'
WRAPPER_SHA='58839ef01b4eef8aac0d2aa8f9d1c074ae45aafe3533965b030672450064acc8'
METADATA_ARGV=['/Library/Developer/CommandLineTools/usr/bin/swift-frontend','-frontend','-print-target-info','-target','arm64-apple-macosx13.0','-sdk','/Library/Developer/CommandLineTools/SDKs/MacOSX27.0.sdk']
ENV_KEYS=('HOME','TMPDIR','PATH','LANG','LC_ALL','PYTHONDONTWRITEBYTECODE','PYTHONNOUSERSITE','PYTHONSAFEPATH','AIEB_PARENT_DEADLINE','__CF_USER_TEXT_ENCODING')
def sha(x):return hashlib.sha256(x.encode()).hexdigest()
def path(p):
 if type(p) is not str or not p.startswith('/') or os.path.normpath(p)!=p or '\x00' in p:raise ValueError('CONFINEMENT_PATH')
 return p
def policy(image,roots):
 path(image)
 if type(roots) is not list or not 1<=len(roots)<=8 or len(set(roots))!=len(roots):raise ValueError('READ_SCOPE')
 for r in roots:path(r)
 # Default deny covers new file acquisition/mutation, process-fork and IPC.
 # Existing stdout/stderr pipe capabilities are deliberately inherited.
 loader='/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld'
 ancestors=['/','/System','/System/Volumes','/System/Volumes/Preboot','/System/Volumes/Preboot/Cryptexes','/System/Volumes/Preboot/Cryptexes/OS','/System/Volumes/Preboot/Cryptexes/OS/System','/System/Volumes/Preboot/Cryptexes/OS/System/Library']
 reads=' '.join('(subpath '+json.dumps(r)+')' for r in roots+[loader])
 literals=' '.join('(literal '+json.dumps(r)+')' for r in ancestors+['/dev/null'])
 return '(version 1)\n(deny default)\n(allow process-exec (literal '+json.dumps(image)+'))\n(allow file-read* file-test-existence file-map-executable '+reads+')\n(allow file-read* file-test-existence '+literals+')\n(allow sysctl-read)\n'

def prepare(inner,roots,cwd):
 p=policy(inner[0],roots)
 return {'schema':'TEMPORARY_LITERAL_CONFINEMENT/1','inner_argv':inner,'read_roots':roots,'policy':p,'policy_sha256':sha(p),'cwd':path(cwd),'wrapper_sha256':WRAPPER_SHA}
def validate(s):
 c=s.get('confinement')
 if c is None:
  if s['purpose']=='metadata':raise ValueError('METADATA_CONFINEMENT_REQUIRED')
  return None
 if set(c)!={'schema','inner_argv','read_roots','policy','policy_sha256','cwd','wrapper_sha256'} or c['schema']!='TEMPORARY_LITERAL_CONFINEMENT/1':raise ValueError('CONFINEMENT_SCHEMA')
 inner=c['inner_argv']
 if type(inner) is not list or not inner or len(inner)>32 or any(type(x) is not str or '\x00' in x for x in inner):raise ValueError('INNER_ARGV')
 if s['purpose']=='metadata' and inner!=METADATA_ARGV:raise ValueError('EXACT_METADATA_ARGV_REQUIRED')
 if type(s.get('fork_control',False)) is not bool:raise ValueError('FORK_CONTROL_SHAPE')
 if {'path':WRAPPER,'size':135136,'sha256':WRAPPER_SHA} not in s['pins']:raise ValueError('WRAPPER_PIN_REQUIRED')
 if not any(p.get('path')==inner[0] and type(p.get('size')) is int and p['size']>0 and type(p.get('sha256')) is str and len(p['sha256'])==64 for p in s['pins']):raise ValueError('INNER_IMAGE_PIN_REQUIRED')
 if c['policy']!=policy(inner[0],c['read_roots']) or c['policy_sha256']!=sha(c['policy']):raise ValueError('POLICY_BINDING')
 if c['wrapper_sha256']!=WRAPPER_SHA or c['cwd']!=s['cwd']:raise ValueError('WRAPPER_CWD_BINDING')
 if s['argv']!=[WRAPPER,'-p',c['policy'],*inner] or s['expected_argv']!=s['argv']:raise ValueError('CONFINED_PROTECTED_ARGV')
 if s['allowed_images']!=[WRAPPER,inner[0]] or s['max_exec_events']!=2:raise ValueError('CONFINED_IMAGE_SEQUENCE')
 if s.get('fork_control') and (s['purpose']!='inert_control' or len(inner)<4 or inner[2]!=str(Path(__file__).resolve().parent.parent/'inert_target.py') or inner[3]!='fork'):raise ValueError('FORK_CONTROL_SCOPE')
 return c
def environment(s,end):
 c=validate(s);cwd=s['cwd']
 # Before first handoff Popen/exec. Never inspect or serialize ambient secrets.
 result={'HOME':cwd,'TMPDIR':cwd,'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1','PYTHONSAFEPATH':'1','AIEB_PARENT_DEADLINE':str(end),'__CF_USER_TEXT_ENCODING':hex(os.getuid())+':0:0'}
 assert tuple(result)==ENV_KEYS
 return result

