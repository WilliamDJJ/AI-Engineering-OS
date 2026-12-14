"""Finite literal-policy compiler boundary adapted from the qualified owner."""
import json,os,stat,sys
from pathlib import Path
from stage_io import require,pinned,sha,absolute_real
WRAPPER='/usr/bin/sandbox-exec'
ENV_KEYS=('HOME','TMPDIR','PATH','LANG','LC_ALL','PYTHONDONTWRITEBYTECODE','PYTHONNOUSERSITE','PYTHONSAFEPATH','AIEB_PARENT_DEADLINE','__CF_USER_TEXT_ENCODING')
def policy(images,reads,writes,cwd,cache,job_index=None):
 loader='/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld'
 ancestors=['/','/System','/System/Volumes','/System/Volumes/Preboot','/System/Volumes/Preboot/Cryptexes','/System/Volumes/Preboot/Cryptexes/OS','/System/Volumes/Preboot/Cryptexes/OS/System','/System/Volumes/Preboot/Cryptexes/OS/System/Library']
 cwd_ancestors=[str(x) for x in [Path(cwd),*Path(cwd).parents]]
 require(len(cwd_ancestors)<=64,'CWD_ANCESTOR_BOUND')
 terms=lambda name,values:' '.join('('+name+' '+json.dumps(v)+')' for v in values)
 cache_files=[str(Path(cache['root'])/n['path']) for n in cache['nodes'] if n['kind']=='regular']
 rules=['(version 1)','(deny default)',
  '(allow process-exec '+terms('literal',images)+')',
  '(allow file-read* file-test-existence file-map-executable '+terms('subpath',reads+[loader])+')',
  '(allow file-read* file-test-existence '+terms('literal',ancestors+['/dev/null'])+')',
  '(allow file-read-metadata file-test-existence '+terms('literal',cwd_ancestors)+')',
  '(allow file-write* '+terms('literal',writes)+')','(allow sysctl-read)']
 if cache['schema'] in ('OWNED_CACHE_NAMESPACE/3','OWNED_CACHE_NAMESPACE/4'):
  import stage_cache
  patterns=stage_cache.publication_patterns(cache,job_index)
  if patterns:rules.append('(allow file-write-create file-write-data file-write-unlink '+ ' '.join('(regex #'+json.dumps(p)+')' for p in patterns)+')')
  locks=stage_cache.publication_patterns(cache,job_index,locks_only=True)
  if locks:rules.append('(allow file-link '+ ' '.join('(regex #'+json.dumps(p)+')' for p in locks)+')')
 elif cache_files:rules.append('(allow file-write-data '+terms('literal',cache_files)+')')
 return '\n'.join(rules)+'\n'
def prepare(argv,common,output):
 images=[argv[0]]+([common['interpreter']['path']] if common['interpreter'] else [])
 writes=[output]
 publication=common['cache']['schema'] in ('OWNED_CACHE_NAMESPACE/3','OWNED_CACHE_NAMESPACE/4')
 index={'native_object.o':0,'main_object.o':1,'ai-engineering-os':2}.get(Path(output).name) if publication else None
 p=policy(images,common['read_roots'],writes,common['cwd'],common['cache'],index)
 return {'schema':'PUBLIC_LITERAL_COMPILER_BOUNDARY/3','logical_argv':argv,'physical_argv':[WRAPPER,'-p',p,*argv],'policy':p,'policy_sha256':sha(p.encode()),'common':common,'output':output,'images':[WRAPPER,*images],'max_exec_events':2}
def validate_common(c,entry,rows,future=None):
 require(type(c) is dict and set(c)=={'wrapper','interpreter','read_roots','cache','source','cwd','file_limit'},'COMPILER_BOUNDARY_SCHEMA')
 require(c['wrapper']['path']==WRAPPER,'LITERAL_WRAPPER_REQUIRED');pinned(c['wrapper'],rows)
 if c['interpreter'] is not None:pinned(c['interpreter'],rows)
 roots=c['read_roots'];require(type(roots) is list and 1<=len(roots)<=12 and len(set(roots))==len(roots),'COMPILER_READ_SCOPE')
 for root in roots:
  p=absolute_real(root)
  if future is not None and root==str(entry):
   validate_future(future,entry)
  else:require(p.is_dir() and len(p.parts)>=3,'COMPILER_READ_ROOT')
 require(c['cwd']==str(entry) and c['file_limit']==16777216,'COMPILER_BOUNDARY_OPERANDS')
 expected=[str(Path(__file__).with_name(n)) for n in ['stage_confinement.py','stage_exec.py','stage_owner.py','stage_cache.py']]
 require([r['path'] for r in c['source']]==expected,'COMPILER_BOUNDARY_SOURCE')
 for r in c['source']:pinned(r,rows)
 import stage_cache
 stage_cache.validate(c['cache'],entry)
 if c['cache']['schema'] in ('OWNED_CACHE_NAMESPACE/3','OWNED_CACHE_NAMESPACE/4'):
  for f in c['cache']['families']:pinned(f['evidence'],rows)
def verify_limit_checker(ref,rows):
 path=Path(__file__).with_name('stage_link_limit.py')
 require(type(ref) is dict and ref.get('path')==str(path) and type(ref.get('size')) is int
         and 0<ref['size']<=65536,'LINK_LIMIT_CHECKER')
 pinned(ref,rows)

def validate(job):
 if job['confinement'].get('schema') in ('PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'):
  from stage_integrated import validate_boundary
  return validate_boundary(job)
 if job['confinement'].get('schema')=='PUBLIC_LITERAL_OBJECT_BOUNDARY/1':
  from stage_object import validate_boundary
  return validate_boundary(job)
 if job['confinement'].get('schema') in ('PUBLIC_LITERAL_DISCOVERY_BOUNDARY/1','PUBLIC_LITERAL_DISCOVERY_BOUNDARY/2'):
  from stage_discovery import validate_boundary
  return validate_boundary(job)
 c=job['confinement'];expected=prepare(job['argv'],c['common'],job['output'])
 require(c==expected,'COMPILER_PHYSICAL_POLICY_BINDING');require(len(c['policy'].encode())<=16384,'POLICY_BOUND')
 return c
XCODE_DEVELOPER = '/Applications/Xcode.app/Contents/Developer'
XCODE_USR = XCODE_DEVELOPER + '/Toolchains/XcodeDefault.xctoolchain/usr'
XCODE_SDK = XCODE_DEVELOPER + '/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk'


def tool_environment(boundary):
    if 'developer_dir' not in boundary:
        return {}
    role = boundary.get('role')
    images = {'native_object': XCODE_USR + '/bin/swift-frontend',
              'main_object': XCODE_USR + '/bin/swift-frontend',
              'combined_object': XCODE_USR + '/bin/swift-frontend', 'link': XCODE_USR + '/bin/ld'}
    schemas = {'PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1', 'PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'}
    argv = boundary.get('logical_argv')
    require(boundary['developer_dir'] == XCODE_DEVELOPER and boundary.get('schema') in schemas
            and role in images and type(argv) is list and argv and argv[0] == images[role]
            and boundary['common']['interpreter'] is None, 'XCODE_DEVELOPER_ENVIRONMENT')
    return {'DEVELOPER_DIR': XCODE_DEVELOPER}


def environment(c,end):
 root=c['common']['cwd']
 return {**tool_environment(c),'HOME':root,'TMPDIR':root,'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1','PYTHONSAFEPATH':'1','AIEB_PARENT_DEADLINE':str(end),'__CF_USER_TEXT_ENCODING':hex(os.getuid())+':0:0'}

# This is a phase contract for the existing materializer, not a missing-path
# exception. Only its exact entry is deferred; external roots remain existing.
def directory_identity(path):
 p=absolute_real(path);s=p.stat(follow_symlinks=False)
 require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o022,'OWNED_ENTRY_DIRECTORY')
 require(str(p.resolve(strict=True))==str(p),'OWNED_ENTRY_CANONICAL')
 return {k:getattr(s,'st_'+k) for k in ('dev','ino','uid','mode')}

def future_entry(output,parent_object):
 out=absolute_real(output)
 value={'schema':'OWNED_ENTRY_LIFECYCLE/1','output':str(out),'entry':str(out/'entry'),'parent':str(out.parent),'parent_object':parent_object}
 validate_future(value,out/'entry')
 return value

def validate_future(value,entry):
 require(type(value) is dict and set(value)=={'schema','output','entry','parent','parent_object'},'FUTURE_ENTRY_SCHEMA')
 out=absolute_real(value['output'])
 require(value['schema']=='OWNED_ENTRY_LIFECYCLE/1' and value['entry']==str(entry)==str(out/'entry') and value['parent']==str(out.parent),'FUTURE_ENTRY_BINDING')
 require(not out.exists() and not out.is_symlink(),'OUTPUT_NOT_ABSENT')
 actual=directory_identity(out.parent)
 require({k:actual[k] for k in ('dev','ino','uid')}==value['parent_object'],'OUTPUT_PARENT_OBJECT')
 return actual

def verify_owned(value):
 require(type(value) is dict and set(value)=={'schema','output','entry','parent','identities'},'OWNED_ENTRY_SCHEMA')
 require(value['schema']=='MATERIALIZED_ENTRY/1' and value['entry']==str(Path(value['output'])/'entry') and value['parent']==str(Path(value['output']).parent),'OWNED_ENTRY_BINDING')
 require(type(value['identities']) is dict and set(value['identities'])=={'parent','output','entry'},'OWNED_ENTRY_IDENTITIES')
 for name in ('parent','output','entry'):
  require(directory_identity(value[name])==value['identities'][name],'OWNED_ENTRY_SUBSTITUTED')
 return True

class EntryLifecycle:
 def __init__(self,future,common,rows):
  self.future=future;self.rows=rows;self.common=common;self.identities={'parent':validate_future(future,Path(future['entry']))};self.checks=[]
  validate_common(common,Path(future['entry']),rows,future)
 def created(self,name,path):
  require(name in ('output','entry') and name not in self.identities and str(path)==self.future[name],'OWNED_ENTRY_CREATION')
  require(directory_identity(self.future['parent'])==self.identities['parent'],'OWNED_ENTRY_SUBSTITUTED')
  if name=='entry':require(directory_identity(self.future['output'])==self.identities['output'],'OWNED_ENTRY_SUBSTITUTED')
  self.identities[name]=directory_identity(path)
 def binding(self):
  require(set(self.identities)=={'parent','output','entry'},'OWNED_ENTRY_NOT_MATERIALIZED')
  return {'schema':'MATERIALIZED_ENTRY/1',**{k:self.future[k] for k in ('parent','output','entry')},'identities':dict(self.identities)}
 def check(self,phase):
  value=self.binding();verify_owned(value)
  validate_common(self.common,Path(self.future['entry']),self.rows)
  self.checks.append({'phase':phase,'binding':value})
 def result(self):
  value={'schema':'OWNED_ENTRY_EVIDENCE/1','future':self.future,'binding':self.binding(),'checks':self.checks}
  validate_lifecycle(value,Path(self.future['entry']))
  return value

def validate_lifecycle(value,entry):
 require(type(value) is dict and set(value)=={'schema','future','binding','checks'} and value['schema']=='OWNED_ENTRY_EVIDENCE/1','ENTRY_EVIDENCE_SCHEMA')
 future=value['future'];binding=value['binding']
 require(future['schema']=='OWNED_ENTRY_LIFECYCLE/1' and future['entry']==str(entry) and all(binding[k]==future[k] for k in ('parent','output','entry')),'ENTRY_EVIDENCE_BINDING')
 require({k:binding['identities']['parent'][k] for k in ('dev','ino','uid')}==future['parent_object'],'ENTRY_PARENT_BINDING')
 require(value['checks']==[{'phase':phase,'binding':binding} for i in range(3) for phase in ('before_'+str(i),'after_'+str(i))],'ENTRY_CHECK_SEQUENCE')
 verify_owned(binding)
 return True
