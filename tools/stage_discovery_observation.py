"""Source-bound Swift interface observations; never executable recipes."""
import os,re,shlex,stat
from pathlib import Path
from stage_io import require,absolute_real,object_id,sha,Releases
from stage_errors import Owner
SCHEMA='SWIFT_SCAN_OBSERVATION/1'
CONTROLS=['-explicit-interface-module-build','-disable-implicit-swift-modules','-disable-cross-import-overlay-search','-Xcc','-fno-implicit-modules','-Xcc','-fno-implicit-module-maps']
FLAGS={'-enable-objc-interop','-autolink-force-load','-enable-library-evolution','-O','-enable-bare-slash-regex','-parse-stdlib','-enforce-exclusivity=unchecked','-formal-cxx-interoperability-mode=off','-disable-objc-attr-requires-foundation-module'}
VALUES={'-target','-target-variant','-target-arch-variant','-module-link-name','-language-mode','-library-level','-user-module-version','-module-name','-package-name','-interface-compiler-version','-target-min-inlining-version'}
REPEAT={'-enable-experimental-feature','-enable-upcoming-feature'}
# These literals describe retained Swift interface context only. They are not
# compiler options admitted for execution, nor module-name/ABI equivalences.
OBSERVATION_VALUES={'-assert-config':'DisableReplacement','-module-abi-name':'Darwin'}
OBSERVATION_FLAGS={'-enable-lexical-lifetimes=false','-enable-experimental-concurrency','-strict-memory-safety','-enable-experimental-concise-pound-file'}
HEADER_TOKENS=66
MULTIPLICITY_FLAG='-enable-library-evolution'
def context(tokens,name):
 require(type(tokens) is list and 1<=len(tokens)<=HEADER_TOKENS,'OBSERVATION_HEADER_BOUND');seen={};positions=[];i=0
 while i<len(tokens):
  option=tokens[i];require(type(option) is str and option in FLAGS|VALUES|REPEAT|OBSERVATION_FLAGS|set(OBSERVATION_VALUES),'OBSERVATION_HEADER_OPTION')
  if option==MULTIPLICITY_FLAG:
   positions.append(i);i+=1;continue
  require(option in REPEAT or option not in seen,'OBSERVATION_HEADER_DUPLICATE')
  if option in FLAGS|OBSERVATION_FLAGS:seen[option]=True;i+=1;continue
  require(i+1<len(tokens),'OBSERVATION_HEADER_VALUE');value=tokens[i+1]
  require(type(value) is str and len(value)<=256 and re.fullmatch(r'[A-Za-z0-9_."-]+',value),'OBSERVATION_HEADER_VALUE')
  if option in OBSERVATION_VALUES:require(value==OBSERVATION_VALUES[option],'OBSERVATION_LITERAL_VALUE')
  if option in ('-target','-target-variant'):require(re.fullmatch(r'[A-Za-z0-9_]+-apple-[A-Za-z0-9_.-]+',value),'OBSERVATION_HEADER_TARGET')
  if option=='-language-mode':require(value in ('5','6'),'OBSERVATION_LANGUAGE')
  if option=='-library-level':require(value in ('api','spi','ipi','other'),'OBSERVATION_LIBRARY_LEVEL')
  if option=='-module-name':require(value==name,'OBSERVATION_HEADER_MODULE')
  if option not in REPEAT:seen[option]=value
  i+=2
 require(len(positions) in (0,1,6),'OBSERVATION_FLAG_MULTIPLICITY')
 # Preserve all occurrence positions; no last-wins or token normalization.
 seen[MULTIPLICITY_FLAG]=positions
 require('-target' in seen and seen.get('-module-name')==name,'OBSERVATION_HEADER_REQUIRED');return seen

def prefix(ref,rows,plan=None):
 require(type(ref) is dict and set(ref) in ({'path','role','prefix_size','prefix_sha256','object'},{'path','role','prefix_size','prefix_sha256','object','sdk_binding'}),'OBSERVATION_INTERFACE_SCHEMA')
 p=absolute_real(ref['path']);errors=Owner();resources=Releases(errors);data=None
 try:
  if 'sdk_binding' in ref:
   from stage_sdk_interface import opened
   fd=opened(ref,plan,resources)
  else:fd=resources.own('interface:'+str(p),os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),os.close)
  s=os.fstat(fd)
  require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid in (0,os.getuid()) and not s.st_mode&0o022 and object_id(s)==ref['object'],'OBSERVATION_INTERFACE_OBJECT')
  size=min(s.st_size,65536);require(type(ref['prefix_size']) is int and ref['prefix_size']==size and size>0,'OBSERVATION_PREFIX_BOUND')
  data=b''
  while len(data)<size:
   b=os.read(fd,size-len(data));require(b,'OBSERVATION_PREFIX_TRUNCATED');data+=b
  require(sha(data)==ref['prefix_sha256'],'OBSERVATION_PREFIX_DIGEST')
  require(object_id(os.fstat(fd))==ref['object']==object_id(p.stat(follow_symlinks=False)) and os.fstat(fd).st_mtime_ns==s.st_mtime_ns,'OBSERVATION_INTERFACE_CHANGED')
  if 'sdk_binding' in ref:
   again=opened(ref,plan,resources);require(object_id(os.fstat(again))==object_id(os.fstat(fd)),'SDK_INTERFACE_REOPEN_CHANGED')
 except BaseException as e:errors.capture('observation_interface_read',e)
 finally:resources.all();rows.extend(resources.rows)
 errors.raise_original();return data

def declarations(plan,rows):
 value=plan['observation'];require(type(value) is dict and set(value)=={'schema','interfaces','compiler_resource_root'} and value['schema']==SCHEMA,'OBSERVATION_DECLARATION')
 refs=value['interfaces'];require(type(refs) is list and len(refs)<=64 and len({r['path'] for r in refs})==len(refs),'OBSERVATION_INTERFACE_BOUND')
 resource=value['compiler_resource_root']
 if resource is not None:
  p=absolute_real(resource);require(str(p)==resource and p.is_dir() and any(p==Path(r) or p.is_relative_to(Path(r)) for r in plan['common']['read_roots']) and not p.is_relative_to(Path(plan['output'])),'OBSERVATION_RESOURCE_ROOT')
 result={}
 for ref in refs:
  p=absolute_real(ref['path']);require(p.suffix=='.swiftinterface','OBSERVATION_INTERFACE_TYPE')
  role='sdk' if p.is_relative_to(Path(plan['sdk']['path'])) else 'compiler-resource' if resource and p.is_relative_to(Path(resource)) else 'non-sdk'
  require(ref['role']==role and any(p.is_relative_to(Path(r)) for r in plan['common']['read_roots']),'OBSERVATION_INTERFACE_ROLE')
  data=prefix(ref,rows,plan)
  # Only complete initial comment lines are header input, not interface body.
  lines=data.splitlines(keepends=True);headers={};header_finished=False
  for line in lines:
   if not line.startswith(b'//'):header_finished=True;break
   require(line.endswith(b'\n'),'OBSERVATION_HEADER_TRUNCATED')
   for key in ('swift-module-flags','swift-module-flags-ignorable'):
    start=('// '+key+':').encode()
    if line.startswith(start):
     require(key not in headers,'OBSERVATION_HEADER_AMBIGUOUS');headers[key]=shlex.split(line[len(start):].decode('utf8'),posix=True)
  require(header_finished or ref['prefix_size']==ref['object']['size'],'OBSERVATION_HEADER_TRUNCATED')
  require('swift-module-flags' in headers,'OBSERVATION_HEADER_MISSING')
  tokens=headers['swift-module-flags']+headers.get('swift-module-flags-ignorable',[])
  require(0<len(tokens)<=HEADER_TOKENS,'OBSERVATION_HEADER_BOUND')
  key=ref['sdk_binding']['graph_path'] if 'sdk_binding' in ref else str(p)
  require(key not in result,'OBSERVATION_INTERFACE_DUPLICATE_SPELLING')
  result[key]={'declaration':ref,'tokens':tokens,'segments':headers,'header_scope':'prefix_only_not_full_interface'}
 return result

def recipe(args,details,modulepath,name,plan,headers):
 require(type(args) is list and 23<=len(args)<=151 and all(type(x) is str and 0<len(x.encode())<=4096 and '\x00' not in x for x in args),'OBSERVATION_ARGUMENT_BOUND')
 source=details['moduleInterfacePath'];require(source in headers,'OBSERVATION_UNDECLARED_INTERFACE')
 prefix_args=['-frontend','-compile-module-from-interface','-target',plan['target'],'-swift-version','5','-sdk',plan['sdk']['path'],'-suppress-warnings','-disable-objc-attr-requires-foundation-module','-track-system-dependencies',source,'-module-name',name]
 require(args[:14]==prefix_args,'OBSERVATION_REQUEST_PREFIX')
 header=headers[source]
 if 'sdk_binding' in header['declaration']:require(header['declaration']['sdk_binding']['module']==name,'SDK_INTERFACE_GRAPH_MODULE')
 tokens=header['tokens'];seen=context(tokens,name);segment=args[14:14+len(tokens)];relations=[]
 require(len(segment)==len(tokens),'OBSERVATION_CONTEXT_BOUNDARY')
 for i,(original,actual) in enumerate(zip(tokens,segment)):
  if i and tokens[i-1] in ('-target','-target-variant'):
   projected='aarch64-'+original.split('-',1)[1] if original.startswith('arm64e-') else original
   require(actual in (original,projected),'OBSERVATION_TARGET_PROJECTION')
   relations.append({'option':tokens[i-1],'header':original,'returned':actual,'relation':'exact' if original==actual else 'arm64e_to_aarch64_spelling_only'})
  else:require(actual==original,'OBSERVATION_HEADER_CORRESPONDENCE')
 cursor=14+len(tokens);require(args[cursor:cursor+7]==CONTROLS,'OBSERVATION_CONTROL_SEGMENT');cursor+=7
 require(args[-2:]==['-o',modulepath],'OBSERVATION_OUTPUT_SEGMENT');references=args[cursor:-2]
 require(len(references)<=64,'OBSERVATION_REFERENCE_BOUND');typed=[]
 for arg in references:
  match=re.fullmatch(r'-(swift-module-file|fmodule-file)=([A-Za-z_][A-Za-z0-9_]{0,127})=(/[^\x00]+)',arg)
  require(match is not None,'OBSERVATION_REFERENCE_SYNTAX');kind,module,path=match.groups();absolute_real(path);require(str(Path(path))==path,'OBSERVATION_REFERENCE_PATH')
  typed.append({'kind':'clang' if kind=='fmodule-file' else 'swift','module':module,'path':path})
 require(len({x['module'] for x in typed})==len(typed),'OBSERVATION_REFERENCE_DUPLICATE')
 return {'role':'swift_interface_observation','schema':SCHEMA,'argv':args,'request_target':plan['target'],'header':header,'target_relations':relations,'interface_target':seen['-target'],'references':typed,'execution_compatibility':'NOT_ESTABLISHED','executable':False}

def bind_references(nodes):
 for identity,node in nodes.items():
  r=node['recipe']
  if r.get('schema')!=SCHEMA:continue
  reachable=set()
  def visit(key):
   if key in reachable:return
   reachable.add(key)
   for d in nodes[key]['dependencies']:visit(d)
  for d in node['dependencies']:visit(d)
  for ref in r['references']:
   matches=[k for k in reachable if nodes[k]['name']==ref['module'] and nodes[k]['module_path']==ref['path'] and (nodes[k]['kind']=='clang')==(ref['kind']=='clang')]
   require(len(matches)==1,'OBSERVATION_REFERENCE_GRAPH_BINDING')
