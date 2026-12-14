"""Trusted offline materialization; never derive expected content from an existing runtime."""
from pathlib import Path
import argparse,base64,ctypes,hashlib,json,os,stat,struct,tarfile,zipfile
ARCHIVE='de6b8f94fa765639b423ea353ab340669704c7186f96ee3cab389dcfde770c3c'
EXCLUDED={'python/lib/python3.12/encodings/__pycache__/'+x+'.cpython-312.pyc' for x in ('__init__','aliases','utf_8')}
def sha(data):return hashlib.sha256(data).hexdigest()
def b64(s):return base64.b64encode(s.encode()).decode()
class Attr(ctypes.Structure):_fields_=[('count',ctypes.c_ushort),('reserved',ctypes.c_ushort),('common',ctypes.c_uint),('vol',ctypes.c_uint),('dir',ctypes.c_uint),('file',ctypes.c_uint),('fork',ctypes.c_uint)]
LIB=ctypes.CDLL(None,use_errno=True)
def identity(p):
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=Attr(5,0,0,0x80060000,0,0,0);v=ctypes.create_string_buffer(52)
  assert LIB.fgetattrlist(fd,ctypes.byref(a),v,52,0x200)==0 and struct.unpack_from('=I',v.raw)[0]==52
  caps=struct.unpack_from('=8I',v.raw,4);assert caps[0]&caps[4]&0x20001==0x20001
  a=Attr(5,0,0x02000200,0,0,0,0);c=ctypes.create_string_buffer(28)
  assert LIB.fgetattrlist(fd,ctypes.byref(a),c,28,0x200)==0 and struct.unpack_from('=I',c.raw)[0]==28
  sec,ns,file=struct.unpack_from('=qqQ',c.raw,4);assert file==os.fstat(fd).st_ino
  return v.raw[36:52].hex()+':'+str(file)+':'+str(sec)+':'+str(ns)
 finally:os.close(fd)
def materialize(archive,wheel,output,expected_wheel,compile_command=None,input_plan=None,input_rows=None,purpose='staging',entry_lifecycle=None):
 if entry_lifecycle is None:raise RuntimeError('OWNED_ENTRY_LIFECYCLE_REQUIRED')
 if os.sys.flags.optimize:raise RuntimeError('OPTIMIZATION_DISABLED_REQUIRED')
 if compile_command is None:raise RuntimeError('SUPERVISED_COMPILE_CALLBACK_REQUIRED')
 assert os.sys.platform=='darwin' and not output.exists()
 from stage_materialize import acquire
 archive_content,wheel_content,input_receipt=acquire(archive,wheel,input_plan,ARCHIVE,expected_wheel,input_rows)
 import io
 assert output.absolute()==output.resolve() and len(output.parts)>=5
 output.mkdir(mode=0o700);entry_lifecycle.created('output',output);runtime=output/'runtime';install=output/'install';entry=output/'entry'
 expected={}
 def directory(p):
  if p==output:return
  if not p.exists():directory(p.parent);p.mkdir(mode=0o700)
  assert p.is_dir() and not p.is_symlink();expected[p]=('d','',0o700)
 def file(p,data,mode=0o644):
  directory(p.parent);assert not p.exists();p.write_bytes(data);p.chmod(mode);expected[p]=('f',sha(data),mode)
 directory(runtime);directory(install);directory(entry);entry_lifecycle.created('entry',entry)
 with tarfile.open(fileobj=io.BytesIO(archive_content),mode='r:') as t:
  members=t.getmembers();names=set()
  for m in members:
   assert m.name not in names;names.add(m.name)
   q=Path(m.name);assert q.parts[0]=='python' and not q.is_absolute() and '..' not in q.parts
   assert m.isdir() or m.isfile() or m.issym()
   if m.name in EXCLUDED:continue
   assert '__pycache__' not in q.parts and q.suffix not in ('.pyc','.pyo')
   p=runtime/q
   if m.isdir():directory(p)
   elif m.isfile():file(p,t.extractfile(m).read(),0o755 if m.mode&0o111 else 0o644)
   else:
    assert not Path(m.linkname).is_absolute();directory(p.parent);p.symlink_to(m.linkname);expected[p]=('l',m.linkname,0o777)
  assert EXCLUDED<=names
 for p,(kind,value,mode) in expected.items():
  if kind=='l':assert p.resolve().is_relative_to(runtime) and p.resolve().is_file()
 py=runtime/'python/bin/python3.12'
 file(install/'bin/python3.12',py.read_bytes(),0o755)
 cfg='home = '+str(py.parent)+'\ninclude-system-site-packages = false\nversion = 3.12.14\n'
 file(install/'pyvenv.cfg',cfg.encode())
 site=install/'lib/python3.12/site-packages'
 with zipfile.ZipFile(io.BytesIO(wheel_content)) as z:
  assert len(z.namelist())==len(set(z.namelist()))
  for n in z.namelist():
   q=Path(n);assert not q.is_absolute() and '..' not in q.parts
   if n.endswith('/'):continue
   assert (z.getinfo(n).external_attr>>16)&0o170000 != 0o120000
   if '.data/scripts/' in n:
    dest=install/'bin'/q.name;mode=0o755
   else:dest=site/q;mode=0o644
   file(dest,z.read(n),mode)
 # Content expectations above derive only from pinned inputs and this named recipe.
 roots={'runtime':runtime,'install':install}
 recipe=sha(Path(__file__).read_bytes())
 lines=['AIEB-NATIVE-PRESTART-1','anchor\tarchive\t'+ARCHIVE,'anchor\twheel\t'+expected_wheel,'anchor\trecipe\t'+recipe]
 lines += ['root\t'+name+'\t'+b64(str(root)) for name,root in roots.items()]
 rows=[]
 for root in roots.values():
  for p in sorted(p for p in expected if p==root or p.is_relative_to(root)):
   kind,value,mode=expected[p];rel=str(p.relative_to(root));rel='' if rel=='.' else rel
   if kind=='d':value=str(root) if rel=='' else ''
   ident=identity(p) if kind!='l' else '-'
   lines.append('\t'.join(['node',b64(str(root)),kind,b64(rel),b64(value),format(mode,'o'),ident]))
   rows.append({'path':str(p),'kind':kind,'expected':value,'mode':mode,'identity':ident})
 descriptor=entry/'runtime.prestart';descriptor.write_text('\n'.join(lines)+'\n');descriptor.chmod(0o600)
 native=site/'bridge/mac_local/data/native/NativePrestart.swift'
 generated=entry/'NativePrestart.swift';generated.write_text(native.read_text().replace('@DESCRIPTOR_SHA@',sha(descriptor.read_bytes())).replace('@OWNER_UID@',str(os.getuid())))
 main=entry/'main.swift';main.write_text('NativePrestart.main(desktop:false)\n')
 argv=compiler_argv(output)
 (entry/'compile-intent.json').write_text(json.dumps({'argv':argv,'sources':{str(generated):sha(generated.read_bytes()),str(main):sha(main.read_bytes())}},indent=2)+'\n')
 compilation=compile_command(argv)
 result={'schema':1,'input_acquisition':input_receipt,'archive_sha256':ARCHIVE,'wheel_sha256':expected_wheel,'recipe_sha256':recipe,'descriptor':str(descriptor),'descriptor_sha256':sha(descriptor.read_bytes()),'launcher':str(entry/'ai-engineering-os'),'launcher_sha256':sha((entry/'ai-engineering-os').read_bytes()),'runtime':str(runtime),'installation':str(install),'expected':rows,'compiled_argv':argv,'trust':'Externally selected archive/wheel/recipe and reviewed native build. No attestation of hostile-host or same-owner replacement of all anchors.'}
 result.update(compiler_provenance(argv,compilation,purpose))
 from stage_io import publish_manifest
 publish_manifest(result,entry/'materialization.json')
 return result

def compiler_provenance(argv,compilation,purpose='staging'):
 if compilation is None:return {}
 if compilation.get('schema')!='STAGED_COMPILER_RESULT/1' or compilation.get('all_collected') is not True or len(compilation.get('jobs',[]))!=3:raise ValueError('STAGED_COMPILER_RESULT_REQUIRED')
 resolved=compilation.get('resolved_inputs')
 if not isinstance(resolved,dict) or resolved.get('observation_valid') is not True or resolved.get('input_bytes_usable') is not True or resolved.get('native_execution_authority') is not False:raise ValueError('RESOLVED_COMPILER_INPUTS_REQUIRED')
 from stage_purpose import validate
 if compilation.get('purpose')!=purpose or resolved.get('purpose')!=purpose:raise ValueError('COMPILER_RESULT_PURPOSE_MISMATCH')
 scope=validate(purpose,resolved.get('safety_unresolved'),resolved.get('runtime_questions'))
 from stage_io import require
 import stage_cache,stage_confinement
 stage_confinement.validate_lifecycle(compilation['entry_lifecycle'],Path(compilation['jobs'][0]['output']['path']).parent)
 stage_cache.validate_result(compilation['cache_contract'],compilation['cache_checkpoints'],Path(compilation['jobs'][0]['output']['path']).parent)
 if compilation['cache_contract']['schema'] in ('OWNED_CACHE_NAMESPACE/3','OWNED_CACHE_NAMESPACE/4'):
  require(resolved.get('cache_contract')==compilation['cache_contract'],'CACHE_RESOLVED_BINDING')
  if compilation['cache_contract']['schema']=='OWNED_CACHE_NAMESPACE/4':
   bindings=resolved.get('module_source_bindings')
   require(type(bindings) is dict and set(bindings)=={f['final'] for f in compilation['cache_contract']['families']},'CACHE_MODULE_SOURCE_BINDING')
   for f in compilation['cache_contract']['families']:
    r=bindings[f['final']]
    require(type(r) is dict and set(r)=={'path','size','sha256'} and r['path']==resolved['selected_inputs'][f['source_role']] and type(r['size']) is int and 0<r['size']<=16777216,'CACHE_MODULE_SOURCE_BINDING')
  for i,j in enumerate(compilation['jobs']):
   for checkpoint in compilation['cache_checkpoints'][2*i:2*i+2]:
    context=checkpoint['context'];require(context['sdk']==resolved['sdk'],'CACHE_SDK_PROVENANCE');require(context['invocation']==j['collection']['invocation'] and context['registration_sha256']==j['collection']['registration_sha256'] and context['argv_sha256']==sha(json.dumps(j['argv'],separators=(',',':')).encode()),'CACHE_JOB_PROVENANCE')
    if i<2:require(context['source_hashes']=={r['path']:r['sha256'] for r in j['inputs']},'CACHE_SOURCE_PROVENANCE')
 return {**scope,'schema':2,'entry_lifecycle':compilation['entry_lifecycle'],'requested_compiler_argv':argv,'compiled_argv':None,'compiled_jobs':compilation['jobs'],'resolved_compiler_inputs':resolved,'cache_contract':compilation['cache_contract'],'cache_checkpoints':compilation['cache_checkpoints']}

def compiler_argv(output):
 entry=output/'entry'
 return ['/usr/bin/xcrun','swiftc','-swift-version','5','-target','arm64-apple-macosx13.0','-module-cache-path',str(entry/'module-cache'),str(entry/'NativePrestart.swift'),str(entry/'main.swift'),'-o',str(entry/'ai-engineering-os')]

def discovery_request(output,admission,admission_sha,invocation,protected,profile,ends):
 import sys
 return {'purpose':'public_native_stage','mode':'stage','fault':None,'invocation':invocation,'registration_sha256':admission_sha,'protected_pid':protected,'argv':[],'expected_argv':[],'pins':[],'graph':{'operation':1,'command':1,'commands_cumulative':1,'descendants':0},'max_exec_events':1,'allowed_images':[sys.executable],'stream_cap':262144,'cwd':'/','environment':{},'ends':ends,'diagnostic':None,'information':None,'stage_purpose':'dependency-discovery','compiler_route':'discovery','execution_profile':profile,'stage':{'archive':'None','wheel':'None','wheel_sha256':None,'output':str(output),'admission':str(admission),'admission_sha256':admission_sha}}

def object_request(output,admission,admission_sha,invocation,protected,profile,ends):
 spec=discovery_request(output,admission,admission_sha,invocation,protected,profile,ends)
 spec.update(stage_purpose='object-compilation-observation',compiler_route='object')
 return spec

def integrated_request(output,admission,admission_sha,invocation,protected,profile,ends,link_review_sha256=None,*,single_source=False):
 spec=discovery_request(output,admission,admission_sha,invocation,protected,profile,ends)
 spec.update(stage_purpose='integrated-staging-observation',compiler_route='integrated')
 if link_review_sha256 is not None:
  if type(link_review_sha256) is not str or len(link_review_sha256)!=64 or any(c not in '0123456789abcdef' for c in link_review_sha256):raise ValueError('LINK_INDEPENDENT_REVIEW_REQUIRED')
  spec['link_review_sha256']=link_review_sha256
 if single_source:
  from stage_jobs import SINGLE_SCHEMA, SINGLE_ROLES
  spec['integrated_input_schema']=SINGLE_SCHEMA
  spec['graph']['commands_cumulative']=len(SINGLE_ROLES)
 else:
  spec['graph']['commands_cumulative']=3
 return spec

def public_parser():
    from stage_jobs import SINGLE_PURPOSE
    class Parser(argparse.ArgumentParser):
     def error(self,message):raise ValueError('ARGUMENT_ERROR:'+message)
     def exit(self,status=0,message=None):raise ValueError('ARGUMENT_EXIT')
    parser=Parser(prog='stage_native.py',description=__doc__,add_help=False,formatter_class=lambda prog:argparse.HelpFormatter(prog,width=80))
    parser.add_argument('-h','--help',action='store_true',help='show bounded informational help; safety controls are still required')
    for name in ['archive','wheel','output','admission']:parser.add_argument('--'+name,type=Path)
    for name in ['wheel-sha256','admission-sha256','link-review-sha256','invocation']:parser.add_argument('--'+name)
    for name in ['work-end-ms','outer-end-ms','batch-end-ms']:parser.add_argument('--'+name,type=float)
    parser.add_argument('--protected-pid',type=int)
    parser.add_argument('--compiler-route',choices=['single','staged'],default='staged',help='staged confined two-object/one-link route; legacy unconfined admission refuses')
    parser.add_argument('--purpose',choices=['staging','compiler-observation','dependency-discovery','object-compilation-observation','integrated-staging-observation',SINGLE_PURPOSE],default='staging',help='compiler-observation creates a private candidate only; safety admission remains mandatory')
    parser.add_argument('--execution-profile',choices=['source','native15'],default='source',help='source3/5 or separately admitted staged-native15/35; earlier ends always apply')
    return parser

def main(argv=None):
 # No public sink is touched in this owner, even on bootstrap refusal.
 import time,sys
 from stage_errors import Owner
 start=time.monotonic();wall=time.time();args=list(sys.argv[1:] if argv is None else argv)
 errors=Owner();controls_valid=False
 try:
  if sys.flags.optimize:raise RuntimeError('OPTIMIZATION_DISABLED_REQUIRED')
  if len(args)>40 or any(type(x) is not str for x in args) or sum(len(x.encode()) for x in args)>131072:raise ValueError('INPUT_CAP')
  # Safety operands are parsed before argparse can produce output. No output
  # is possible without an independently enforceable original end and owner.
  def control(name,cast):
   key='--'+name;values=[]
   for i,item in enumerate(args):
    if item==key:
     if i+1==len(args):raise ValueError('CONTROL_VALUE_REQUIRED')
     values.append(args[i+1])
    elif item.startswith(key+'='):values.append(item[len(key)+1:])
   if len(values)!=1:raise ValueError('CONTROL_OPERAND_REQUIRED_ONCE')
   return cast(values[0])
  import math,uuid
  ends={k:control(n,float) for k,n in [('work_wall_ms','work-end-ms'),('outer_wall_ms','outer-end-ms'),('batch_wall_ms','batch-end-ms')]};ends['end']=None
  if not all(math.isfinite(v) for k,v in ends.items() if k!='end'):raise ValueError('FINITE_CONTROL_REQUIRED')
  protected=control('protected-pid',int);invocation=control('invocation',str)
  if protected<=1 or str(uuid.UUID(invocation))!=invocation:raise ValueError('CONTROL_IDENTITY')
  controls_valid=True
  from stage_jobs import SINGLE_PURPOSE
  parser=public_parser()
  information=None;a=None
  try:
   a=parser.parse_args(args)
   if a.purpose==SINGLE_PURPOSE and a.compiler_route!='staged':raise ValueError('SINGLE_SOURCE_ROUTE')
   if a.link_review_sha256 is not None and a.purpose not in ('integrated-staging-observation',SINGLE_PURPOSE):raise ValueError('LINK_REVIEW_PURPOSE')
   if a.help:information={'kind':'help','exit_code':0,'text':parser.format_help()}
   else:
    required=['output','admission','admission_sha256'] if a.purpose in ('dependency-discovery','object-compilation-observation','integrated-staging-observation',SINGLE_PURPOSE) else ['archive','wheel','output','admission','wheel_sha256','admission_sha256']
    missing=[n for n in required if getattr(a,n) is None]
    if a.purpose in ('dependency-discovery','object-compilation-observation','integrated-staging-observation',SINGLE_PURPOSE) and (a.archive is not None or a.wheel is not None or a.wheel_sha256 is not None):raise ValueError('DISCOVERY_ARCHIVE_FREE')
    if missing:raise ValueError('ARGUMENT_ERROR: required '+', '.join('--'+n.replace('_','-') for n in missing))
  except ValueError as error:
   information={'kind':'usage','exit_code':2,'text':str(error)[:2048]+'\n'+parser.format_usage()};a=None
  business=a is not None and information is None
  spec={'purpose':'public_native_stage','mode':'stage','fault':None,'invocation':invocation,'registration_sha256':a.admission_sha256 if business else '', 'protected_pid':protected,
   'argv':compiler_argv(a.output) if business else [],'expected_argv':compiler_argv(a.output) if business else [],'pins':[],
   'graph':({'operation':1,'command':1,'commands_cumulative':3,'descendants':0} if business and a.compiler_route=='staged' else {'operation':1,'command':1,'descendants':0}),'max_exec_events':1,'allowed_images':[sys.executable], 'stream_cap':262144,'cwd':'/','environment':{},'ends':ends,'diagnostic':None,'information':information,
   'stage_purpose':a.purpose if business else 'staging','compiler_route':a.compiler_route if business else 'single','execution_profile':a.execution_profile if business else 'source',
   'stage':{'archive':str(a.archive),'wheel':str(a.wheel),'wheel_sha256':a.wheel_sha256,'output':str(a.output),'admission':str(a.admission),'admission_sha256':a.admission_sha256} if business else None}
  if business and a.purpose in ('dependency-discovery','object-compilation-observation','integrated-staging-observation',SINGLE_PURPOSE):
   operands=(a.output,a.admission,a.admission_sha256,invocation,protected,a.execution_profile,ends)
   if a.purpose in ('integrated-staging-observation',SINGLE_PURPOSE):spec=integrated_request(*operands,a.link_review_sha256,single_source=a.purpose==SINGLE_PURPOSE)
   elif a.purpose=='object-compilation-observation':spec=object_request(*operands)
   else:spec=discovery_request(*operands)
  literal=json.dumps(spec,separators=(',',':')).encode()
  if len(literal)>131072:raise ValueError('INPUT_CAP')
  import stage_owner
  result=stage_owner.run(spec,start,wall,sha(literal))
  return ((information['exit_code'] if information else 0) if result['accepted'] else 1),result
 except BaseException as error:
  errors.capture('entry_refusal',error)
  return (1 if controls_valid else 2),{'schema':'STAGE_PREACQUISITION_REFUSAL/1','accepted':False,'errors':errors.wire(),'nodes':{}}

if __name__=='__main__':
 code,_=main()
 # All public output is owned by the collected operation. No Python stdio
 # shutdown flush or exception printer may create a second unbounded sink.
 os._exit(code)
