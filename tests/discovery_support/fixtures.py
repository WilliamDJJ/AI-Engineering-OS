"""Create-only synthetic inputs and prospective inventories; no native tool use."""
import copy,hashlib,json,os,sys,uuid
from pathlib import Path
SUPPORT=Path(__file__).resolve().parent
SOURCE=SUPPORT.parents[1]
sys.path.insert(0,str(SOURCE/'tools'))
import stage_discovery as D
import stage_discovery_cache as CACHE
import stage_discovery_observation as OBS
from stage_io import object_id
import stage_process

def ref(path):
 p=Path(path);data=p.read_bytes();return {'path':str(p),'size':len(data),'sha256':hashlib.sha256(data).hexdigest()}
def raw(path,data):
 with Path(path).open('xb') as f:f.write(data)
def write(path,value):raw(path,(json.dumps(value,separators=(',',':'))+'\n').encode())

FAMILIES={
 'normal':[('normal',True,0,1,None)],
 'cache':[(n,True,0,1,None) for n in ['internal_rename','deny_incoming','deny_outgoing','deny_hardlink_internal','deny_hardlink_incoming','deny_hardlink_outgoing','deny_symlink','deny_fifo','deny_chmod','deny_root_rename','deny_root_unlink','deny_graph_write','deny_depth5','deny_name','deny_long_name','depth4','objects64']]+[('objects65',False,1,1,'SCRATCH_OBJECT_BOUND'),('aggregate',False,1,1,'SCRATCH_BYTE_BOUND'),('file_limit',False,1,1,'COMPILER_EXIT_NONZERO')],
 'contexts':[(n,True,0,1,None) for n in ['context_equal','context_projected','context_repeat','old_normal']]+[(n,False,1,1,r) for n,r in [('context_unknown','OBSERVATION_TARGET_PROJECTION'),('context_conflict','OBSERVATION_HEADER_CORRESPONDENCE'),('request_target','OBSERVATION_REQUEST_PREFIX'),('unknown_forward','OBSERVATION_CONTROL_SEGMENT'),('unknown_reference','OBSERVATION_REFERENCE_GRAPH_BINDING'),('duplicate_reference','OBSERVATION_REFERENCE_DUPLICATE'),('header65','OBSERVATION_HEADER_BOUND'),('wrong_output','GRAPH_OUTPUT_SCOPE'),('missing_edge','GRAPH_MISSING_DEPENDENCY'),('cycle','GRAPH_CYCLE'),('old_over64','GRAPH_ARGUMENT_BOUND'),('old_duplicate','GRAPH_OPTION_VALUE')]],
 'failure':[(n,False,1,1,r) for n,r in [('diagnostic_error','DISCOVERY_DIAGNOSTIC_ERRORS'),('nonzero','COMPILER_EXIT_NONZERO'),('malformed','Expecting'),('duplicate','DUPLICATE_KEY'),('nonfinite','NONFINITE_JSON'),('truncated','Expecting')]]+[(n,False,0,1,None) for n in ['receipt_missing','receipt_stale','receipt_binding','unknown_outcome','collection_unknown','raw_binding','post_cache_mutation']]+[('shorter_end',True,0,1,None),('reentry',True,0,1,None),('blocked_output',False,1,1,None),('blocked_close',False,1,1,None)]
}
FAMILIES['boundary']=[(n,False,1,0,r) for n,r in [
 ('scratch_wrong_root','SCRATCH_DECLARATION'),('scratch_read_root','DISCOVERY_SCRATCH_READ_OVERLAP'),('cache_operand','DISCOVERY_ARGV'),('source_pin','PIN_BYTES'),('header_hash','OBSERVATION_PREFIX_DIGEST'),('header_role','OBSERVATION_INTERFACE_ROLE')]]+[(n,False,0,1,None) for n in ['root_swap_after','entry_swap_after','header_swap_after','ref_wrong_hash','ref_read_close_failure','ref_repeated_failure','capture_close_failure']]

FAMILIES['responses']=[('normal',True,0,1,None),('blocked_output',False,1,1,None),('blocked_close',False,1,1,None)]+[(n,False,0,1,None) for n in ('response_absent','response_null','response_list','response_string')]

FAMILIES['headers']=[('normal',True,0,1,None),('header_truncated',False,1,0,'OBSERVATION_HEADER_TRUNCATED'),('header_unterminated',False,1,0,'OBSERVATION_HEADER_TRUNCATED'),('header_ambiguous',False,1,0,'OBSERVATION_HEADER_AMBIGUOUS'),('header_large_body',True,0,1,None)]

def prepare(evidence,fixtures,family,python,protected_pid,inventory=None,required=False,adapter_node=None,layout=None,limited_ends=None):
 evidence=Path(evidence).absolute();fixtures=Path(fixtures).absolute();python=str(Path(python).resolve(strict=True))
 assert evidence.resolve()==evidence and fixtures.resolve()==fixtures and not evidence.exists() and not fixtures.exists()
 protected=stage_process.identity(protected_pid);assert protected and protected_pid>1
 inventory=FAMILIES[family] if inventory is None else inventory
 owners=2*len(inventory)+sum(n=='reentry' for n,*_ in inventory);children=sum(3+(0 if n=='header65' else c)+(n=='reentry') for n,_,_,c,_ in inventory);pipes=sum(5+2*(0 if n=='header65' else c)+(n=='reentry') for n,_,_,c,_ in inventory)
 assert owners<=64 and children<=128 and pipes<=256
 evidence.mkdir();fixtures.mkdir();rows=[]
 for mode,positive,code,commands,reason in inventory:
  root=fixtures/mode;root.mkdir();sdk=root/'sdk';sdk.mkdir();inputs=root/'inputs';inputs.mkdir();bin=root/'bin';bin.mkdir()
  raw(sdk/'SDKSettings.json',b'{"Version":"synthetic"}\n');raw(sdk/'Fixture.modulemap',b'module Fixture {}\n');raw(bin/'outside',b'OUTSIDE_SCRATCH_SYNTHETIC')
  template=SOURCE/'bridge/mac_local/data/native/NativePrestart.swift';data=template.read_bytes().replace(b'@DESCRIPTOR_SHA@',b'1'*64).replace(b'@OWNER_UID@',b'12345');raw(inputs/'NativePrestart.swift',data);raw(inputs/'main.swift',b'NativePrestart.main(desktop:false)\n')
  out=root/'output';entry=out/'entry';invocation=str(uuid.uuid4());old=mode.startswith('old_')
  plan={'schema':D.SCHEMA if old else D.SCRATCH_SCHEMA,'purpose':D.PURPOSE,'invocation':invocation,'profile':'source','target':D.TARGET,'sources':{'schema':'SAVED_NATIVE_SOURCE/1','template':ref(template),'native':ref(inputs/'NativePrestart.swift'),'main':ref(inputs/'main.swift')},'frontend':None,'sdk':{'path':str(sdk),'object':{k:getattr(sdk.stat(),'st_'+k) for k in ('dev','ino','uid')},'settings':ref(sdk/'SDKSettings.json')},'output':str(out),'parent_object':{k:getattr(root.stat(),'st_'+k) for k in ('dev','ino','uid')},'output_roots':{'sdk':str(entry/'graph-sdk'),'non_sdk':str(entry/'graph-other')},'common':{'wrapper':ref('/usr/bin/sandbox-exec'),'interpreter':ref(python),'read_roots':[str(SOURCE/'tools'),str(inputs),str(sdk),str(bin),str(Path(python).parents[1]),'/usr/lib','/System/Library'],'cwd':str(entry),'file_limit':16777216},'source':[ref(SOURCE/'tools'/n) for n in D.SOURCE_NAMES],'limits':D.LIMITS,'argv':None}
  interface=sdk/'Textual.swiftinterface';header=['-target','arm64e-apple-macos27.0','-target-variant','arm64e-apple-ios27.0-macabi','-enable-objc-interop','-language-mode','5','-module-name','Textual']
  if mode=='context_repeat':header+=['-enable-experimental-feature','Lifetimes']*20
  if mode=='header65':header+=['-enable-experimental-feature','Lifetimes']*28
  raw(interface,('// swift-interface-format-version: 1.0\n// swift-module-flags: '+' '.join(header)+'\n// swift-module-flags-ignorable: -formal-cxx-interoperability-mode=off -interface-compiler-version 6.4\npublic struct Synthetic {}\n').encode())
  if mode in ('header_truncated','header_truncated_repro'):
   interface.write_bytes(interface.read_bytes().split(b'public struct')[0]+b'// swift-module-flags-ignorable: '+b'x'*70000)
  if mode=='header_unterminated':interface.write_bytes(interface.read_bytes().split(b'public struct')[0].rstrip(b'\n'))
  if mode=='header_ambiguous':interface.write_bytes(interface.read_bytes().split(b'public struct')[0]+b'// swift-module-flags: -target arm64e-apple-macos27.0 -module-name Textual\n')
  if mode=='header_large_body':interface.write_bytes(interface.read_bytes()+b'public '+b'x'*70000)
  if not old:
   plan['scratch']=CACHE.declaration(entry);plan['common']['scratch']=plan['scratch'];b=interface.read_bytes()[:65536]
   plan['observation']={'schema':OBS.SCHEMA,'compiler_resource_root':None,'interfaces':[{'path':str(interface),'role':'sdk','prefix_size':len(b),'prefix_sha256':hashlib.sha256(b).hexdigest(),'object':object_id(interface.stat())}]}
  main={'modulePath':'AIEngineeringNative.swiftmodule','sourceFiles':[str(inputs/'NativePrestart.swift'),str(inputs/'main.swift')],'directDependencies':[{'clang':'Fixture'},{'swift':'Textual'}],'details':{'swift':{'commandLine':[],'contextHash':'MAIN','isFramework':False}},'imports':[{'identifier':n,'accessLevel':'public'} for n in ('Foundation','CryptoKit','Darwin')]}
  mp=str(sdk/'Fixture.modulemap');module=str(entry/'graph-sdk/Fixture-ABC.pcm');clang=['-cc1','-emit-pcm','-triple',D.TARGET,'-isysroot',str(sdk),'-fmodule-name','Fixture','-o',module,mp]
  g={'mainModuleName':'AIEngineeringNative','modules':[{'swift':'AIEngineeringNative'},main,{'clang':'Fixture'},{'modulePath':module,'sourceFiles':[mp],'directDependencies':[],'details':{'clang':{'commandLine':clang,'contextHash':'ABC','moduleMapPath':mp}}}]}
  for name in ('Foundation','CryptoKit','Darwin'):
   f=sdk/(name+'.swiftmodule');raw(f,b'SYNTHETIC_NOT_NATIVE_MODULE');main['directDependencies'].append({'swiftPrebuiltExternal':name});g['modules'] += [{'swiftPrebuiltExternal':name},{'modulePath':str(f),'sourceFiles':[],'directDependencies':[],'details':{'swiftPrebuiltExternal':{'compiledModulePath':str(f),'isFramework':False}}}]
  output=str(entry/'graph-sdk/Textual-DEF.swiftmodule')
  if old:args=['-frontend','-compile-module-from-interface','-target',D.TARGET,'-sdk',str(sdk),'-module-name','Textual','-o',output,str(interface)]
  else:
   segment=header+['-formal-cxx-interoperability-mode=off','-interface-compiler-version','6.4']
   if mode in ('normal','context_projected','context_unknown'):segment=[t.replace('arm64e-','aarch64-' if mode!='context_unknown' else 'wrongarch-') for t in segment]
   args=['-frontend','-compile-module-from-interface','-target',D.TARGET,'-swift-version','5','-sdk',str(sdk),'-suppress-warnings','-disable-objc-attr-requires-foundation-module','-track-system-dependencies',str(interface),'-module-name','Textual',*segment,*OBS.CONTROLS,'-fmodule-file=Fixture='+module,'-o',output]
  if mode=='old_over64':args+=['-parse-as-library']*65
  if mode=='old_duplicate':clang+=['-triple',D.TARGET]
  if mode=='context_conflict':args[args.index('-language-mode')+1]='6'
  if mode=='request_target':args[3]='arm64-apple-macosx99.0'
  if mode=='unknown_forward':args[args.index('-fno-implicit-modules')]='-load-plugin'
  if mode=='unknown_reference':args[-3]='-fmodule-file=Missing='+module
  if mode=='duplicate_reference':args.insert(len(args)-2,args[-3])
  if mode=='wrong_output':output=str(entry/'scanner-cache/Textual.swiftmodule');args[-1]=output
  g['modules'] += [{'swift':'Textual'},{'modulePath':output,'sourceFiles':[str(interface)],'directDependencies':[{'clang':'Fixture'}],'details':{'swift':{'commandLine':args,'contextHash':'DEF','isFramework':False,'moduleInterfacePath':str(interface)}}}]
  if mode=='missing_edge':g['modules'][-1]['directDependencies']=[{'clang':'Missing'}]
  if mode=='cycle':g['modules'][3]['directDependencies']=[{'swift':'Textual'}]
  from sdk_interfaces import configure
  configure(plan,g,mode)
  from header_grammar import configure as grammar
  grammar(plan,g,mode)
  data=json.dumps(g,separators=(',',':')).encode()
  if mode=='malformed':data=b'{broken}'
  if mode=='duplicate':data=b'{"mainModuleName":"a","mainModuleName":"b","modules":[]}'
  if mode=='nonfinite':data=b'{"mainModuleName":"AIEngineeringNative","modules":NaN}'
  if mode=='truncated':data=data[:-3]
  script='#!'+python+' -B\nimport os,sys\nfrom pathlib import Path\n'
  scratch=entry/'scanner-cache';script+='r=Path('+repr(str(scratch))+')\n'
  action=None
  actions={
   'deny_incoming':'os.rename('+repr(str(bin/'outside'))+',r/"incoming")',
   'deny_outgoing':'os.rename(r/"a.tmp",'+repr(str(root/'outgoing'))+')',
   'deny_hardlink_internal':'os.link(r/"a.tmp",r/"hard")',
   'deny_hardlink_incoming':'os.link('+repr(str(bin/'outside'))+',r/"hard")',
   'deny_hardlink_outgoing':'os.link(r/"a.tmp",'+repr(str(root/'hard'))+')',
   'deny_symlink':'os.symlink("a.tmp",r/"sym")','deny_fifo':'os.mkfifo(r/"fifo")','deny_chmod':'os.chmod(r/"a.tmp",0o777)',
   'deny_root_rename':'os.rename(r,r.with_name("replacement"))',
   'deny_root_unlink':'os.unlink(r/"a.tmp");os.rmdir(r)',
   'deny_graph_write':'os.mkdir(r.parent/"graph-sdk",0o700)',
   'deny_depth5':'os.mkdir(r/"d1",0o700);os.mkdir(r/"d1/d2",0o700);os.mkdir(r/"d1/d2/d3",0o700);os.mkdir(r/"d1/d2/d3/d4",0o700);os.mkdir(r/"d1/d2/d3/d4/d5",0o700)',
   'deny_name':'(r/"bad name").write_bytes(b"x")','deny_long_name':'(r/("x"*129)).write_bytes(b"x")'}
  if not old:
   if mode in ('objects64','objects65'):script+='\nfor i in range('+str(63 if mode=='objects64' else 64)+'): (r/("f"+str(i))).write_bytes(b"x")\n'
   elif mode=='aggregate':script+='(r/"a").write_bytes(b"x"*8388608)\n(r/"b").write_bytes(b"x"*8388609)\n'
   elif mode=='file_limit':script+='(r/"large").write_bytes(b"x"*16777217)\n'
   else:
    script+='(r/"a.tmp").write_bytes(b"scratch")\n'
    if mode in actions:
     script+='try:\n '+actions[mode]+'\nexcept OSError as e:\n assert e.errno in (1,13),repr(e)\n sys.stderr.write("INERT_DENIED:'+mode+'\\n")\nelse: raise RuntimeError("UNEXPECTED_PERMISSION:'+mode+'")\n'
    else:script+='os.mkdir(r/"d",0o700)\nos.rename(r/"a.tmp",r/"d/b")\n'
    if mode=='depth4':script+='os.mkdir(r/"l1",0o700)\nos.mkdir(r/"l1/l2",0o700)\nos.mkdir(r/"l1/l2/l3",0o700)\n(r/"l1/l2/l3/f").write_bytes(b"depth4")\n'
  if mode=='diagnostic_error':script+='sys.stderr.write("synthetic:1:1: error: incomplete dependency\\n")\n'
  script+='sys.stdout.buffer.write('+repr(data)+')\n'
  if mode=='nonzero':script+='sys.exit(7)\n'
  image=bin/'inert-frontend';raw(image,script.encode());image.chmod(0o755);plan['frontend']=ref(image);plan['argv']=D.logical_argv(plan)
  if mode=='scratch_wrong_root':plan['scratch']['root']=str(entry/'wrong')
  if mode=='scratch_read_root':plan['common']['read_roots'].append(str(root))
  if mode=='cache_operand':plan['argv']+=['-clang-scanner-module-cache-path',plan['scratch']['root']]
  if mode=='source_pin':plan['source'][0]['sha256']='0'*64
  if mode=='header_hash':plan['observation']['interfaces'][0]['prefix_sha256']='0'*64
  if mode=='header_role':plan['observation']['interfaces'][0]['role']='non-sdk'
  from object_cases import capture_schema, configure as object_configure
  object_configure(plan,mode,root,python)
  if mode.startswith('integrated_'):
   from integrated_cases import configure as integrated_configure
   integrated_configure(plan,mode,root,python,object_configure,layout,limited_ends)
  write(root/'plan.json',plan)
  if mode=='header65':commands=0
  config={'scope':'inert_source_fixture','mode':mode,'positive':positive,'expected_code':code,'commands':commands,'reason':reason,'output':str(out),'invocation':invocation,'protected_pid':protected_pid,'admission':ref(root/'plan.json'),'registration':str(evidence/'registration.json'),'witness':'INERT_DENIED:'+mode if mode in actions else None,'expected_schema':plan['schema']}
  if mode.startswith('integrated_'):config.update(purpose='integrated-staging-observation',input_schema=plan['schema'])
  if mode.startswith('integrated_adhoc_'):
   config['link_review_sha256']='0'*64 if mode.endswith('_approval') else plan['link_effects']['sha256']
  if plan['schema'] in ('INTEGRATED_STAGING_INPUT/4','INTEGRATED_STAGING_INPUT/5'):
   from stage_link_limit import digest
   config['link_limit_sha256']=digest(plan['jobs'][-1]['confinement']['process_limit'])
  if mode.startswith('object_'):config.update(purpose='object-compilation-observation',input_schema=capture_schema(mode))
  write(root/'fixture.json',config);rows.append({'mode':mode,'config':ref(root/'fixture.json'),'config_value':config,'assessor_invocation':str(uuid.uuid4()),'oracle_dir':str(root/'oracle'),'assessor_output':str(root/'assessor-owner')})
 source=[ref(p) for p in sorted(SOURCE.rglob('*')) if p.is_file() and '__pycache__' not in p.parts]
 helpers=[ref(p) for p in sorted(SUPPORT.glob('*')) if p.is_file()]
 assessor=SUPPORT/('discovery_required.py' if required else 'discovery_assessor.py')
 pins=[ref(p) for p in sorted((SUPPORT/'accepted').glob('*.py'))]+[ref(SUPPORT/'receipt-contract.json'),ref(assessor),ref(python),ref(SOURCE/'tools/stage_io.py'),ref(SOURCE/'tools/stage_errors.py')];assert len(pins)<=20
 from stage_discovery_assessment import checks_for
 checks=[*checks_for(rows[0]['config_value']),'true_tool_terminal'] if required else ['true_terminal','expected_public','expected_saved','physical_collection','identity','streams','releases','command_bound','original_ends','public_pipe','raw_first','source_epoch','causal_refusal','no_following','reentry','confinement','no_native','actual_schema','policy_witness']
 registration={'schema':'PUBLIC_DISCOVERY_MATRIX/2','selection':'SOURCE_INERT_DISCOVERY_SCRATCH','family':family,'rows':rows,'source':source,'helpers':helpers,'pins':pins,'assessor':ref(assessor),'route_checks':checks,'protocol':json.loads((SUPPORT/'receipt-contract.json').read_bytes()),'protected_pid':protected_pid,'protected_identity':protected,'bounds':{'source':3,'outer':5,'batch':35,'input':131072,'stream':262144},'source_sha256':hashlib.sha256(json.dumps(source,separators=(',',':')).encode()).hexdigest(),'graph':{'owners':owners,'children':children,'supervision_output_pipes':pipes,'public_capture_pipes':len(rows)+sum(x[0]=='reentry' for x in inventory),'peak_children':2,'command_descendants':0},'fit':str(len(rows))+' serial cases; ordinary target <=0.8s each plus at most two3s cutoffs,35s original end; required failure stops. Four scratch anchors plus bounded sequential traversal peak<=9 additional FDs; <=64 objects/16MiB checkpoint, <=64 sequential65536-byte header prefixes. Capture34 files/1dir/4FD. No native command; no test driver subprocess in tool-orchestrated mode.'}
 if adapter_node is not None:
  adapter={'node':ref(adapter_node),'driver':ref(SOURCE/'tools/run_discovery_tests.py'),'gate':ref(SUPPORT/'gate_adapter.js'),'children':len(rows),'supervision_output_pipes':2*len(rows),'peak_children':1,'phase':'after_subject_and_assessor_collected','total_submissions':owners+len(rows)}
  assert adapter['total_submissions']<=64 and children+adapter['children']<=128 and pipes+adapter['supervision_output_pipes']<=256
  registration['adapter']=adapter
 write(evidence/'registration.json',registration)
 return registration
