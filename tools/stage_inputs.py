"""Closed resolved-input contract; file usability does not grant execution."""
from pathlib import Path
import json,os,stat
from stage_io import require,pinned,parse,absolute_real,object_id
VERSION='1.1.24'
TARGET='arm64-apple-macosx13.0'
ROLES=('swift_module','darwin_module','foundation_module','cryptokit_module','system_library','swift_library','compatibility_library','foundation_library','cryptokit_library')
SAVED_CHECKS={'original_chain_bound','original_failure_preserved','versioned_observation','literal_values_preserved','compiler_not_ready','assessment_scope_only','requested_action_legal','raw_before_assessment'}
def directory(r):
 require(type(r) is dict and set(r)=={'path','object'},'INPUT_DIRECTORY_SCHEMA')
 p=absolute_real(r['path']);s=p.stat(follow_symlinks=False)
 require(stat.S_ISDIR(s.st_mode) and s.st_uid in (0,os.getuid()) and not s.st_mode&0o022 and r['object']=={k:getattr(s,'st_'+k) for k in ['dev','ino','uid','mode']},'INPUT_DIRECTORY_CHANGED')
 return p
def lexical(value):
 require(type(value) is str and value.startswith('/') and os.path.normpath(value)==value and not value.startswith('//') and '\x00' not in value,'INPUT_PATH_SYNTAX')
 return Path(value)
def selected_file(value,root,rows):
 require(type(value) is dict and set(value)=={'logical_path','canonical','aliases'},'SELECTED_INPUT_SCHEMA')
 logical=lexical(value['logical_path']);require(logical.is_relative_to(root),'INPUT_ROOT_ESCAPE')
 aliases=value['aliases'];require(type(aliases) is list and len(aliases)<=8,'INPUT_ALIAS_BOUND')
 expected={}
 for a in aliases:
  require(type(a) is dict and set(a)=={'path','target'},'INPUT_ALIAS_SCHEMA')
  p=lexical(a['path']);t=a['target']
  require(p.is_relative_to(root) and type(t) is str and t and not Path(t).is_absolute() and '..' not in Path(t).parts and str(p) not in expected,'INPUT_ALIAS_SCOPE')
  expected[str(p)]=t
 pending=list(logical.relative_to(root).parts);cursor=root;used={}
 while pending:
  cursor/=pending.pop(0)
  if cursor.is_symlink():
   require(str(cursor) in expected and str(cursor) not in used,'UNREGISTERED_INPUT_ALIAS')
   target=os.readlink(cursor);require(target==expected[str(cursor)],'INPUT_ALIAS_CHANGED');used[str(cursor)]=target
   pending=list(Path(target).parts)+pending;cursor=cursor.parent
 require(used==expected and str(cursor)==value['canonical']['path'],'INPUT_CANONICAL_BINDING')
 require(0<value['canonical']['size']<=16777216,'SELECTED_INPUT_BOUND')
 pinned(value['canonical'],rows)
 return str(cursor)
def admit(ref,compiler,recipe,rows,purpose='staging'):
 require(ref['size']<=65536,'RESOLVED_INPUT_BOUND');v=parse(pinned(ref,rows))
 keys={'schema','version','target','compiler_tag','frontend','linker','sdk','recipe','sources','observation','resource','runtime','inputs','resource_argument','link_tail','unresolved','purpose','safety_unresolved'}
 publication=compiler['confinement']['cache']['schema'] in ('OWNED_CACHE_NAMESPACE/3','OWNED_CACHE_NAMESPACE/4')
 if publication:keys.add('cache_contract')
 require(type(v) is dict and set(v)==keys and v['schema']==(('RESOLVED_COMPILER_INPUTS/'+compiler['confinement']['cache']['schema'].rsplit('/',1)[1]) if publication else 'RESOLVED_COMPILER_INPUTS/2'),'RESOLVED_INPUT_SCHEMA')
 if publication:require(v['cache_contract']==compiler['confinement']['cache'],'RESOLVED_CACHE_BINDING')
 require(v['version']==VERSION and v['target']==TARGET,'RESOLVED_VERSION_TARGET')
 for key in ['frontend','linker','sdk']:require(v[key]==compiler[key],'RESOLVED_TOOL_SDK_BINDING')
 require(v['recipe']==recipe,'RESOLVED_RECIPE_BINDING')
 here=Path(__file__).resolve().parent;required=[str(here/n) for n in ['stage_native.py','stage_jobs.py','stage_inputs.py','stage_observation.py','stage_materialize.py','stage_admission.py','stage_operation.py','stage_purpose.py']]
 require(type(v['sources']) is list and [r['path'] for r in v['sources']]==required,'RESOLVED_SOURCE_SET')
 for r in v['sources']:pinned(r,rows)
 o=v['observation'];require(type(o) is dict and set(o)=={'result','receipt','raw','registration','execution'},'OBSERVATION_BINDING_SCHEMA')
 for r in o.values():require(r['size']<=131072,'OBSERVATION_INPUT_BOUND')
 result=parse(pinned(o['result'],rows));receipt=parse(pinned(o['receipt'],rows));pinned(o['raw'],rows);pinned(o['registration'],rows)
 require(result['schema']=='DERIVATIVE_SAVED_OBSERVATION/1' and result['compiler_ready'] is False and result['compiler_authorized'] is False and result['original_workflow']=='FAIL_STOPPED_CONSUMED' and result['query_submitted_this_operation'] is False and result['old_acceptance_produced'] is False,'OBSERVATION_SCOPE')
 require(set(receipt)=={'schema','mode','binding','checks','PASS'} and receipt['schema']=='MATRIX_ASSESSMENT/2' and receipt['PASS'] is True and type(receipt['checks']) is dict and set(receipt['checks'])==SAVED_CHECKS and all(x is True for x in receipt['checks'].values()),'OBSERVATION_REQUIRED_RECEIPT')
 b=receipt['binding'];require(set(b)=={'invocation','registration','assessor','protected_argv_sha256','raw_sha256'} and b['invocation']==result['assessment_invocation'] and b['assessor']['path']==result['source'] and b['registration']==o['registration']['sha256'] and b['raw_sha256']==o['raw']['sha256'],'OBSERVATION_CURRENT_BINDING');pinned(b['assessor'],rows)
 import stage_observation
 provenance=stage_observation.validate(o,result,receipt,rows)
 observation=result['observation'];require(observation['schema']=='INSTALLED_TARGET_OBSERVATION/2' and observation['compiler_ready'] is False and observation['compiler_authorized'] is False,'OBSERVATION_AUTHORITY')
 observed=observation['observed'];sdk=Path(compiler['sdk']['path']).parent
 require(observed['target']['triple']==TARGET and observed['paths']['sdkPath']==str(sdk) and observed['swiftCompilerTag']==v['compiler_tag'] and type(v['compiler_tag']) is str and 0<len(v['compiler_tag'])<=128,'OBSERVATION_TARGET_SDK_TAG')
 resource=directory(v['resource']);runtime=directory(v['runtime'])
 require(type(v['inputs']) is dict and set(v['inputs'])==set(ROLES),'SELECTED_INPUT_SET')
 paths={}
 for role in ROLES:
  paths[role]=selected_file(v['inputs'][role],resource if role=='compatibility_library' else sdk,rows)
 # The original observation is retained unchanged. These explicit selected
 # operands come from the separately pinned plan, never cwd concatenation.
 require(v['resource_argument']==['-resource-dir',str(resource)],'RESOURCE_ARGUMENT_BINDING')
 expected=[paths[k] for k in ['system_library','swift_library','compatibility_library','foundation_library','cryptokit_library']]+['-rpath',str(runtime)]
 require(v['link_tail']==expected==compiler['link_tail'],'RESOLVED_LINK_OPERANDS')
 require(type(v['unresolved']) is list and all(type(x) is str and x for x in v['unresolved']),'RESOLVED_UNCERTAINTY_SCHEMA')
 require(v['purpose']==purpose,'RESOLVED_PURPOSE_BINDING')
 import stage_purpose
 scope=stage_purpose.validate(purpose,v['safety_unresolved'],v['unresolved'])
 publication_sources={}
 if compiler['confinement']['cache']['schema']=='OWNED_CACHE_NAMESPACE/4':
  publication_sources={f['final']:v['inputs'][f['source_role']]['canonical'] for f in v['cache_contract']['families']}
 return {**({'module_source_bindings':publication_sources} if publication_sources else {}),**scope,**({'cache_contract':v['cache_contract'],'sdk':compiler['sdk']} if publication else {}),'resource_argv':v['resource_argument'],'selected_inputs':paths,'observation_valid':True,'input_bytes_usable':True,'native_execution_authority':False,'contract':ref,'saved_provenance':provenance}
