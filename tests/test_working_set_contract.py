"""Finite portable controls for the selected /2 profile, not full-entry counts.

The ordinary working_* families exercise process ownership and the full gate.
This module never scans retained native caches or executes a compiler.
"""
import copy,hashlib,json,sys
from pathlib import Path

def checks(root,plan):
 sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
 import stage_object as O,stage_discovery_cache as S,stage_capture as C
 from stage_result import facets,required_summary
 from stage_io import parse
 result={};root=Path(root);root.mkdir()
 def refusal(name,fn,reason):
  try:fn()
  except (ValueError,TypeError,KeyError) as error:result[name]=reason in str(error)
  else:result[name]=False
 entry=Path(plan['output'])/'entry'
 result['profile_v2']=O.validate_profile(plan)==2
 expected={'purpose','schema','package_version','profile','target','sources','frontend','sdk','resource_directory','output','parent_object','argv','source','common'}
 projection=O.input_projection(plan)
 result['exact_projection_keys']=set(projection)==expected and set(projection['common'])=={'wrapper','interpreter','read_roots','cwd','file_limit'}
 result['canonical_encoding']=O.input_binding(plan)==hashlib.sha256(json.dumps(projection,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()
 other=copy.deepcopy(plan);other['scratch']['input_binding_sha256']='0'*64
 result['projection_no_self_reference']=O.input_binding(other)==O.input_binding(plan)
 for key in sorted(expected-{'common'}):
  other=copy.deepcopy(plan);other[key]={'synthetic_changed':key}
  result['projection_changes_'+key]=O.input_binding(other)!=O.input_binding(plan)
 for key in projection['common']:
  other=copy.deepcopy(plan);other['common'][key]={'synthetic_changed':key}
  result['projection_changes_common_'+key]=O.input_binding(other)!=O.input_binding(plan)
 for name,value in [('bool',True),('float',192.0),('nan',float('nan')),('inf',float('inf')),('string','192'),('null',None),('lower',191),('higher',193)]:
  d=copy.deepcopy(plan['scratch']);d['limits']['objects']=value
  refusal('limit_'+name,lambda d=d:S.validate(d,entry,'COMPILER_SCRATCH/2'),'SCRATCH_DECLARATION')
 for name in ('missing','extra'):
  d=copy.deepcopy(plan['scratch'])
  if name=='missing':d['limits'].pop('depth')
  else:d['limits']['override']=1
  refusal('limit_'+name,lambda d=d:S.validate(d,entry,'COMPILER_SCRATCH/2'),'SCRATCH_DECLARATION')
 for name in ('SCANNER_SCRATCH/1','COMPILER_SCRATCH/1'):
  d=S.declaration(entry) if name.startswith('SCANNER') else S.compiler_declaration(entry)
  result['unchanged_'+name]=S.validate(d,entry,name)==S.LIMITS and d['limits']=={'objects':64,'depth':4,'aggregate_bytes':16777216,'file_bytes':16777216,'component_bytes':128}
  d['limits']=dict(S.COMPILER_V2_LIMITS)
  refusal('legacy_widening_'+name,lambda d=d,name=name:S.validate(d,entry,name),'SCRATCH_DECLARATION')
 refusal('unknown_schema',lambda:S.validate(plan['scratch'],entry,'COMPILER_SCRATCH/3'),'SCRATCH_CONTRACT')
 for v in (1,2):
  result['capture_version_'+str(v)]=C.contract({'purpose':O.PURPOSE,'input_schema':'OBJECT_COMPILATION_INPUT/'+str(v)})==('OBJECT_COMPILATION_INPUT/'+str(v),'OBJECT_PUBLIC_CAPTURE/'+str(v))
 refusal('capture_cross_purpose',lambda:C.contract({'purpose':O.PURPOSE,'input_schema':'DEPENDENCY_DISCOVERY_INPUT/2'}),'CAPTURE_PURPOSE_CORRELATION')
 refusal('capture_unknown_version',lambda:C.contract({'purpose':O.PURPOSE,'input_schema':'OBJECT_COMPILATION_INPUT/3'}),'CAPTURE_PURPOSE_CORRELATION')
 native=copy.deepcopy(plan);native['profile']='native15';native['frontend']['sha256']=O.NATIVE_COMPATIBILITY['frontend'];native['sdk']['settings']['sha256']=O.NATIVE_COMPATIBILITY['sdk_settings']
 for k in ('template','main'):native['sources'][k]['sha256']=O.NATIVE_COMPATIBILITY[k]
 native['scratch']=S.compiler_declaration(entry,native);native['common']['scratch']=native['scratch']
 result['native_closed_static_projection_only']=O.validate_profile(native)==2
 for key in O.NATIVE_COMPATIBILITY:
  bad=copy.deepcopy(native)
  ref=bad['frontend'] if key=='frontend' else bad['sdk']['settings'] if key=='sdk_settings' else bad['sources'][key]
  ref['sha256']='0'*64;bad['scratch']=S.compiler_declaration(entry,bad);bad['common']['scratch']=bad['scratch']
  refusal('native_cohort_'+key,lambda bad=bad:O.validate_profile(bad),'OBJECT_NATIVE_COHORT')
 for key in ('target','resource_directory'):
  bad=copy.deepcopy(native);bad[key]='SYNTHETIC_UNSELECTED';bad['scratch']=S.compiler_declaration(entry,bad);bad['common']['scratch']=bad['scratch']
  refusal('native_'+key,lambda bad=bad:O.validate_profile(bad),'OBJECT_NATIVE_COHORT')
 size=len(O.manifest_bytes({'padding':''},2));value={'padding':'x'*(131072-size)}
 result['manifest_exact131072']=len(O.manifest_bytes(value,2))==131072 and json.loads(O.manifest_bytes(value,2))==value
 value['padding']+='x';refusal('manifest131073',lambda:O.manifest_bytes(value,2),'OBJECT_MANIFEST_BOUND')
 refusal('manifest_version_bool',lambda:O.manifest_bytes({},True),'OBJECT_MANIFEST_VERSION')
 for raw,label in [(b'{"x":NaN}','nonfinite'),(b'{"x":1,"x":2}','duplicate'),(b'{"x":','truncated')]:
  refusal('raw_'+label,lambda raw=raw:parse(raw),'NONFINITE_JSON' if label=='nonfinite' else 'DUPLICATE_KEY' if label=='duplicate' else 'Expecting')
 base={'accepted':False,'physical_collection':True,'deadline_stop':False,'response':{'accepted':False,'summary':None,'errors':{'primary':'first','secondaries':['close']}},'nodes':{'operation':{'exit':1,'physical_collection':True},'command_0':{'exit':0,'physical_collection':True}}}
 variants=[('postcommand',base,True,'OPERATION_FAILED_AFTER_COMMAND_SUCCESS_MANIFEST_NOT_PRODUCED')]
 def variant(name,edit,expected,authenticated=True):
  v=copy.deepcopy(base);edit(v);variants.append((name,v,authenticated,expected))
 variant('nonzero',lambda v:v['nodes']['command_0'].update(exit=7),'COMMAND_FAILED_MANIFEST_NOT_PRODUCED')
 variant('precommand',lambda v:v['nodes'].pop('command_0'),'PRECOMMAND_FAILURE_MANIFEST_NOT_PRODUCED')
 variant('expired',lambda v:v.update(deadline_stop=True),'ORIGINAL_END_EXPIRED_MANIFEST_NOT_PRODUCED')
 variant('unknown_collection',lambda v:v.update(physical_collection=None),'MANIFEST_NOT_PRODUCED_COLLECTION_UNKNOWN')
 variant('unknown_exit',lambda v:v['nodes']['command_0'].update(exit=None),'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN')
 variant('boolean_exit',lambda v:v['nodes']['command_0'].update(exit=False),'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN')
 variant('contradictory',lambda v:v.update(accepted=True),'CONTRADICTORY_SUCCESS')
 variant('unauthenticated',lambda v:None,'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN',False)
 for name,owner,authenticated,expected in variants:
  refusal('summary_'+name,lambda owner=owner,authenticated=authenticated:required_summary(owner,authenticated),expected)
  f=facets({'result':{'record':owner}},authenticated)
  result['shared_diagnosis_'+name]=f['diagnosis']==expected and f['acceptance_authority'] is False and f['error_chains']['operation']==owner['response']['errors']
 return result
