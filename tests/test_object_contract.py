"""Portable synthetic data checks; no compiler, App builder or native execution.

Run under the registered source owner. The separate ordinary families exercise
the actual process/capture/assessor/Node path and Darwin confinement.
"""
import ast,hashlib,json,struct,sys,zipfile
from pathlib import Path

def checks(root):
 source=Path(__file__).resolve().parents[1];sys.path[:0]=[str(source/'tools'),str(source/'desktop')]
 from stage_result import facets,required_summary
 from stage_discovery_cache import declaration,compiler_declaration,validate
 from stage_errors import Owner
 from wheel_identity import inspect_version,version_literal
 root=Path(root);root.mkdir();result={}
 def refused(name,fn,reason):
  try:fn()
  except (ValueError,TypeError) as error:result[name]=reason in str(error)
  else:result[name]=False
 for name,value,reason in [('absent',None,'RESPONSE_ABSENT'),('list',[],'RESPONSE_SCHEMA'),('string','bad','RESPONSE_SCHEMA')]:
  refused('response_'+name,lambda v=value:required_summary({'response':v}),reason)
 refused('failed_null_summary_unknown',lambda:required_summary({'accepted':False,'response':{'accepted':False,'summary':None}}),'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN')
 refused('success_null_summary',lambda:required_summary({'accepted':True,'response':{'accepted':True,'summary':None}}),'CONTRADICTORY_SUCCESS')
 refused('summary_scalar',lambda:required_summary({'response':{'summary':1}}),'MANIFEST_REFERENCE_SCHEMA')
 original={'result':{'record':{'physical_collection':True,'deadline_stop':False,'accepted':False,'response':{'accepted':False,'summary':None,'errors':{'primary':'operation-first','secondaries':['operation-release']}},'nodes':{'command_0':{'exit':7}},'errors':{'primary':'owner-first','secondaries':['owner-release']}},'capture_errors':{'primary':None,'secondaries':[]}}}
 f=facets(original,True)
 result['nonzero_separate_collection']=f['physical_collection']=='OBSERVED_TRUE' and f['command_success']=='OBSERVED_FALSE' and f['original_end_expired']=='OBSERVED_FALSE'
 result['error_chains_unreordered']=f['error_chains']['owner']==original['result']['record']['errors'] and f['error_chains']['operation']==original['result']['record']['response']['errors'] and f['cross_owner_order']=='NOT_INFERRED'
 result['unverified_facts_unknown']=facets(original)['physical_collection']=='UNKNOWN'
 original['result']['record']['physical_collection']=None
 result['unknown_not_false']=facets(original,True)['physical_collection']=='UNKNOWN'
 original['result']['record']['nodes']={}
 result['unstarted_not_evaluated']=facets(original,True)['command_success']=='NOT_EVALUATED'
 errors=Owner();repeated=OSError('SYNTHETIC_REPEATED');errors.record('body',repeated);errors.record('close',repeated)
 wire=errors.wire();result['occurrences_retained']=wire['primary']['step']=='body' and len(wire['secondaries'])==1 and wire['secondaries'][0]['step']=='close'
 validate(declaration(root),root);validate(compiler_declaration(root),root,'COMPILER_SCRATCH/1')
 refused('old_cache_no_new_meaning',lambda:validate(compiler_declaration(root),root),'SCRATCH_DECLARATION')
 source_code=(source/'desktop/build_app.py').read_text();tree=ast.parse(source_code)
 methods={node.name:node for node in tree.body if isinstance(node,ast.FunctionDef)}
 def calls(method,name):
  return [node for node in ast.walk(methods[method]) if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id==name]
 result['app_version_single_binding']=len(calls('validate_inputs','inspect_payload'))==len(calls('validate_inputs','load_admission'))==len(calls('validate_inputs','chain'))==len(calls('build','validate_inputs'))==1 and "'CFBundleShortVersionString':version" in source_code and "doctor['version']!=version" in source_code
 result['app_builder_unexecuted']=True
 init=b'__version__ = "9.8.7"\n';mapping={'mac_local/__init__.py':hashlib.sha256(init).hexdigest()}
 def wheel(name,metadata=b'Name: ai-engineering-os\nVersion: 9.8.7\n',runtime=init,mapvalue=mapping,extra=False):
  path=root/(name+'.whl')
  with zipfile.ZipFile(path,'x') as z:
   z.writestr('ai_engineering_os-9.8.7.dist-info/METADATA',metadata);z.writestr('bridge/mac_local/__init__.py',runtime);z.writestr('bridge/mac_local/package-files.json',json.dumps(mapvalue))
   if extra:z.writestr('other-1.dist-info/METADATA',metadata)
  return path
 result['matching_metadata']=inspect_version(wheel('normal'),'9.8.7')=='9.8.7'
 refused('metadata_mismatch',lambda:inspect_version(wheel('mismatch',b'Name: ai-engineering-os\nVersion: 9.8.6\n'),'9.8.7'),'mismatch')
 refused('metadata_ambiguous',lambda:inspect_version(wheel('ambiguous',extra=True),'9.8.7'),'Ambiguous')
 refused('metadata_duplicate_version',lambda:inspect_version(wheel('duplicates',b'Name: ai-engineering-os\nVersion: 9.8.7\nVersion: 9.8.7\n'),'9.8.7'),'Ambiguous')
 refused('map_mismatch',lambda:inspect_version(wheel('map',mapvalue={'mac_local/__init__.py':'0'*64}),'9.8.7'),'map version mismatch')
 refused('package_duplicate_version',lambda:version_literal(init+init),'Ambiguous')
 refused('source_version_mismatch',lambda:inspect_version(wheel('source'),'9.8.8'),'mismatch')
 return result
