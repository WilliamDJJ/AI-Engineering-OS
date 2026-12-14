"""Exact reviewed single-process compiler plan; unresolved graphs fail closed."""
import os,stat
from pathlib import Path
from stage_io import require,pinned,parse,absolute_real,sha

def admit(spec,recipe,rows):
 s=spec['stage'];p=absolute_real(s['admission']);st=p.stat(follow_symlinks=False)
 require(st.st_size<=65536,'ADMISSION_BOUND')
 plan=parse(pinned({'path':str(p),'size':st.st_size,'sha256':s['admission_sha256']},rows))
 staged=plan.get('schema')=='NATIVE_STAGE_ADMISSION/3'
 require(staged,'STAGED_CONFINEMENT_REQUIRED')
 require(plan.get('purpose')==spec.get('stage_purpose'),'STAGE_PURPOSE_BINDING')
 require(staged==(spec.get('compiler_route','single')=='staged'),'COMPILER_ROUTE_BINDING')
 require(set(plan)==({'schema','invocation','archive','wheel','recipe','output','compiler','execution_profile','materialization_bounds','purpose'} if staged else {'schema','invocation','archive','wheel','recipe','output','compiler','evidence'}),'ADMISSION_SCHEMA')
 require(plan['schema'] in ['NATIVE_STAGE_ADMISSION/1','NATIVE_STAGE_ADMISSION/3'] and plan['invocation']==spec['invocation'],'ADMISSION_IDENTITY')
 require(plan['recipe']['path']==str(recipe),'RECIPE_PATH');pinned(plan['recipe'],rows)
 import stage_native
 require(plan['archive']['sha256']==stage_native.ARCHIVE and plan['archive']['path']==s['archive'],'ARCHIVE_BINDING')
 require(plan['wheel']['path']==s['wheel'] and plan['wheel']['sha256']==s['wheel_sha256'],'WHEEL_BINDING')
 from stage_materialize import limits
 limits(plan['materialization_bounds'])
 for name in ['archive','wheel']:
  ref=plan[name];require(set(ref)=={'path','size','sha256'} and type(ref['size']) is int and 0<ref['size']<=plan['materialization_bounds'][name+'_bytes'],'MATERIALIZATION_INPUT_BOUND');absolute_real(ref['path'])
 out=absolute_real(s['output']);require(not out.exists() and not out.is_symlink(),'OUTPUT_NOT_ABSENT')
 require(str(out)==plan['output']['path'],'OUTPUT_BINDING');parent=out.parent.stat()
 require({'dev':parent.st_dev,'ino':parent.st_ino,'uid':parent.st_uid}==plan['output']['parent_object'] and parent.st_uid==os.getuid(),'OUTPUT_PARENT_OBJECT')
 if staged:
  import stage_jobs
  require(spec['argv']==spec['expected_argv']==stage_native.compiler_argv(out),'PROTECTED_COMPILER_ARGV')
  return stage_jobs.admit(plan,spec,rows)
 require(spec.get('execution_profile','source')=='source','LEGACY_SOURCE_PROFILE_ONLY')
 c=plan['compiler'];require(set(c)=={'argv','images','graph','max_exec_events'},'COMPILER_SCHEMA')
 require(c['argv']==spec['argv']==spec['expected_argv']==stage_native.compiler_argv(out),'PROTECTED_COMPILER_ARGV')
 require(c['graph']=={'processes':1,'descendants':0},'UNSUPPORTED_COMPILER_GRAPH')
 require(type(c['max_exec_events']) is int and 1<=c['max_exec_events']<=3 and 1<=len(c['images'])<=3,'COMPILER_IMAGE_BOUND')
 for image in c['images']:pinned(image,rows)
 require(c['argv'][0] in [r['path'] for r in c['images']],'INITIAL_IMAGE_BINDING')
 evidence=parse(pinned(plan['evidence'],rows))
 require(set(evidence)=={'schema','kind','argv','images','graph','file_scope','complete','unresolved'},'GRAPH_EVIDENCE_SCHEMA')
 require(evidence['schema']=='COMPILER_GRAPH_EVIDENCE/1' and evidence['kind']=='reviewed_compiler' and evidence['complete'] is True and evidence['unresolved']==[],'COMPILER_GRAPH_NOT_ADMITTED')
 require(evidence['argv']==c['argv'] and evidence['images']==c['images'] and evidence['graph']==c['graph'],'GRAPH_EVIDENCE_BINDING')
 require(evidence['file_scope']=={'output_root':str(out),'external_writes':False},'FILE_SCOPE_UNRESOLVED')
 return {'graph':c['graph'],'images':[r['path'] for r in c['images']],'max_exec_events':c['max_exec_events']}
