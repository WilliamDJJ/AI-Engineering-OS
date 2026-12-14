"""Finite /2 working-set fixtures. All emitted files are synthetic inert data.

Real nonsparse bytes are written for aggregate bounds. A numeric checkpoint
may pass while the independent serialized-manifest limit refuses publication.
"""
from pathlib import Path
import stage_object as O
import stage_discovery_cache as S
from stage_io import sha
P='object_v2_'
CASES={P+n:(True,0,1,None) for n in ('normal','bytes160','file16','depth4','component128')}
CASES.update({P+n:(False,1,1,r) for n,r in [('count192','OBJECT_MANIFEST_BOUND'),('count193','SCRATCH_OBJECT_BOUND'),('bytes_over','SCRATCH_BYTE_BOUND'),('file_over','COMPILER_EXIT_NONZERO'),('depth5','COMPILER_EXIT_NONZERO'),('component129','COMPILER_EXIT_NONZERO'),('nonzero','COMPILER_EXIT_NONZERO'),('receipt_invalid','STAGED_JOB_RECEIPT_FIELDS'),('collection_unknown','STAGED_JOB_RECEIPT_FIELDS'),('close_error','INJECTED_OBJECT_CACHE_CLOSE_UNKNOWN')]})
CASES.update({P+n:(False,1,0,r) for n,r in [('version','OBJECT_PACKAGE_PROFILE'),('digest','OBJECT_INPUT_COHORT_BINDING'),('common','OBJECT_SCRATCH_BINDING'),('limit_bool','SCRATCH_DECLARATION'),('limit_extra','SCRATCH_DECLARATION'),('mixed','OBJECT_SCRATCH_BINDING'),('purpose','OBJECT_INPUT_BINDING'),('target','OBJECT_INPUT_BINDING'),('profile','SCRATCH_DECLARATION'),('source_pin','PIN_BYTES')]})
CASES.update({P+n:(False,0,1,r) for n,r in [('after_cache','SCRATCH_POST_COLLECTION_MUTATION'),('after_root','SCRATCH_REOPENED_IDENTITY'),('summary_null','CONTRADICTORY_SUCCESS'),('old_receipt','OBJECT_REQUIRED_RECEIPT'),('reference_hash','PIN_BYTES'),('reference_missing','CAPTURE_REFERENCE_SCOPE'),('reference_stale','CAPTURE_INDEX_REPLACED')]})
CASES.update({P+n:(True,0,1,None) for n in ('deny_incoming','deny_outgoing','deny_hardlink','deny_symlink')})
FAMILIES={
 'working_manifest':['object_v2_count192'],
 'working_references':[P+n for n in ('reference_hash','reference_missing','reference_stale')],
 'working_shared':['normal','expired','blocked_output','required_close_block'],
 'working_normals':[P+'normal','object_normal'],
 'working_limits':[P+n for n in ('count192','count193','bytes160','bytes_over','file16','file_over','depth4','depth5','component128','component129')],
 'working_contracts':[P+n for n in ('version','digest','common','limit_bool','limit_extra','mixed','purpose','target','profile','source_pin')],
 'working_lifetime':[P+n for n in ('deny_incoming','deny_outgoing','deny_hardlink','deny_symlink','after_cache','after_root')],
 'working_results':[P+n for n in ('nonzero','receipt_invalid','collection_unknown','close_error','summary_null','old_receipt')],
}

def configure(plan,mode,root,python,legacy):
 name=mode[len(P):]
 inherited={'nonzero','deny_incoming','deny_outgoing','deny_hardlink','deny_symlink'}
 legacy(plan,'object_'+name if name in inherited else 'object_normal',root,python)
 image=Path(plan['frontend']['path']);script=image.read_text()
 if name in ('normal','count192','count193'):
  count={'normal':70,'count192':189,'count193':190}[name]
  script+='\nfor i in range('+str(count)+'): (r/("working"+str(i))).write_bytes(b"synthetic working data")\n'
 if name in ('bytes160','bytes_over','file16','file_over'):
  count=10 if name in ('bytes160','bytes_over') else 1
  script+='(r/"default-directory/final").write_bytes(b"")\nblock=b"x"*65536\n'
  script+='for i in range('+str(count)+'):\n with (r/("payload"+str(i))).open("xb") as f:\n  for j in range(256): f.write(block)\n'
  if name=='bytes_over':script+='(r/"plus-one").write_bytes(b"x")\n'
  if name=='file_over':script+='with (r/"payload0").open("ab") as f:f.write(b"x")\n'
 if name in ('depth4','depth5'):
  path='a/b/c' if name=='depth4' else 'a/b/c/d'
  script+='(r/'+repr(path)+').mkdir(parents=True)\n(r/'+repr(path+'/leaf')+').write_bytes(b"x")\n'
 if name in ('component128','component129'):
  script+='(r/'+repr('x'*(128 if name=='component128' else 129))+').write_bytes(b"x")\n'
 image.write_text(script)
 plan.update(schema=O.SCHEMA_V2,package_version=O.PACKAGE_VERSION)
 plan['frontend']={'path':str(image),'size':image.stat().st_size,'sha256':sha(image.read_bytes())}
 plan['argv']=O.argv(plan)
 plan['scratch']=S.compiler_declaration(Path(plan['output'])/'entry',plan)
 plan['common']['scratch']=plan['scratch']
 if name=='version':plan['package_version']='0.0.0'
 if name=='digest':plan['scratch']['input_binding_sha256']='0'*64
 if name=='common':plan['common']['scratch']={**plan['scratch'],'input_binding_sha256':'0'*64}
 if name=='limit_bool':plan['scratch']['limits']['objects']=True
 if name=='limit_extra':plan['scratch']['limits']['extra']=1
 if name=='mixed':plan['scratch']['schema']='COMPILER_SCRATCH/1'
 if name=='purpose':plan['purpose']='dependency-discovery'
 if name=='target':plan['target']='wrong-target'
 if name=='profile':plan['scratch']['profile_id']='unselected'
 if name=='source_pin':plan['source'][0]['sha256']='0'*64
