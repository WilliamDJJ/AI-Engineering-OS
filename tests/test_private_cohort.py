"""Finite admission-data checks; no frontend, cache traversal or native credit.

The ordinary cohort_normals/cohort_bindings families separately exercise the
real public producer, fixed assessor and complete required Node gate.
"""
import copy
import stage_object as O
import stage_discovery as D
import stage_discovery_cache as S

def checks(plans,rows):
 result={}
 result['two_distinct_reviewed_renderings']=len(plans)==2 and plans[0]['sources']['native']['sha256']!=plans[1]['sources']['native']['sha256']
 result['compatibility_closed_keys']=set(O.NATIVE_COMPATIBILITY)=={'frontend','sdk_settings','template','main'}
 result['private_rendering_in_projection']=all(O.input_projection(p)['sources']==p['sources'] for p in plans)
 def refusal(name,fn,reason):
  try:fn()
  except ValueError as error:result[name]=str(error)==reason
  else:result[name]=False
 for i,source in enumerate(plans):
  p=copy.deepcopy(source)
  result['template_relation_'+str(i)]=D.source_inputs(p['sources'],rows)=={k:p['sources'][k] for k in ('template','native','main')}
  result['source_profile_'+str(i)]=O.validate_profile(p)==2
  # These are data-only compatibility operands, not opened native images.
  p['profile']='native15';p['frontend']['sha256']=O.NATIVE_COMPATIBILITY['frontend'];p['sdk']['settings']['sha256']=O.NATIVE_COMPATIBILITY['sdk_settings']
  p['scratch']=S.compiler_declaration(__import__('pathlib').Path(p['output'])/'entry',p);p['common']['scratch']=p['scratch']
  result['native_compatibility_data_only_'+str(i)]=O.validate_profile(p)==2
  bad=copy.deepcopy(p);bad['sources']['native']['sha256']='0'*64
  refusal('private_pin_in_input_digest_'+str(i),lambda:O.validate_profile(bad),'OBJECT_INPUT_COHORT_BINDING')
  refusal('private_pin_still_read_'+str(i),lambda:D.source_inputs(bad['sources'],rows),'PIN_BYTES')
  for k in ('frontend','sdk_settings','template','main'):
   bad=copy.deepcopy(p);r=bad['frontend'] if k=='frontend' else bad['sdk']['settings'] if k=='sdk_settings' else bad['sources'][k]
   r['sha256']='0'*64;bad['scratch']=S.compiler_declaration(__import__('pathlib').Path(bad['output'])/'entry',bad);bad['common']['scratch']=bad['scratch']
   refusal('closed_compatibility_'+str(i)+'_'+k,lambda:O.validate_profile(bad),'OBJECT_NATIVE_COHORT')
 return result
