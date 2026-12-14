"""Finite synthetic runtime2 public-input and post-collection controls."""
import json,os
from pathlib import Path
INPUT={
 'unknown_root':'RUNTIME_ROOT_ID','duplicate_root':'RUNTIME_MANIFEST_SCHEMA',
 'duplicate_node':'RUNTIME_NODE_ID','duplicate_path':'RUNTIME_FILE_PATH',
 'missing_entry':'RUNTIME_CONTENT_ORDER','unknown_version':'RUNTIME_MANIFEST_VERSION',
 'encoding':'RUNTIME_HASH_ENCODING','escape':'MEMBER_PATH',
 'over_cap':'RUNTIME_EVIDENCE_BOUND','descriptor_bound':'RUNTIME_DESCRIPTOR_BOUND'}
OBJECTS={'extra_member':'RUNTIME_DIRECTORY_SET','missing_file':'RUNTIME_DIRECTORY_SET','symlink':'ALIAS_REFUSED','hardlink':'RUNTIME_FILE_OBJECT','mode':'RUNTIME_FILE_OBJECT','root_swap':'RUNTIME_ROOT_OBJECT','content':'PIN_BYTES'}
CASES={'integrated_runtime_'+n:(False,1,0,r) for n,r in {**INPUT,**OBJECTS}.items()}
CASES.update({'integrated_saved_descriptor':(False,0,3,'PIN_BYTES'),'integrated_saved_runtime_root':(False,0,3,'MATERIALIZATION_OBJECT_CHANGED'),'integrated_saved_runtime_extra':(False,0,3,'MATERIALIZATION_DIRECTORY_SET')})
FAMILIES={'runtime_input_ids':['integrated_runtime_'+n for n in list(INPUT)[:6]],'runtime_input_bytes':['integrated_runtime_'+n for n in list(INPUT)[6:]],'runtime_objects':['integrated_runtime_'+n for n in OBJECTS],'runtime_saved':['integrated_saved_descriptor','integrated_saved_runtime_root','integrated_saved_runtime_extra']}
def mutate_input(plan,mode,root,write,ref):
 key=mode.removeprefix('integrated_runtime_');p=root/'runtime-manifest.json';m=json.loads(p.read_bytes());rp=root/'runtime-input/python/bin/python3.12'
 if key=='unknown_root':m['files'][0][1]=1
 elif key=='duplicate_root':m['roots'].append('runtime')
 elif key=='duplicate_node':
  m['files'].append([0,0,'python/second',1,m['files'][0][4],420])
 elif key=='duplicate_path':m['files'].append([1,*m['files'][0][1:]])
 elif key=='missing_entry':m['files'][0][2]='python/not-interpreter'
 elif key=='unknown_version':m['schema']='EXISTING_RUNTIME_CONTENTS/99'
 elif key=='encoding':m['files'][0][4]='!'*44
 elif key=='escape':m['files'][0][2]='../outside'
 elif key=='over_cap':m['padding']='x'*131072
 elif key=='extra_member':rp.with_name('extra').write_bytes(b'SYNTHETIC_EXTRA')
 elif key=='missing_file':rp.rename(rp.parents[3]/'retained-input')
 elif key=='symlink':
  saved=rp.parents[3]/'retained-input';rp.rename(saved);rp.symlink_to(saved)
 elif key=='hardlink':os.link(rp,rp.parents[3]/'retained-input')
 elif key=='mode':rp.chmod(0o644)
 elif key=='root_swap':
  r=Path(plan['runtime']['root']);r.rename(r.with_name('retained-runtime'));r.mkdir()
 elif key=='content':rp.write_bytes(b'X'+rp.read_bytes()[1:])
 if key in INPUT and key!='descriptor_bound':
  plan['runtime']['manifest']=write(p,m)
  review=json.loads((root/'runtime-review.json').read_bytes());review['manifest']=plan['runtime']['manifest'];plan['runtime']['review']=write(root/'runtime-review.json',review)
def after(c):
 entry=Path(c['output'])/'entry';mode=c['mode']
 if mode=='integrated_saved_descriptor':
  p=entry/'runtime.prestart';b=p.read_bytes();p.write_bytes(b.replace(b'anchor\t',b'ANCHOR\t',1))
 elif mode=='integrated_saved_runtime_root':
  p=entry.parent/'runtime';p.rename(p.with_name('retained-runtime'));p.mkdir(mode=0o700)
 elif mode=='integrated_saved_runtime_extra':
  (entry.parent/'runtime/extra').write_bytes(b'SYNTHETIC_EXTRA')

FAMILIES['runtime_input_bytes_correction']=['integrated_runtime_escape','integrated_runtime_over_cap','integrated_runtime_descriptor_bound']
