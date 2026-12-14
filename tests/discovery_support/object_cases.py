"""Synthetic object observations; emitted bytes are never a native tool proof."""
import json,os,struct
from pathlib import Path
import stage_object as O
import stage_discovery_cache as S
from stage_io import sha
CASES={n:(True,0,1,None) for n in ('object_normal','object_internal_rename','object_deny_incoming','object_deny_outgoing','object_deny_hardlink','object_deny_symlink','object_deny_chmod','object_deny_root_rename','object_deny_exec')}
CASES.update({n:(False,1,0,r) for n,r in [('object_source_pin','PIN_BYTES'),('object_wrong_argv','OBJECT_ARGV'),('object_wrong_schema','OBJECT_INPUT_BINDING'),('object_wrong_root','SCRATCH_DECLARATION'),('object_wrong_sdk','OBJECT_SDK_OBJECT'),('object_wrong_role','OBJECT_INPUT_SCHEMA')]})
CASES.update({n:(False,1,1,r) for n,r in [('object_nonzero','COMPILER_EXIT_NONZERO'),('object_empty','STAGED_FILE_OBJECT'),('object_wrong_type','OBJECT_MACHO_TARGET_TYPE'),('object_bad_commands','OBJECT_LOAD_COMMAND_BOUND'),('object_stderr_error','OBJECT_DIAGNOSTIC_ERRORS'),('object_oversize_stream','OUTPUT_BOUND'),('object_cache65','SCRATCH_OBJECT_BOUND'),('object_cache_mode','SCRATCH_DIRECTORY')]})
CASES.update({n:(False,0,1,r) for n,r in [('object_after_cache','SCRATCH_POST_COLLECTION_MUTATION'),('object_after_root','SCRATCH_REOPENED_IDENTITY'),('object_after_output','OBJECT_PRODUCT_REPLACED'),('object_response_null','RESPONSE_ABSENT'),('object_response_list','RESPONSE_SCHEMA'),('object_summary_null','CONTRADICTORY_SUCCESS'),('object_old_receipt','OBJECT_REQUIRED_RECEIPT'),('object_reference_hash','PIN_BYTES')]})
CASES.update({n:(False,1,1,r) for n,r in [('object_receipt_invalid','STAGED_JOB_RECEIPT_FIELDS'),('object_collection_unknown','STAGED_JOB_RECEIPT_FIELDS'),('object_close_error','INJECTED_OBJECT_CACHE_CLOSE_UNKNOWN')]})
CASES.update({n:(False,0,1,r) for n,r in [('object_reference_missing','CAPTURE_REFERENCE_SCOPE'),('object_reference_stale','CAPTURE_INDEX_REPLACED')]})
FAMILIES={
 'object_final_results':['object_nonzero','object_oversize_stream','object_receipt_invalid','object_collection_unknown','object_close_error'],
 'object_references':['object_reference_hash','object_reference_missing','object_reference_stale'],
 'object_normal':['object_normal'],
 'object_policy':['object_internal_rename','object_deny_incoming','object_deny_outgoing','object_deny_hardlink','object_deny_symlink','object_deny_chmod','object_deny_root_rename','object_deny_exec'],
 'object_input':['object_source_pin','object_wrong_argv','object_wrong_schema','object_wrong_root','object_wrong_sdk','object_wrong_role'],
 'object_results':['object_nonzero','object_empty','object_wrong_type','object_bad_commands','object_stderr_error','object_oversize_stream','object_cache65','object_cache_mode'],
 'object_saved_correction':['object_after_root','object_after_output','object_summary_null','object_old_receipt'],
 'object_saved':['object_after_cache','object_after_root','object_after_output','object_summary_null','object_old_receipt'],
}

def configure(plan,mode,root,python):
 if mode not in CASES:return
 root=Path(root);entry=Path(plan['output'])/'entry';cache=entry/'module-cache'
 for key in ('output_roots','observation'):plan.pop(key)
 plan.update(schema=O.SCHEMA,purpose=O.PURPOSE,limits=O.LIMITS,scratch=S.compiler_declaration(entry),resource_directory=None)
 plan['common']['scratch']=plan['scratch']
 # One valid bounded MH_OBJECT header + LC_SEGMENT_64. Structural synthetic
 # bytes are disclosed and cannot attest installed compiler or ABI semantics.
 data=struct.pack('<8I',0xfeedfacf,0x0100000c,0,1,1,72,0,0)+struct.pack('<2I',0x19,72)+b'\0'*64
 if mode=='object_wrong_type':data=struct.pack('<8I',0xfeedfacf,0x0100000c,0,2,1,72,0,0)+data[32:]
 if mode=='object_bad_commands':data=data[:32]
 if mode=='object_empty':data=b''
 script='#!'+python+' -B\nimport os,sys\nfrom pathlib import Path\nr=Path('+repr(str(cache))+')\n'
 script+='assert os.umask(0o077)==0o077,"CHILD_UMASK_NOT_APPLIED"\n'
 script+='os.mkdir(r/"default-directory")\nassert (r/"default-directory").stat().st_mode&0o777==0o700\n'
 script+='(r/"a.tmp").write_bytes(b"opaque synthetic scratch")\n'
 outside=root/'bin/outside'
 actions={
  'object_deny_incoming':'os.rename('+repr(str(outside))+',r/"incoming")',
  'object_deny_outgoing':'os.rename(r/"a.tmp",'+repr(str(root/'outside-write'))+')',
  'object_deny_hardlink':'os.link(r/"a.tmp",r/"linked")',
  'object_deny_symlink':'os.symlink("a.tmp",r/"alias")',
  'object_deny_chmod':'os.chmod(r/"a.tmp",0o777)',
  'object_deny_root_rename':'os.rename(r,r.with_name("moved"))',
  'object_deny_exec':'__import__("mmap").mmap(os.open(r/"a.tmp",os.O_RDONLY),0,prot=__import__("mmap").PROT_READ|__import__("mmap").PROT_EXEC)',
 }
 if mode in actions:script+='try:\n '+actions[mode]+'\nexcept OSError as e:\n assert e.errno in (1,13),repr(e)\n sys.stderr.write("INERT_DENIED:'+mode+'\\n")\nelse:raise RuntimeError("UNEXPECTED_PERMISSION")\n'
 else:script+='os.rename(r/"a.tmp",r/"default-directory/final")\n'
 if mode=='object_cache65':script+='\nfor i in range(63): (r/("extra"+str(i))).write_bytes(b"x")\n'
 # Explicit mode0700 is not a cure for a child's explicit less-private mkdir.
 # With umask077 this requested0750 still becomes0700, so the old failure is
 # reproduced separately by saved evidence, not by weakening the new mask.
 if mode=='object_cache_mode':script+='os.mkdir(r/"bad",0o000)\n'
 if mode=='object_stderr_error':script+='sys.stderr.write("synthetic: error: deliberate refusal\\n")\n'
 if mode=='object_oversize_stream':script+='sys.stdout.buffer.write(b"x"*262145)\nsys.stdout.buffer.flush()\n'
 script+='Path(sys.argv[sys.argv.index("-o")+1]).write_bytes('+repr(data)+')\n'
 if mode=='object_nonzero':script+='sys.stderr.write("SYNTHETIC_COMPILER_NONZERO\\n")\nsys.exit(7)\n'
 image=Path(plan['frontend']['path']);image.write_bytes(script.encode());image.chmod(0o755)
 plan['frontend']={'path':str(image),'size':image.stat().st_size,'sha256':sha(image.read_bytes())};plan['argv']=O.argv(plan)
 if mode=='object_source_pin':plan['source'][0]['sha256']='0'*64
 if mode=='object_wrong_argv':plan['argv'][plan['argv'].index('-target')+1]='wrong-target'
 if mode=='object_wrong_schema':plan['schema']='DEPENDENCY_DISCOVERY_INPUT/2'
 if mode=='object_wrong_root':plan['scratch']['root']=str(entry/'wrong-cache')
 if mode=='object_wrong_sdk':plan['sdk']['object']['ino']+=1
 if mode=='object_wrong_role':plan['roles']=['native_object','link']

def after(value,c):
 mode=c['mode'];entry=Path(c['output'])/'entry'
 if mode=='object_after_cache':(entry/'module-cache/default-directory/final').write_bytes(b'changed')
 if mode=='object_after_root':
  root=entry/'module-cache';root.rename(entry/'retained-cache');root.mkdir(mode=0o700)
 if mode=='object_after_output':
  p=entry/'native_object.o';data=p.read_bytes();p.rename(entry/'retained-object');p.write_bytes(data)
 o=value['result']['record']
 if mode=='object_response_null':o['response']=None
 if mode=='object_response_list':o['response']=[]
 if False:pass
 if False:pass

# Version2 fixtures retain the exact production admission and assessor.
from working_cases import CASES as WORKING_CASES,FAMILIES as WORKING_FAMILIES
CASES.update(WORKING_CASES);FAMILIES.update(WORKING_FAMILIES)
from cohort_cases import CASES as COHORT_CASES,FAMILIES as COHORT_FAMILIES
CASES.update(COHORT_CASES);FAMILIES.update(COHORT_FAMILIES)
_legacy_configure=configure
_legacy_after=after

def capture_schema(mode):
 """Return the registered outer schema independently of a malformed input plan."""
 if mode in WORKING_CASES or mode in COHORT_CASES:
  return O.SCHEMA_V2
 if mode in CASES:
  return O.SCHEMA
 raise ValueError('Unknown object fixture mode')

def configure(plan,mode,root,python):
 if mode.startswith('object_cohort_'):
  from cohort_cases import configure as cohort_configure
  return cohort_configure(plan,mode,root,python,_legacy_configure)
 if mode.startswith('object_v2_'):
  from working_cases import configure as working_configure
  return working_configure(plan,mode,root,python,_legacy_configure)
 return _legacy_configure(plan,mode,root,python)

def after(value,c):
 if c['mode'].startswith('object_v2_'):
  return _legacy_after(value,{**c,'mode':c['mode'].replace('object_v2_','object_',1)})
 return _legacy_after(value,c)
