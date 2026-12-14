"""Synthetic three-job inputs. Neither emitted object nor runtime is executed."""
import json,os,struct,zipfile
from pathlib import Path
import stage_object as O
import stage_integrated as I
import stage_runtime_format as F
import stage_discovery_cache as S
from stage_io import sha
CASES={'integrated_normal':(True,0,3,None),'integrated_link_readonly':(True,0,3,None)}
CASES.update({n:(False,1,0,r) for n,r in [('integrated_runtime_digest','PIN_BYTES'),('integrated_runtime_provenance','RUNTIME_REVIEW_BINDING'),('integrated_source','PIN_BYTES'),('integrated_argv','INTEGRATED_JOBS_BINDING'),('integrated_signing','INTEGRATED_LINK_SAFETY_UNRESOLVED')]})
CASES.update({'integrated_first_fail':(False,1,1,'COMPILER_EXIT_NONZERO'),'integrated_second_fail':(False,1,2,'COMPILER_EXIT_NONZERO'),'integrated_link_fail':(False,1,3,'COMPILER_EXIT_NONZERO'),'integrated_runtime_changed':(False,1,0,'PIN_BYTES')})
FAMILIES={'integrated_normal':['integrated_normal'],'integrated_policy':['integrated_link_readonly'],'integrated_binding':['integrated_runtime_digest','integrated_runtime_provenance','integrated_source','integrated_argv','integrated_signing'],'integrated_failstop':['integrated_first_fail','integrated_second_fail','integrated_link_fail','integrated_runtime_changed']}

CASES['integrated_pending_effects']=(False,1,0,'INTEGRATED_LINK_SAFETY_UNRESOLVED')
FAMILIES['integrated_binding'].append('integrated_pending_effects')

from layout_cases import CASES as LAYOUT_CASES, FAMILIES as LAYOUT_FAMILIES, add_files
CASES.update(LAYOUT_CASES)
FAMILIES.update(LAYOUT_FAMILIES)

from adhoc_cases import CASES as ADHOC_CASES, FAMILIES as ADHOC_FAMILIES
CASES.update(ADHOC_CASES)
FAMILIES.update(ADHOC_FAMILIES)

SIGNATURE_CASES = {
 'embedded': 'INTEGRATED_EMBEDDED_SIGNATURE',
 'formed': 'INTEGRATED_EMBEDDED_SIGNATURE',
 'invalid_length': 'INTEGRATED_LINK_LOAD_COMMAND_SIZE',
 'incomplete': 'INTEGRATED_LINK_LOAD_COMMAND_BOUND',
 'ambiguous_flag': 'INTEGRATED_SIGNATURE_COMMAND_INDETERMINATE',
}
for phase, code in (('output', 1), ('saved', 0)):
 modes = []
 for case, reason in SIGNATURE_CASES.items():
  mode = f'integrated_{phase}_signature_{case}'
  modes.append(mode)
  CASES[mode] = (False, code, 3, reason)
 FAMILIES['signature_' + phase] = modes

def signature_fixture(unsigned, case):
 # An inert table and a four-byte placeholder. No signature is generated.
 if case == "formed":
  from adhoc_cases import fixture
  return fixture()
 segment = unsigned[32:]
 table = segment + struct.pack('<4I', 0x1d, 16, 32 + len(segment) + 16, 4)
 if case == 'invalid_length':
  table = segment + struct.pack('<2I', 0x1d, 0)
 elif case == 'incomplete':
  table = segment
 elif case == 'ambiguous_flag':
  table = segment + struct.pack('<4I', 0x8000001d, 16, 0, 0)
 elif case != 'embedded':
  raise ValueError('Unknown signature fixture')
 return struct.pack('<8I', 0xfeedfacf, 0x0100000c, 0, 2, 2, len(table), 0, 0) + table + bytes(4)

def configure(plan,mode,root,python,object_configure,layout=None,limited_ends=None):
 if mode not in CASES:return
 from wheel_source_cases import CASES as SINGLE_CASES
 single=mode in SINGLE_CASES
 root=Path(root);object_configure(plan,'object_normal',root,python);entry=Path(plan['output'])/'entry';sdk=Path(plan['sdk']['path'])
 def ref(p):b=p.read_bytes();return {'path':str(p),'size':len(b),'sha256':sha(b)}
 def write(p,v):p.write_text(json.dumps(v,separators=(',',':'))+'\n');return ref(p)
 sdk.joinpath('SDKSettings.json').write_text('{"Version":"27.0"}\n');plan['sdk']['settings']=ref(sdk/'SDKSettings.json')
 data=struct.pack('<8I',0xfeedfacf,0x0100000c,0,1,1,72,0,0)+struct.pack('<2I',0x19,72)+b'\0'*64
 script='#!'+python+' -B\nimport os,sys\nfrom pathlib import Path\nassert os.umask(0o077)==0o077\no=Path(sys.argv[sys.argv.index("-o")+1])\nr=o.parent/"module-cache"\n(r/(o.stem+".tmp")).write_bytes(b"opaque synthetic")\no.write_bytes('+repr(data)+')\n'
 if single:
  script+='src=Path(sys.argv[sys.argv.index("-primary-file")+1])\nassert src==o.parent/"cli-source/main.swift" and src.read_bytes().endswith(b"NativePrestart.main(desktop:false)\\n")\n'
 if mode in ('integrated_first_fail','integrated_adhoc_single_frontend_fail'):script+='sys.exit(7)\n'
 if mode=='integrated_second_fail':script+='\nif o.name=="main_object.o":sys.exit(7)\n'
 frontend=Path(plan['frontend']['path']);frontend.write_text(script);frontend.chmod(0o755);plan['frontend']=ref(frontend)
 if single:
  native=Path(plan['sources']['native']['path'])
  seed=native.with_name('object-seed.swift')
  suffix=b'// Offline object-admission seed.\n'
  seed.write_bytes(Path(plan['sources']['template']['path']).read_bytes()+suffix)
  native.write_bytes(native.read_bytes()+suffix)
  plan['sources'].update(template=ref(seed),native=ref(native))
 plan.update(schema=O.SCHEMA_V3 if single else O.SCHEMA_V2,package_version=O.PACKAGE_VERSION);plan['scratch']=S.compiler_declaration(entry,plan);plan['common']['scratch']=plan['scratch'];plan['argv']=O.argv(plan);plan['scratch']=S.compiler_declaration(entry,plan);plan['common']['scratch']=plan['scratch']
 if single and mode.endswith('_seed'):
  # A different, otherwise well-formed template cannot validate this seed.
  original=Path(plan['sources']['template']['path'])
  wrong=root/'different-seed.swift';wrong.write_bytes(original.read_bytes()+b'// different source\n')
  plan['sources']['template']=ref(wrong)
  plan['scratch']=S.compiler_declaration(entry,plan);plan['common']['scratch']=plan['scratch']
 core=json.loads(json.dumps(plan));core_ref=write(root/'object-input.json',core)
 runtime=root/'runtime-input';(runtime/'python/bin').mkdir(parents=True);rp=runtime/'python/bin/python3.12';rp.write_bytes(b'SYNTHETIC_RUNTIME_NEVER_EXECUTED');rp.chmod(0o755)
 provenance=write(root/'runtime-provenance.json',{'synthetic_fixture':True,'expected':ref(rp),'native_acceptance':False})
 files=[{'path':'python/bin/python3.12','size':rp.stat().st_size,'sha256':sha(rp.read_bytes()),'mode':0o755}]
 if mode in ('integrated_runtime_scale','integrated_runtime_descriptor_bound'):
  d=runtime/('python/lib/python3.12/fixture_extended_component' if mode=='integrated_runtime_descriptor_bound' else 'python/lib/python3.12/fixture');d.mkdir(parents=True)
  for i in range(688):
   f=d/('m%06d.py'%i);runtime_bytes=('SYNTHETIC-%06d'%i).encode();f.write_bytes(runtime_bytes);f.chmod(0o644)
   files.append({'path':str(f.relative_to(runtime)),'size':len(runtime_bytes),'sha256':sha(runtime_bytes),'mode':0o644})
 if mode in LAYOUT_CASES:
  add_files(runtime,files,mode,layout)
 manifest=write(root/'runtime-manifest.json',F.content_table(sorted(files,key=lambda x:x['path']),schema=F.LEGACY_CONTENTS if mode=='integrated_runtime_descriptor_bound' else F.CONTENTS))
 review=write(root/'runtime-review.json',{'schema':'EXISTING_RUNTIME_REVIEW/2','manifest':manifest,'kind':'synthetic','accepted':True,'complete':True,'provenance':provenance})
 wheel=root/'synthetic.whl'
 if single:
  released=Path(I.__file__).parents[1]/'bridge/mac_local/data/native/NativePrestart.swift'
  with zipfile.ZipFile(wheel,'w') as z:
   z.writestr('bridge/mac_local/data/native/NativePrestart.swift',released.read_bytes())
 elif mode in LAYOUT_CASES:
  from stage_io import pinned
  wheel.write_bytes(pinned(layout['wheel'],[]))
 else:
  with zipfile.ZipFile(wheel,'w') as z:
   z.writestr('bridge/mac_local/data/native/NativePrestart.swift',Path(core['sources']['template']['path']).read_bytes());z.writestr('bridge/mac_local/data/entry/bootstrap.py',b'# Synthetic never executed\n')
 ld=root/'bin/inert-linker';linked=struct.pack('<8I',0xfeedfacf,0x0100000c,0,2,1,72,0,0)+data[32:]
 script='#!'+python+' -B\nimport os,sys\nfrom pathlib import Path\nassert os.umask(0o077)==0o077\no=Path(sys.argv[sys.argv.index("-o")+1])\n'
 if single:
  script+='objects=[Path(arg) for arg in sys.argv[1:] if arg.endswith(".o")]\nassert objects==[o.parent/"combined_object.o"] and objects[0].read_bytes()=='+repr(data)+'\n'
  script+='assert (o.parent/"module-cache/combined_object.tmp").read_bytes()==b"opaque synthetic"\ntry:\n (o.parent/"module-cache/combined_object.tmp").write_bytes(b"mutate")\nexcept PermissionError:pass\nelse:raise RuntimeError("LINK_CACHE_WRITABLE")\n'
 if mode=='integrated_link_readonly':script+='try:\n (o.parent/"module-cache/native_object.tmp").write_bytes(b"mutate")\nexcept PermissionError:sys.stderr.write("LINK_CACHE_WRITE_DENIED\\n")\nelse:raise RuntimeError("LINK_CACHE_WRITABLE")\n'
 if mode.startswith('integrated_output_signature_'):
  linked=signature_fixture(linked,mode.removeprefix('integrated_output_signature_'))
 if mode in ADHOC_CASES:
  from adhoc_cases import fixture
  case=mode.split('_output_',1)[1] if '_output_' in mode else 'valid'
  if case!='missing':linked=fixture(case)
 from adhoc_cases import LIMIT_CASES
 if mode in LIMIT_CASES or single:
  script+='''import json,resource
limits=list(resource.getrlimit(resource.RLIMIT_NPROC))
assert limits==[0,0] and os.getuid()==os.geteuid()>0
sys.stdout.write(json.dumps(dict(kind="BENIGN_LIMIT_READBACK",pid=os.getpid(),ppid=os.getppid(),
    real_uid=os.getuid(),effective_uid=os.geteuid(),limits=limits,end=os.environ["AIEB_PARENT_DEADLINE"])))
'''
 script+='o.write_bytes('+repr(linked)+')\n'
 if mode in ('integrated_adhoc_single_diagnostic_cache','integrated_adhoc_single_nonzero_diagnostic_cache'):
  script+='sys.stderr.write("error: benign fixture diagnostic\\n")\n'
 if mode in ('integrated_link_fail','integrated_adhoc_single_link_fail','integrated_adhoc_single_nonzero_diagnostic_cache'):script+='sys.exit(7)\n'
 ld.write_text(script);ld.chmod(0o755);libs={}
 for n in ('system','swift','compatibility','foundation','cryptokit'):
  lib=sdk/(n+'.tbd');lib.write_bytes(b'SYNTHETIC_LINK_INPUT');libs[n]=ref(lib)
 outer={'schema':I.SCHEMA,'purpose':I.PURPOSE,'invocation':core['invocation'],'profile':'source','package_version':O.PACKAGE_VERSION,'object':core,'object_input':core_ref,'runtime':{'manifest':manifest,'review':review,'root':str(runtime),'root_object':{k:getattr(runtime.stat(),'st_'+k) for k in ('dev','ino','uid','mode')}},'wheel':ref(wheel),'owner_uid':os.getuid(),'linker':ref(ld),'link_inputs':libs,'link_runtime':{'path':str(sdk),'object':{k:getattr(sdk.stat(),'st_'+k) for k in ('dev','ino','uid','mode')}},'sdk_version':'27.0','link_effects':None,'jobs':None}
 if mode!='integrated_runtime_descriptor_bound':
  outer['materialization_template']=layout['template'] if mode in LAYOUT_CASES else core['sources']['template']
 if single and not mode.endswith('_template'):outer['materialization_template']=ref(released)
 if not single:
  outer['jobs']=I.jobs(outer);effect={'schema':'DIRECT_LINK_EFFECTS/1','kind':'synthetic','argv_sha256':sha(json.dumps(outer['jobs'][2]['argv'],separators=(',',':')).encode()),'signing':'none','descendants':0,'network':False,'unresolved':[]}
  if mode=='integrated_signing':effect['signing']='UNKNOWN'
  if mode=='integrated_pending_effects':effect.update(kind='builder_review_request',signing=None,descendants=None,network=None,unresolved=['independent exact-command effects pending'])
  outer['link_effects']=write(root/'link-effects.json',effect)
 from runtime_cases import mutate_input
 mutate_input(outer,mode,root,write,ref)
 if mode=='integrated_runtime_digest':outer['runtime']['manifest']['sha256']='0'*64
 if mode=='integrated_runtime_provenance':
  v=json.loads((root/'runtime-review.json').read_bytes());v['accepted']=False;outer['runtime']['review']=write(root/'runtime-review.json',v)
 if mode=='integrated_source':outer['object_input']['sha256']='0'*64
 if mode=='integrated_argv':outer['jobs'][1]['argv'][1]='-wrong'
 if mode=='integrated_runtime_changed':rp.write_bytes(b'X'+rp.read_bytes()[1:])
 if mode in ADHOC_CASES:
  from adhoc_cases import configure as configure_signed
  configure_signed(outer,root,mode,write,ref,limited_ends)
 plan.clear();plan.update(outer)

CASES.update({'integrated_saved_runtime':(False,0,3,'PIN_BYTES'),'integrated_saved_object':(False,0,3,'INTEGRATED_PRODUCT_CHANGED'),'integrated_saved_receipt':(False,0,3,'INTEGRATED_RECEIPT_NOT_EQUAL')})
FAMILIES['integrated_saved']=['integrated_saved_runtime','integrated_saved_object','integrated_saved_receipt']
def after(c):
 from adhoc_cases import after as signed_after
 signed_after(c)
 from runtime_cases import after as runtime_after
 runtime_after(c)
 entry=Path(c['output'])/'entry'
 if c['mode'].startswith('integrated_saved_signature_'):
  path=entry/'ai-engineering-os'
  path.write_bytes(signature_fixture(path.read_bytes(),c['mode'].removeprefix('integrated_saved_signature_')))
 if c['mode']=='integrated_saved_missing_receipt':(entry/'integrated-assessment.json').rename(entry/'retained-assessment.json')
 if c['mode']=='integrated_saved_malformed_receipt':(entry/'integrated-assessment.json').write_bytes(b'{')
 if c['mode'] in ('integrated_saved_stale_receipt','integrated_saved_wrong_receipt'):
  p=entry/'integrated-assessment.json';v=json.loads(p.read_bytes())
  v['invocation' if c['mode']=='integrated_saved_stale_receipt' else 'purpose']='unrelated'
  p.write_text(json.dumps(v))
 if c['mode']=='integrated_saved_runtime':
  p=entry.parent/'runtime/python/bin/python3.12';p.write_bytes(b'X'+p.read_bytes()[1:])
 if c['mode']=='integrated_saved_object':
  p=entry/'native_object.o';b=p.read_bytes();p.rename(entry/'retained-native-object');p.write_bytes(b)
 if c['mode']=='integrated_saved_receipt':
  p=entry/'integrated-assessment.json';b=p.read_bytes();p.write_bytes(b.replace(b'"PASS": true',b'"PASS":false'))

CASES.update({'integrated_collection_unknown':(False,1,1,'STAGED_JOB_RECEIPT_FIELDS'),'integrated_close_unknown':(False,1,3,'INJECTED_OBJECT_CACHE_CLOSE_UNKNOWN'),'integrated_blocked_output':(False,1,3,'RESPONSE_ABSENT'),'integrated_blocked_close':(False,1,3,'RESPONSE_ABSENT')})
FAMILIES['integrated_lifetime']=['integrated_collection_unknown','integrated_close_unknown','integrated_blocked_output','integrated_blocked_close']

CASES.update({"integrated_saved_missing_receipt":(False,0,3,"No such file or directory"),"integrated_saved_malformed_receipt":(False,0,3,"Expecting property name"),"integrated_saved_stale_receipt":(False,0,3,"INTEGRATED_RECEIPT_NOT_EQUAL"),"integrated_saved_wrong_receipt":(False,0,3,"INTEGRATED_RECEIPT_NOT_EQUAL")})
FAMILIES["integrated_receipts"]=["integrated_saved_missing_receipt","integrated_saved_malformed_receipt","integrated_saved_stale_receipt","integrated_saved_wrong_receipt"]

CASES['integrated_runtime_scale']=(True,0,3,None)
FAMILIES['runtime_scale']=['integrated_runtime_scale']

from runtime_cases import CASES as RUNTIME_CASES,FAMILIES as RUNTIME_FAMILIES
CASES.update(RUNTIME_CASES);FAMILIES.update(RUNTIME_FAMILIES)
