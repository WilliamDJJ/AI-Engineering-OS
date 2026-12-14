"""Reviewed synthetic renderings; no private rendering or native execution."""
from pathlib import Path
import stage_object as O
import stage_discovery_cache as S
from stage_io import sha

PREFIX='object_cohort_'
CASES={PREFIX+n:(True,0,1,None) for n in ('first','second')}
CASES.update({PREFIX+n:(False,1,0,r) for n,r in (
 ('digest','OBJECT_INPUT_COHORT_BINDING'),
 ('render_changed','PIN_BYTES'),
 ('template','SOURCE_TEMPLATE_RELATIONSHIP'),
 ('main','SOURCE_TEMPLATE_RELATIONSHIP'),
 ('descriptor','SOURCE_DESCRIPTOR_RENDER'),
 ('owner','SOURCE_UID_RENDER'),
 ('invocation','OBJECT_INPUT_BINDING'),
 ('registration','PIN_BYTES'))})
FAMILIES={'cohort_normals':[PREFIX+'first',PREFIX+'second'],
 'cohort_bindings':[m for m,v in CASES.items() if not v[0]]}

def configure(plan,mode,root,python,legacy):
 from working_cases import configure as working
 working(plan,'object_v2_normal',root,python,legacy)
 name=mode[len(PREFIX):]
 descriptor,owner=('2'*64,'23456') if name=='second' else ('1'*64,'12345')
 template=Path(plan['sources']['template']['path']).read_bytes()
 native=template.replace(b'@DESCRIPTOR_SHA@',descriptor.encode()).replace(b'@OWNER_UID@',owner.encode())
 if name=='template':native+=b'// undeclared rendering change\n'
 if name=='descriptor':native=native.replace(descriptor.encode(),b'z'*64)
 if name=='owner':native=native.replace(b'uid:uid_t = '+owner.encode(),b'uid:uid_t = invalid')
 path=Path(plan['sources']['native']['path']);path.write_bytes(native)
 plan['sources']['native']={'path':str(path),'size':len(native),'sha256':sha(native)}
 if name=='main':
  path=Path(plan['sources']['main']['path']);data=b'NativePrestart.main(desktop:true)\n';path.write_bytes(data)
  plan['sources']['main']={'path':str(path),'size':len(data),'sha256':sha(data)}
 plan['scratch']=S.compiler_declaration(Path(plan['output'])/'entry',plan)
 plan['common']['scratch']=plan['scratch']
 if name=='digest':plan['scratch']['input_binding_sha256']='0'*64
 if name=='invocation':plan['invocation']='SYNTHETIC_UNSELECTED_INVOCATION'

def before(config):
 """Disclosed prospective mutation after the fixture registration is bound."""
 import json
 name=config['mode'][len(PREFIX):]
 if name=='render_changed':
  plan=json.loads(Path(config['admission']['path']).read_bytes())
  path=Path(plan['sources']['native']['path']);data=path.read_bytes()
  changed=data.replace(b'1'*64,b'3'*64)
  assert changed!=data and len(changed)==len(data)
  path.write_bytes(changed)
 if name=='registration':
  path=Path(config['admission']['path']);data=path.read_bytes()
  changed=data.replace(b'"invocation":"',b'"invocation":"x',1)
  assert changed!=data
  # Keep the original exact registration pin. The actual admission must refuse.
  path.write_bytes(changed)
