"""Finite synthetic observation contexts; no installed header bytes or commands."""
import copy,hashlib,json
from pathlib import Path
from stage_io import object_id
import stage_discovery_observation as OBS

CASES={
 'multiplicity6':(True,0,1,None),
 'multiplicity0':(True,0,1,None),
 'multiplicity1':(True,0,1,None),
 'multiplicity2':(False,1,1,'OBSERVATION_FLAG_MULTIPLICITY'),
 'multiplicity3':(False,1,1,'OBSERVATION_FLAG_MULTIPLICITY'),
 'multiplicity4':(False,1,1,'OBSERVATION_FLAG_MULTIPLICITY'),
 'multiplicity5':(False,1,1,'OBSERVATION_FLAG_MULTIPLICITY'),
 'multiplicity7':(False,1,1,'OBSERVATION_FLAG_MULTIPLICITY'),
 'multiplicity8':(False,1,1,'OBSERVATION_FLAG_MULTIPLICITY'),
 'multiplicity_spelling':(False,1,1,'OBSERVATION_HEADER_OPTION'),
 'multiplicity_value':(False,1,1,'OBSERVATION_HEADER_OPTION'),
 'multiplicity_duplicate':(False,1,1,'OBSERVATION_HEADER_DUPLICATE'),
 'multiplicity_order':(False,1,1,'OBSERVATION_HEADER_CORRESPONDENCE'),
 'multiplicity_module':(False,1,1,'OBSERVATION_HEADER_MODULE'),
 'multiplicity_role':(False,1,0,'OBSERVATION_INTERFACE_ROLE'),
 'multiplicity_segment_after':(False,0,1,'OBSERVATION_PREFIX_DIGEST'),
 'multiplicity_recipe_after':(False,0,1,'PIN_BYTES'),
 'header66':(True,0,1,None),
 'recipe151':(True,0,1,None),
 'header67':(False,1,0,'OBSERVATION_HEADER_BOUND'),
 'assert_missing':(False,1,1,'OBSERVATION_HEADER_VALUE'),
 'assert_wrong':(False,1,1,'OBSERVATION_LITERAL_VALUE'),
 'abi_missing':(False,1,1,'OBSERVATION_HEADER_VALUE'),
 'abi_wrong':(False,1,1,'OBSERVATION_LITERAL_VALUE'),
 'header_duplicate_value':(False,1,1,'OBSERVATION_HEADER_DUPLICATE'),
 'header_duplicate_flag':(False,1,1,'OBSERVATION_HEADER_DUPLICATE'),
 'header_unknown':(False,1,1,'OBSERVATION_HEADER_OPTION'),
 'header_path_operand':(False,1,1,'OBSERVATION_HEADER_OPTION'),
 'header_wrong_standalone':(False,1,1,'OBSERVATION_HEADER_OPTION'),
 'header_order':(False,1,1,'OBSERVATION_HEADER_CORRESPONDENCE'),
 'header_segment':(False,1,1,'OBSERVATION_CONTROL_SEGMENT'),
 'header_module':(False,1,1,'OBSERVATION_HEADER_MODULE'),
 'header_alias':(False,1,1,'SDK_INTERFACE_GRAPH_MODULE'),
 'recipe152':(False,1,1,'OBSERVATION_ARGUMENT_BOUND'),
 'header_after':(False,0,1,'OBSERVATION_PREFIX_DIGEST'),
 'recipe_after':(False,0,1,'PIN_BYTES'),
 'original_header_form':(False,1,1,'OBSERVATION_HEADER_OPTION'),
 'original_header66':(False,1,0,'OBSERVATION_HEADER_BOUND'),
}
NEW=['-assert-config','DisableReplacement','-module-abi-name','Darwin',
 '-enable-lexical-lifetimes=false','-enable-experimental-concurrency',
 '-strict-memory-safety','-enable-experimental-concise-pound-file']

def configure(plan,g,mode):
 if mode not in CASES:return
 if mode in ('header66','header_alias'):
  from sdk_interfaces import configure as aliases
  aliases(plan,g,'sdk_aliases')
 nodes=g['modules'];index=next(i for i in range(0,len(nodes),2) if nodes[i]=={'swift':'Textual'})
 node=nodes[index+1];d=node['details']['swift'];ref=plan['observation']['interfaces'][0];p=Path(ref['path'])
 main=['-target','arm64e-apple-macos27.0','-target-variant','arm64e-apple-ios27.0-macabi',
       '-enable-objc-interop','-language-mode','5','-module-name','Textual']
 ignorable=['-formal-cxx-interoperability-mode=off','-interface-compiler-version','6.4']
 extra=list(NEW)
 if mode.startswith('multiplicity'):
  tail=mode[len('multiplicity'):];count=int(tail) if tail.isdecimal() else 6
  # Nonadjacent occurrences exercise exact ordering without a module exception.
  main=main[:5]+['-enable-library-evolution']*(min(count,1))+main[5:]+['-enable-library-evolution']*max(0,count-1)
  if mode=='multiplicity_spelling':main[main.index('-enable-library-evolution')]='-enable-library-evolution=true'
  if mode=='multiplicity_value':main.insert(main.index('-enable-library-evolution')+1,'true')
  if mode=='multiplicity_duplicate':extra+=['-strict-memory-safety']
  if mode=='multiplicity_module':main[main.index('-module-name')+1]='WrongModule'
  if mode=='multiplicity_role':ref['role']='compiler-resource'
 if mode=='original_header_form':extra=['-assert-config','DisableReplacement']
 if mode in ('assert_missing','abi_missing'):
  extra=[x for x in extra]
  key='-assert-config' if mode=='assert_missing' else '-module-abi-name'
  i=extra.index(key);del extra[i:i+2];ignorable += extra+[key];extra=[]
 elif mode in ('assert_wrong','abi_wrong'):
  key='-assert-config' if mode=='assert_wrong' else '-module-abi-name';extra[extra.index(key)+1]='WrongValue'
 elif mode=='header_duplicate_value':extra+=['-module-abi-name','Darwin']
 elif mode=='header_duplicate_flag':extra+=['-strict-memory-safety']
 elif mode=='header_unknown':extra+=['-unselected-option']
 elif mode=='header_path_operand':extra+=['-I',str(p.parent)]
 elif mode=='header_wrong_standalone':extra[extra.index('-enable-lexical-lifetimes=false')]='-enable-lexical-lifetimes=true'
 elif mode=='header_module':main[-1]='WrongModule'
 main+=extra
 if mode in ('header66','header67','recipe151','recipe152','original_header66'):
  main+=['-enable-experimental-feature','Lifetimes']*23
  assert len(main+ignorable)==66
  if mode=='header67':main+=['-O']
 data=('// swift-interface-format-version: 1.0\n// swift-module-flags: '+' '.join(main)+'\n// swift-module-flags-ignorable: '+' '.join(ignorable)+'\npublic struct Synthetic {}\n').encode()
 p.write_bytes(data);ref.update(prefix_size=len(data),prefix_sha256=hashlib.sha256(data).hexdigest(),object=object_id(p.stat()))
 segment=main+ignorable
 args=d['commandLine'][:14]+segment+list(OBS.CONTROLS)+[d['commandLine'][-3]]+d['commandLine'][-2:]
 if mode=='header_order':
  i=args.index('-assert-config');args[i:i+4]=args[i+2:i+4]+args[i:i+2]
 if mode=='multiplicity_order':
  i=args.index('-enable-library-evolution');args[i],args[i-1]=args[i-1],args[i]
 if mode=='header_segment':args[14+len(segment):14+len(segment)+2]=args[15+len(segment):16+len(segment)]+args[14+len(segment):15+len(segment)]
 if mode=='header_alias':plan['observation']['interfaces'][1]['sdk_binding']['module']='Unselected'
 if mode in ('recipe151','recipe152'):
  # Exactly64 graph nodes: main + Textual + Fixture + three required prebuilt
  # imports +58 synthetic prebuilt dependencies. References62, edges67 (5 main +62 Textual).
  for i in range(58):
   name='Synthetic'+str(i);file=Path(plan['sdk']['path'])/(name+'.swiftmodule')
   file.write_bytes(b'SYNTHETIC_NOT_NATIVE_MODULE')
   nodes += [{'swiftPrebuiltExternal':name},{'modulePath':str(file),'sourceFiles':[],'directDependencies':[],'details':{'swiftPrebuiltExternal':{'compiledModulePath':str(file),'isFramework':False}}}]
  refs=[]
  node['directDependencies']=[]
  for i in range(0,len(nodes),2):
   kind,name=next(iter(nodes[i].items()))
   if name in ('AIEngineeringNative','Textual'):continue
   node['directDependencies'].append(nodes[i])
   refs.append(('-fmodule-file=' if kind=='clang' else '-swift-module-file=')+name+'='+nodes[i+1]['modulePath'])
  assert len(refs)==62 and len(nodes)==128
  args=args[:14+len(segment)+7]+refs+args[-2:]
  assert len(args)==151
  if mode=='recipe152':args.insert(-2,'-swift-module-file=Unselected='+str(Path(plan['sdk']['path'])/'absent.swiftmodule'))
 d['commandLine']=args

def after(plan,mode):
 if mode=='multiplicity_segment_after':
  p=Path(plan['observation']['interfaces'][0]['path']);data=p.read_bytes();lines=data.splitlines(keepends=True)
  # Move one retained occurrence across the main/ignorable boundary. The
  # concatenated tokens still match; the separately bound prefix must refuse.
  main=next(i for i,x in enumerate(lines) if x.startswith(b'// swift-module-flags:'))
  ign=next(i for i,x in enumerate(lines) if x.startswith(b'// swift-module-flags-ignorable:'))
  flag=b' -enable-library-evolution';at=lines[main].rfind(flag);assert at>=0
  tail=lines[main][at:-1];lines[main]=lines[main][:at]+b'\n'
  mark=b'// swift-module-flags-ignorable:';lines[ign]=lines[ign].replace(mark,mark+tail,1)
  changed=b''.join(lines);assert len(changed)==len(data) and changed!=data;p.write_bytes(changed)
 if mode=='multiplicity_recipe_after':mode='recipe_after'
 if mode=='header_after':
  p=Path(plan['observation']['interfaces'][0]['path']);data=p.read_bytes()
  # Same object and length; a fresh saved-assessor prefix read must notice.
  p.write_bytes(data.replace(b'DisableReplacement',b'DisableReplacemenX'))
 if mode=='recipe_after':
  p=Path(plan['output'])/'entry/discovery.json';raw=p.read_bytes()
  retained=p.with_name('retained-original-discovery.json')
  with retained.open('xb') as f:f.write(raw)
  # Preserve the original owner/reference hashes. A changed saved recipe
  # cannot silently acquire a rewritten successful receipt.
  changed=raw.replace(b'"DisableReplacement"',b'"DisableReplacemenX"',1)
  assert len(changed)==len(raw) and changed!=raw
  before=json.loads(raw);after=json.loads(changed)
  assert after['graph']['nodes']['swift:Textual']['recipe']['argv']!=before['graph']['nodes']['swift:Textual']['recipe']['argv'] and after['plan']==before['plan']
  p.write_bytes(changed)
