"""Portable synthetic framework paths. No installed SDK or private identifiers."""
import copy,hashlib,os
from pathlib import Path
from stage_io import object_id

CASES={
 'sdk_aliases':(True,0,1,None),
 'sdk_unlisted':(False,1,0,'SDK_INTERFACE_UNLISTED_LINK'),
 'sdk_escape':(False,1,0,'SDK_INTERFACE_LINK_ESCAPE'),
 'sdk_wrong_role':(False,1,0,'OBSERVATION_INTERFACE_ROLE'),
 'sdk_wrong_root':(False,1,0,'SDK_INTERFACE_ROOT_ROLE'),
 'sdk_link_swap':(False,1,0,'SDK_INTERFACE_LINK_CHANGED'),
 'sdk_target_swap':(False,1,0,'SDK_INTERFACE_TARGET_CHANGED'),
 'sdk_prefix_missing':(False,1,0,'OBSERVATION_INTERFACE_SCHEMA'),
 'sdk_prefix_hash':(False,1,0,'OBSERVATION_PREFIX_DIGEST'),
 'sdk_graph_mismatch':(False,1,1,'OBSERVATION_UNDECLARED_INTERFACE'),
 'sdk_spelling_mismatch':(False,1,1,'ALIAS_REFUSED'),
 'sdk_module_mismatch':(False,1,1,'SDK_INTERFACE_GRAPH_MODULE'),
 'sdk_after_link':(False,0,1,'SDK_INTERFACE_LINK_CHANGED'),
 'sdk_after_object':(False,0,1,'SDK_INTERFACE_TARGET_CHANGED'),
 'sdk_original_alias':(False,1,0,'ALIAS_REFUSED'),
 'sdk_original_mismatch':(False,1,1,'ALIAS_REFUSED'),
}
def directory_id(s):return {k:getattr(s,'st_'+k) for k in ('dev','ino','uid','mode')}
def selected_binding(graph,sdk,module):
 # Fixture-only producer. Known created tree; this never grants product authority.
 current=sdk;pending=list(graph.relative_to(sdk).parts);links=[];dirs={}
 while pending:
  dirs[str(current)]=directory_id(current.stat(follow_symlinks=False))
  p=current/pending.pop(0)
  if p.is_symlink():
   target=os.readlink(p);links.append({'path':str(p),'target':target,'object':object_id(p.lstat())});pending=list(Path(target).parts)+pending
  else:current=p
 return {'schema':'SDK_INTERFACE_BINDING/1','graph_path':str(graph),'sdk_path':str(sdk),'sdk_object':directory_id(sdk.stat()),'module':module,'links':links,'directories':[{'path':p,'object':v} for p,v in dirs.items()]}
def configure(plan,g,mode):
 if mode not in CASES:return
 sdk=Path(plan['sdk']['path']);template=copy.deepcopy(g['modules'][-1]);old=Path(template['details']['swift']['moduleInterfacePath']);text=old.read_bytes()
 refs=plan['observation']['interfaces'];aliases=[]
 for name in ('CryptoKit','LocalAuthentication','Foundation','Combine'):
  framework=sdk/'System/Library/Frameworks'/(name+'.framework');version='C' if name=='Foundation' else 'A'
  parent=framework/'Versions'/version/'Modules'/(name+'.swiftmodule');parent.mkdir(parents=True)
  canonical=parent/'arm64e-apple-macos.swiftinterface';canonical.write_bytes(text.replace(b'Textual',name.encode()))
  (framework/'Versions/Current').symlink_to(version);(framework/'Modules').symlink_to('Versions/Current/Modules')
  graph=framework/'Modules'/(name+'.swiftmodule')/canonical.name;aliases.append((graph,canonical))
  b=canonical.read_bytes();ref={'path':str(canonical),'role':'sdk','prefix_size':len(b),'prefix_sha256':hashlib.sha256(b).hexdigest(),'object':object_id(canonical.stat())}
  ref['sdk_binding']=selected_binding(graph,sdk,name);refs.append(ref)
  node=copy.deepcopy(template);d=node['details']['swift'];d['moduleInterfacePath']=str(graph);d['isFramework']=True
  node['modulePath']=str(Path(plan['output_roots']['sdk'])/(name+'-DEF.swiftmodule'));node['sourceFiles']=[str(graph)]
  d['commandLine']=[str(graph) if x==str(old) else node['modulePath'] if x==template['modulePath'] else name if x=='Textual' else x for x in d['commandLine']]
  g['modules'] += [{'swift':name},node];g['modules'][1]['directDependencies'].append({'swift':name})
 # All directory pins are acquired after the complete synthetic tree exists.
 for ref,(graph,_) in zip(refs[1:],aliases):ref['sdk_binding']=selected_binding(graph,sdk,ref['sdk_binding']['module'])
 ref=refs[1];b=ref['sdk_binding'];graph,canonical=aliases[0];link=Path(b['links'][0]['path'])
 if mode=='sdk_unlisted':b['links'].pop(0)
 if mode=='sdk_escape':
  link.unlink();link.symlink_to('../../../outside');b['links'][0].update(target=os.readlink(link),object=object_id(link.lstat()))
 if mode=='sdk_wrong_role':ref['role']='non-sdk'
 if mode=='sdk_wrong_root':b['sdk_path']=str(sdk/'System')
 if mode=='sdk_link_swap':link.rename(link.with_name('retained-link'));link.symlink_to(b['links'][0]['target'])
 if mode=='sdk_target_swap':replace_file(canonical)
 if mode=='sdk_prefix_missing':ref.pop('prefix_size')
 if mode=='sdk_prefix_hash':ref['prefix_sha256']='0'*64
 node=g['modules'][-7];d=node['details']['swift']
 if mode=='sdk_graph_mismatch':
  d['moduleInterfacePath']=str(canonical);node['sourceFiles']=[str(canonical)];d['commandLine'][11]=str(canonical)
 if mode=='sdk_spelling_mismatch':
  other=link.with_name('OtherModules');other.symlink_to(b['links'][0]['target']);spelling=str(other/graph.relative_to(link))
  d['moduleInterfacePath']=spelling;node['sourceFiles']=[spelling];d['commandLine'][11]=spelling
 if mode=='sdk_module_mismatch':b['module']='UnselectedModule'
 if mode.startswith('sdk_original_'):
  for ref in refs[1:]:
   if mode=='sdk_original_alias':ref['path']=ref['sdk_binding']['graph_path']
   ref.pop('sdk_binding')
def replace_file(path):
 data=path.read_bytes();path.rename(path.with_suffix('.retained'));path.write_bytes(data)
def after(plan,mode):
 ref=plan['observation']['interfaces'][1]
 if mode=='sdk_after_link':
  selected=ref['sdk_binding']['links'][0];p=Path(selected['path']);p.rename(p.with_name('retained-link'));p.symlink_to(selected['target'])
 if mode=='sdk_after_object':replace_file(Path(ref['path']))
