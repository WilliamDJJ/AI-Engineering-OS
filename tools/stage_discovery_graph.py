"""Finite scanner JSON subset; recipes are checked as inert, untrusted data."""
import re,os,stat
from pathlib import Path
from stage_io import parse,require,absolute_real,sha
from stage_discovery import LIMITS,TARGET
KINDS=('swift','clang','swiftPrebuiltExternal')
def identity(v):
 require(type(v) is dict and len(v)==1 and next(iter(v)) in KINDS,'GRAPH_ID_KIND')
 kind,name=next(iter(v.items()));require(type(name) is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}',name),'GRAPH_ID_NAME');return kind+':'+name

def graph(raw,plan,rows=None):
 rows=[] if rows is None else rows
 extended=plan['schema']=='DEPENDENCY_DISCOVERY_INPUT/2'
 headers={}
 if extended:
  import stage_discovery_observation as observation
  headers=observation.declarations(plan,rows)
 require(type(raw) is bytes and 0<len(raw)<=LIMITS['bytes'],'GRAPH_BYTE_BOUND')
 # Limit JSON syntactic nesting before recursive decoder allocation.
 depth=0;quoted=False;escape=False
 for b in raw:
  if quoted:
   if escape:escape=False
   elif b==92:escape=True
   elif b==34:quoted=False
  elif b==34:quoted=True
  elif b in (91,123):
   depth+=1;require(depth<=LIMITS['depth'],'GRAPH_JSON_DEPTH')
  elif b in (93,125):depth-=1
 v=parse(raw);require(type(v) is dict and set(v)=={'mainModuleName','modules'} and v['mainModuleName']=='AIEngineeringNative','GRAPH_SCHEMA')
 pairs=v['modules'];require(type(pairs) is list and 2<=len(pairs)<=2*LIMITS['nodes'] and len(pairs)%2==0,'GRAPH_NODE_BOUND')
 nodes={};edges=0;outputs=set();input_pins={r['path']:r for r in plan['sources'].values() if isinstance(r,dict)}
 roots=plan['common']['read_roots'];outroots=plan['output_roots']
 def path(value,output=False,suffix=None,interface=False):
  require(type(value) is str and 0<len(value.encode())<=4096 and '\x00' not in value and str(Path(value))==value,'GRAPH_PATH')
  if interface and value in headers and 'sdk_binding' in headers[value]['declaration']:
   require(not output and suffix is None,'SDK_INTERFACE_PATH_ROLE');return value
  p=absolute_real(value)
  if suffix:require(p.suffix==suffix,'GRAPH_SUFFIX')
  if output:
   matches=[r for r in outroots.values() if p.parent==Path(r)]
   require(matches and not p.exists() and not p.is_symlink(),'GRAPH_OUTPUT_SCOPE')
   require(not Path(matches[0]).exists(),'GRAPH_OUTPUT_ROOT_NOT_VIRTUAL')
   absolute_real(Path(matches[0]).parent)
  else:
   require(p.is_file() and any(p.is_relative_to(Path(r)) for r in roots),'GRAPH_INPUT_SCOPE')
   st=p.stat(follow_symlinks=False);require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid in (0,os.getuid()) and not st.st_mode&0o022,'GRAPH_INPUT_OBJECT')
  return value
 def recipe(args,kind,details,modulepath,name):
  if extended and kind=='swift' and name!='AIEngineeringNative':return observation.recipe(args,details,modulepath,name,plan,headers)
  require(type(args) is list and len(args)<=LIMITS['arguments'] and all(type(x) is str and 0<len(x.encode())<=LIMITS['argument_bytes'] and '\x00' not in x for x in args),'GRAPH_ARGUMENT_BOUND')
  if not args or name=='AIEngineeringNative' and args==['-disable-cross-import-overlay-search']:return {'role':'source_scan','argv':args}
  require(kind in ('swift','clang'),'GRAPH_RECIPE_ROLE')
  # Closed semantic roles. Aliases are data spellings, not a claim that the
  # installed frontend accepts every spelling. Every supplied value is checked.
  role_flags={
   'swift':{'-frontend','-compile-module-from-interface','-disable-implicit-swift-modules','-disable-implicit-concurrency-module-import','-disable-implicit-string-processing-module-import','-parse-as-library'},
   'clang':{'-cc1','-emit-pcm','-fno-implicit-modules','-fno-implicit-module-maps'}}
  common={'-module-name','-fmodule-name','-target','-triple','-sdk','-isysroot','-resource-dir','-o','-module-cache-path'}
  role_values={'swift':{'-swift-version'},'clang':{'-fmodule-map-file','-x'}}
  flags=role_flags[kind];values=common|role_values[kind]
  known=set.union(*role_flags.values(),common,*role_values.values())
  seen={};positionals=[];i=0
  while i<len(args):
   a=args[i]
   require(a not in known or a in flags|values,'GRAPH_RECIPE_ROLE_OPTION')
   if a in flags:require(a not in seen,'GRAPH_DUPLICATE_OPTION');seen[a]=True;i+=1;continue
   if a in values:
    require(a not in seen and i+1<len(args),'GRAPH_OPTION_VALUE');seen[a]=args[i+1];i+=2;continue
   require(not a.startswith('-'),'GRAPH_UNKNOWN_OPTION');positionals.append(path(a));i+=1
  require(seen.get('-o')==modulepath,'GRAPH_RECIPE_OUTPUT')
  for aliases,expected,error in (
   (('-target','-triple'),TARGET,'GRAPH_RECIPE_TARGET_SDK'),
   (('-sdk','-isysroot'),plan['sdk']['path'],'GRAPH_RECIPE_TARGET_SDK'),
   (('-module-name','-fmodule-name'),name,'GRAPH_RECIPE_MODULE')):
   present=[key for key in aliases if key in seen]
   require(present and all(seen[key]==expected for key in present),error)
  if '-resource-dir' in seen:
   value=seen['-resource-dir'];p=absolute_real(value)
   require(str(p)==value and p.is_dir() and any(p==Path(r) or p.is_relative_to(Path(r)) for r in roots)
    and not any(p==Path(r) or p.is_relative_to(Path(r)) for r in outroots.values()),'GRAPH_RESOURCE_DIRECTORY')
  if '-module-cache-path' in seen:
   require(seen['-module-cache-path'] in outroots.values(),'GRAPH_CACHE_ROOT')
   p=absolute_real(seen['-module-cache-path']);require(not p.exists() and not p.is_symlink(),'GRAPH_CACHE_ROOT')
  if '-fmodule-map-file' in seen:
   require(path(seen['-fmodule-map-file'])==details['moduleMapPath'],'GRAPH_MODULE_MAP_BINDING')
  if '-swift-version' in seen:require(seen['-swift-version']=='5','GRAPH_LANGUAGE')
  if '-x' in seen:require(seen['-x']=='c','GRAPH_LANGUAGE')
  if kind=='swift':require('-frontend' in seen and '-compile-module-from-interface' in seen and positionals==[details['moduleInterfacePath']],'GRAPH_SWIFT_RECIPE')
  else:require('-cc1' in seen and '-emit-pcm' in seen and positionals==[details['moduleMapPath']],'GRAPH_CLANG_RECIPE')
  return {'role':'swift_module' if kind=='swift' else 'clang_module','argv':args}
 for i in range(0,len(pairs),2):
  id=identity(pairs[i]);require(id not in nodes,'GRAPH_DUPLICATE_NODE');kind,name=id.split(':');n=pairs[i+1]
  require(type(n) is dict and {'modulePath','sourceFiles','directDependencies','details'}<=set(n) and set(n)<={'modulePath','sourceFiles','directDependencies','details','libraryLevel','imports','optionalImports','linkLibraries'},'GRAPH_NODE_SCHEMA')
  if 'libraryLevel' in n:require(n['libraryLevel'] in ('other','api','spi','ipi'),'GRAPH_LIBRARY_LEVEL')
  require(type(n['details']) is dict and set(n['details'])=={kind},'GRAPH_DETAILS_KIND');d=n['details'][kind]
  require(type(d) is dict,'GRAPH_DETAILS_SCHEMA')
  ismain=id=='swift:AIEngineeringNative';prebuilt=kind=='swiftPrebuiltExternal'
  if prebuilt:
   require(set(d)=={'compiledModulePath','isFramework'} and type(d['isFramework']) is bool,'GRAPH_PREBUILT_SCHEMA');path(d['compiledModulePath'],suffix='.swiftmodule');require(n['modulePath']==d['compiledModulePath'],'GRAPH_PREBUILT_PATH');args=[]
  else:
   required={'commandLine','contextHash','isFramework'} if kind=='swift' else {'commandLine','contextHash','moduleMapPath'}
   if not ismain and kind=='swift':required.add('moduleInterfacePath')
   require(required<=set(d) and set(d)<=required|({'userModuleVersion','compiledModuleCandidates','sourceImportedDependencies'} if kind=='swift' else set()) and type(d['contextHash']) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,128}',d['contextHash']),'GRAPH_DETAILS_SCHEMA')
   if kind=='swift':require(type(d['isFramework']) is bool,'GRAPH_FRAMEWORK_TYPE')
   if not ismain:path(d['moduleInterfacePath'] if kind=='swift' else d['moduleMapPath'],interface=extended and kind=='swift')
   args=d['commandLine']
   if not (ismain and n['modulePath']=='AIEngineeringNative.swiftmodule'):path(n['modulePath'],True,'.pcm' if kind=='clang' else '.swiftmodule')
   require(n['modulePath'] not in outputs,'GRAPH_OUTPUT_COLLISION');outputs.add(n['modulePath'])
  files=n['sourceFiles'];require(type(files) is list and len(files)<=64 and len(files)==len(set(files)),'GRAPH_SOURCE_FILES')
  for f in files:path(f,interface=extended and kind=='swift' and f==d.get('moduleInterfacePath'))
  if ismain:require(set(files)=={plan['sources']['native']['path'],plan['sources']['main']['path']} and len(files)==2 and args in ([],['-disable-cross-import-overlay-search']),'GRAPH_MAIN_SOURCES')
  deps=n['directDependencies'];require(type(deps) is list,'GRAPH_DEPENDENCIES');ids=[identity(x) for x in deps];require(len(ids)==len(set(ids)),'GRAPH_DUPLICATE_EDGE');edges+=len(ids);require(edges<=LIMITS['edges'],'GRAPH_EDGE_BOUND')
  metadata={}
  if 'userModuleVersion' in d:
   require(type(d['userModuleVersion']) is str and len(d['userModuleVersion'])<=128 and re.fullmatch(r'[A-Za-z0-9_.-]*',d['userModuleVersion']),'GRAPH_USER_VERSION');metadata['userModuleVersion']=d['userModuleVersion']
  if 'compiledModuleCandidates' in d:
   candidates=d['compiledModuleCandidates'];require(type(candidates) is list and len(candidates)<=16 and all(type(x) is str for x in candidates) and len(set(candidates))==len(candidates),'GRAPH_COMPILED_CANDIDATES')
   for candidate in candidates:path(candidate,suffix='.swiftmodule')
   metadata['compiledModuleCandidates']=candidates
  if 'sourceImportedDependencies' in d:
   source_deps=d['sourceImportedDependencies'];require(type(source_deps) is list and len(source_deps)<=64,'GRAPH_SOURCE_IMPORTS')
   source_ids=[identity(x) for x in source_deps];require(len(set(source_ids))==len(source_ids) and set(source_ids)<=set(ids),'GRAPH_SOURCE_IMPORT_BINDING');metadata['sourceImportedDependencies']=source_deps
  for field in ('imports','optionalImports'):
   if field not in n:continue
   imports=n[field];require(type(imports) is list and len(imports)<=64,'GRAPH_IMPORT_BOUND');names=[]
   for item in imports:
    require(type(item) is dict and {'identifier','accessLevel'}<=set(item) and set(item)<={'identifier','accessLevel','importLocations'},'GRAPH_IMPORT_SCHEMA')
    identifier=item['identifier'];require(type(identifier) is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}',identifier) and item['accessLevel']=='public','GRAPH_IMPORT_TYPE');names.append(identifier)
    if field=='imports':require(identifier==name or identifier in {x.split(':')[1] for x in ids},'GRAPH_IMPORT_BINDING')
    if 'importLocations' in item:
     locations=item['importLocations'];require(type(locations) is list and len(locations)<=64,'GRAPH_IMPORT_LOCATION_BOUND')
     for location in locations:
      # linuNumber is the exact installed writer spelling, not a normalization.
      require(type(location) is dict and set(location)=={'bufferIdentifier','linuNumber','columnNumber'},'GRAPH_IMPORT_LOCATION_SCHEMA')
      require(all(type(location[k]) is int and 1<=location[k]<=1048576 for k in ('linuNumber','columnNumber')),'GRAPH_IMPORT_LOCATION_NUMBER')
      path(location['bufferIdentifier'],interface=extended and kind=='swift' and location['bufferIdentifier']==d.get('moduleInterfacePath'));require(location['bufferIdentifier'] in files or location['bufferIdentifier']==d.get('moduleInterfacePath') or location['bufferIdentifier']==d.get('moduleMapPath'),'GRAPH_IMPORT_LOCATION_BINDING')
   require(len(names)==len(set(names)),'GRAPH_IMPORT_DUPLICATE');metadata[field]=imports
  if 'linkLibraries' in n:
   libs=n['linkLibraries'];require(type(libs) is list and len(libs)<=64,'GRAPH_LINK_BOUND');names=[]
   for lib in libs:
    require(type(lib) is dict and set(lib)=={'linkName','isStatic','isFramework','shouldForceLoad'},'GRAPH_LINK_SCHEMA')
    require(type(lib['linkName']) is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}',lib['linkName']) and all(type(lib[k]) is bool for k in ('isStatic','isFramework','shouldForceLoad')),'GRAPH_LINK_TYPE');names.append(lib['linkName'])
    require(not(lib['isStatic'] and lib['isFramework']),'GRAPH_LINK_CONTRADICTION')
   require(len(names)==len(set(names)),'GRAPH_LINK_DUPLICATE');metadata['linkLibraries']=libs
  if not ismain and not prebuilt:
   origin=d['moduleInterfacePath'] if kind=='swift' else d['moduleMapPath'];output_root=outroots['sdk' if Path(origin).is_relative_to(Path(plan['sdk']['path'])) or extended and headers.get(origin,{}).get('declaration',{}).get('role')=='compiler-resource' else 'non_sdk'];require(Path(n['modulePath']).parent==Path(output_root),'GRAPH_OUTPUT_CLASS')
  role=recipe(args,kind,d,n['modulePath'],name);require(ismain or prebuilt or role['role']!='source_scan','GRAPH_MISSING_RECIPE')
  nodes[id]={'kind':kind,'name':name,'module_path':n['modulePath'],'dependencies':ids,'recipe':role,'source_files':files,'metadata':metadata,'library_level':n.get('libraryLevel')}
 require('swift:AIEngineeringNative' in nodes,'GRAPH_MAIN_MISSING')
 visited=set();active=set()
 def visit(id,depth):
  require(depth<=LIMITS['depth'],'GRAPH_DEPTH_BOUND');require(id in nodes,'GRAPH_MISSING_DEPENDENCY');require(id not in active,'GRAPH_CYCLE')
  if id in visited:return
  active.add(id)
  for dep in nodes[id]['dependencies']:visit(dep,depth+1)
  active.remove(id);visited.add(id)
 visit('swift:AIEngineeringNative',0);require(visited==set(nodes),'GRAPH_UNREACHABLE_NODE')
 require({'Foundation','CryptoKit','Darwin'}<={nodes[id]['name'] for id in nodes['swift:AIEngineeringNative']['dependencies']},'GRAPH_REQUIRED_IMPORTS')
 if extended:observation.bind_references(nodes)
 return {'schema':observation.SCHEMA if extended else 'SWIFT_SCAN_JSON_SUBSET/2','original_sha256':sha(raw),'nodes':nodes,'edges':edges,'complete_for_supplied_graph':True,'installed_dependency_completeness':'NOT_ESTABLISHED','recipes_executable':False,'publication_authority':False}
