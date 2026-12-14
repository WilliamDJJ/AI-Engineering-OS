"""Reviewed archive-free runtime tables, materialization and at-use verification."""
import io,json,os,stat,time,zipfile
from pathlib import Path
import stage_runtime_format as F
from stage_io import require,pinned,parse,sha,absolute_real,object_id,Releases,publish_manifest
from stage_errors import Owner
from stage_materialize import MAX,name
from stage_jobs import SINGLE_SCHEMA, snapshot
from stage_discovery_cache import directory as owned_directory
SINGLE_MATERIAL = "EXISTING_RUNTIME_MATERIALIZATION/3"
SCHEMA=F.CONTENTS
def admitted(value,profile,rows):
 require(type(value) is dict and set(value)=={'manifest','review','root','root_object'},'RUNTIME_INPUT_SCHEMA')
 for k in ('manifest','review'):require(type(value[k]) is dict and type(value[k].get('size')) is int and 0<value[k]['size']<=131072,'RUNTIME_EVIDENCE_BOUND')
 m=F.contents(parse(pinned(value['manifest'],rows)));r=parse(pinned(value['review'],rows))
 require(m['kind']==('synthetic' if profile=='source' else 'independently_reviewed_runtime'),'RUNTIME_PROVENANCE_KIND')
 require(type(r) is dict and set(r)=={'schema','manifest','kind','accepted','complete','provenance'} and r['schema']=='EXISTING_RUNTIME_REVIEW/2' and r['manifest']==value['manifest'] and r['kind']==m['kind'] and r['accepted'] is True and r['complete'] is True,'RUNTIME_REVIEW_BINDING')
 require(type(r['provenance']) is dict and set(r['provenance'])=={'path','size','sha256'} and type(r['provenance']['size']) is int and 0<r['provenance']['size']<=131072,'RUNTIME_PROVENANCE_REQUIRED');pinned(r['provenance'],rows)
 root=absolute_real(value['root']);s=root.stat(follow_symlinks=False)
 require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o022 and value['root_object']=={k:getattr(s,'st_'+k) for k in ('dev','ino','uid','mode')},'RUNTIME_ROOT_OBJECT')
 return m
def child_names(paths):
 children={}
 for path in paths:
  if path:
   parent,_,name=path.rpartition('/')
   children.setdefault(parent,[]).append(name)
 return {parent:sorted(names) for parent,names in children.items()}

def current(value,manifest,rows,end):
 require(time.monotonic()<end,'RUNTIME_ORIGINAL_END');root=absolute_real(value['root']);s=root.stat(follow_symlinks=False)
 require({k:getattr(s,'st_'+k) for k in ('dev','ino','uid','mode')}==value['root_object'],'RUNTIME_ROOT_REPLACED')
 directories=[];directory_names=F.input_directories(manifest)
 expected_paths=set(directory_names)|{f['path'] for f in manifest['files']}
 membership=child_names(expected_paths)
 for rel in directory_names:
  require(time.monotonic()<end,'RUNTIME_ORIGINAL_END');p=absolute_real(root/rel);st=p.stat(follow_symlinks=False)
  require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o022,'RUNTIME_DIRECTORY_OBJECT')
  children=membership.get(rel,[])
  require(directory_members(p,rows,end)==children,'RUNTIME_DIRECTORY_SET')
  require(object_id(p.stat(follow_symlinks=False))==object_id(st),'RUNTIME_DIRECTORY_REPLACED');directories.append(object_id(st))
 result=[]
 for i,f in enumerate(manifest['files']):
  require(time.monotonic()<end,'RUNTIME_ORIGINAL_END');p=absolute_real(root/f['path']);st=p.stat(follow_symlinks=False)
  require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==f['mode'],'RUNTIME_FILE_OBJECT')
  data=pinned({'path':str(p),'size':f['size'],'sha256':f['sha256']},rows,runtime_node=('input',i))
  require(object_id(p.stat(follow_symlinks=False))==object_id(st),'RUNTIME_FILE_REPLACED');result.append((f,data,object_id(st)))
 require({k:getattr(root.stat(follow_symlinks=False),'st_'+k) for k in value['root_object']}==value['root_object'],'RUNTIME_ROOT_REPLACED')
 return {'files':result,'directories':directories}
def planned_directories(roots, members):
    """Collect lexical ancestors of validated members within each declared root."""
    directories = {str(root) for root in roots}
    prefixes = tuple(root + '/' for root in directories)
    for member in members:
        require(member.startswith(prefixes), 'MATERIALIZATION_PATH_TYPE')
        parent = member.rpartition('/')[0]
        while parent not in directories:
            directories.add(parent)
            parent = parent.rpartition('/')[0]
    return directories


def layout(plan,manifest,rows):
 out=Path(plan['object']['output']);roots={k:out/k for k in F.ROLES};runtime=roots['runtime'];install=roots['install']
 expected={str(runtime/f['path']):('f',f['sha256'],f['mode']) for f in manifest['files']}
 py=next(f for f in manifest['files'] if f['path']=='python/bin/python3.12')
 expected[str(install/'bin/python3.12')]=('f',py['sha256'],0o755)
 cfg=('home = '+str(runtime/'python/bin')+'\ninclude-system-site-packages = false\nversion = 3.12.14\n').encode()
 extra={install/'pyvenv.cfg':(cfg,0o644)};names=set();total=sum(f['size'] for f in manifest['files'])+py['size']+len(cfg)
 wheel=plan['wheel'];require(type(wheel['size']) is int and 0<wheel['size']<=MAX['wheel_bytes'],'WHEEL_INPUT_BOUND')
 with zipfile.ZipFile(io.BytesIO(pinned(wheel,rows))) as z:
  require(len(z.infolist())<=MAX['members'],'MATERIALIZATION_MEMBER_BOUND')
  for item in z.infolist():
   n=name(item.filename);require(n not in names and not item.flag_bits&1 and (item.external_attr>>16)&0o170000 in (0,stat.S_IFREG,stat.S_IFDIR),'WHEEL_MEMBER_TYPE');names.add(n)
   if item.is_dir():continue
   total+=item.file_size;require(0<=item.file_size<=MAX['member_bytes'] and total<=MAX['expanded_bytes'],'MATERIALIZATION_BYTE_BOUND')
   dest=install/'bin'/Path(n).name if '.data/scripts/' in n else install/'lib/python3.12/site-packages'/n
   require(dest not in extra and str(dest) not in expected,'WHEEL_DESTINATION_COLLISION');extra[dest]=(z.read(item),0o755 if '.data/scripts/' in n else 0o644)
 for p,(data,mode) in extra.items():expected[str(p)]=('f',sha(data),mode)
 dirs=planned_directories(roots.values(),expected)
 for d in dirs:require(d not in expected,'MATERIALIZATION_PATH_TYPE');expected[d]=('d','',0o700)
 require(len(expected)<=MAX['files'],'MATERIALIZATION_NODE_BOUND')
 return roots,expected,extra
def anchors(plan):return {'runtime_manifest':plan['runtime']['manifest']['sha256'],'wheel':plan['wheel']['sha256'],'recipe':sha(Path(__file__).read_bytes())}
def records(roots,expected,ident):
 out=[]
 for role,root in roots.items():
  for text in sorted(p for p in expected if Path(p)==root or Path(p).is_relative_to(root)):
   p=Path(text);kind,value,mode=expected[text];rel=str(p.relative_to(root));rel='' if rel=='.' else rel
   out.append({'root':role,'relative':rel,'path':text,'kind':kind,'expected':value,'mode':mode,'identity':ident(p)})
 return out
def selected_template(plan):
 # Object admission pins the seed sources. Descriptor 4 separately pins the template
 # that will be rendered after the new physical objects have acquired their IDs.
 return plan.get('materialization_template',plan['object']['sources']['template'])

def descriptor_header(manifest):
 return F.HEADER if manifest['schema']==F.LEGACY_CONTENTS else F.PARENT_HEADER

# The seed in stage_object identifies a different, independently reviewed input.
LEGACY_NATIVE_TEMPLATE = 'ee3739a55ff975f37b843a6d569ee47ca1abe2d42a44dc6607a4ffb94c88fd5d'
NATIVE_TEMPLATE_RELEASES = ('1.1.53', '1.1.54', '1.1.55', '1.1.56')
NATIVE_TEMPLATE_SHA256 = '7adbd946187ccc082241a22a3746c8d02b47b788855a464dc62dd9651b8416ee'
# The original four releases share one materialization template.
NATIVE_TEMPLATE_DIGESTS = {
    **dict.fromkeys(NATIVE_TEMPLATE_RELEASES, NATIVE_TEMPLATE_SHA256),
    **dict.fromkeys(('1.1.57','1.1.58','1.1.59','1.1.61'), 'ed31a87ea4947c4de17ac52982e499d0c047ee89b8c34b0e537a3021cc967aa6'),
}
TEMPLATE_MEMBER = 'bridge/mac_local/data/native/NativePrestart.swift'


def verify_template(plan, manifest, roots, expected, extra, rows):
    complete = manifest['schema'] == F.CONTENTS
    core = plan['object']
    new_native = core.get('profile') == 'native15' and core.get('package_version') in ('1.1.57','1.1.58','1.1.59','1.1.61')
    if plan.get('schema') == SINGLE_SCHEMA:
        require(complete and core['package_version']==plan['package_version']
                and plan['package_version'] in ('1.1.58','1.1.59','1.1.61')
                and core['sources']['template']['sha256'] != selected_template(plan)['sha256'],
                'SINGLE_SOURCE_RELEASE_TEMPLATE')
    if new_native:
        require(complete, 'MATERIALIZED_TEMPLATE_SELECTION')
    require(('materialization_template' in plan) == complete, 'MATERIALIZED_TEMPLATE_SELECTION')
    template = selected_template(plan)
    member = roots['install'] / 'lib/python3.12/site-packages' / TEMPLATE_MEMBER
    if complete:
        require(type(template) is dict and type(template.get('size')) is int
                and 0 < template['size'] <= 65536, 'MATERIALIZED_TEMPLATE_BINDING')
        template_bytes = pinned(template, rows)
        require(extra.get(member) == (template_bytes, 0o644), 'MATERIALIZED_TEMPLATE_BINDING')
        if plan['object']['profile'] == 'native15':
            version = plan['object']['package_version']
            require(plan['package_version'] == version, 'MATERIALIZED_TEMPLATE_BINDING')
            if version in NATIVE_TEMPLATE_DIGESTS:
                require(template['sha256'] == NATIVE_TEMPLATE_DIGESTS[version], 'MATERIALIZED_TEMPLATE_BINDING')
                wheel_name = f'ai_engineering_os-{version}-py3-none-any.whl'
                require(Path(plan['wheel']['path']).name == wheel_name, 'MATERIALIZED_TEMPLATE_BINDING')
                # Signed plan formats bind the released source and wheel here,
                # before a reviewer can authorize their exact effects.
                if new_native or 'release_manifest' in plan or plan.get('schema') != 'INTEGRATED_STAGING_INPUT/2':
                    ref = plan.get('release_manifest')
                    require(type(ref) is dict and type(ref.get('size')) is int
                            and 0 < ref['size'] <= 1048576, 'MATERIALIZED_RELEASE_BOUND')
                    release = parse(pinned(ref, rows))
                    require(type(release) is dict and release.get('version') == version
                            and type(release.get('source_files')) is dict and type(release.get('artifacts')) is dict
                            and release['source_files'].get(TEMPLATE_MEMBER) == template['sha256']
                            and release['artifacts'].get('dist/' + wheel_name) == plan['wheel']['sha256'],
                            'MATERIALIZED_RELEASE_BINDING')
            else:
                require(template['sha256'] == LEGACY_NATIVE_TEMPLATE, 'MATERIALIZED_TEMPLATE_BINDING')
    require(expected.get(str(member)) == ('f', template['sha256'], 0o644), 'MATERIALIZED_TEMPLATE_BINDING')
    return template


def preflight(plan,manifest,rows):
 roots,expected,extra=layout(plan,manifest,rows)
 template=verify_template(plan,manifest,roots,expected,extra,rows)
 # Both roots can occupy separate volumes. Every identity component keeps its full width.
 suffix=':'+str(2**64-1)+':'+str(2**63-1)+':999999999'
 def maximum_identity(path):
  return ('1' if path.is_relative_to(roots['runtime']) else '2')*32+suffix
 F.descriptor(roots,records(roots,expected,maximum_identity),anchors(plan),header=descriptor_header(manifest))
 # Exact future path spellings, conservative fixed-width identities/objects.
 entry=Path(plan['object']['output'])/'entry'
 ref=lambda n,size:{'path':str(entry/n),'size':size,'sha256':'0'*64}
 source={'schema':'SAVED_NATIVE_SOURCE/1','template':template,'native':ref('NativePrestart.swift',65536),'main':ref('main.swift',65536)}
 objects={'schema':'RUNTIME_INPUT_OBJECTS/2','manifest_sha256':plan['runtime']['manifest']['sha256'],'nodes':[[i,*([2**64-1]*6)] for i in range(len(manifest['files']))],'directories':[[i,*([2**64-1]*6)] for i in range(len(F.input_directories(manifest)))]}
 candidate={'schema':F.MATERIAL,'runtime':plan['runtime'],'wheel':plan['wheel'],'input_objects':objects,'sources':source,'descriptor':ref('runtime.prestart',131072),'owner_uid':plan['owner_uid'],'synthetic':plan['object']['profile']=='source','installation_admitted':False}
 if plan.get('schema')==SINGLE_SCHEMA:
  widest={key:2**64-1 for key in F.OBJECT_FIELDS}
  direct={k:widest[k] for k in ('dev','ino','uid','mode')}
  candidate.update(schema=SINGLE_MATERIAL,cli_source={'schema':'WHEEL_CLI_SOURCE/1',
      'directories':{'entry':direct,'cli_source':direct},
      'files':dict.fromkeys(('descriptor','native','main','joined'),widest),
      'parts':[source['native'],source['main']],'wheel':plan['wheel'],'template':template,
      'descriptor':candidate['descriptor'],'joined':ref('cli-source/main.swift',65536)})
 require(len(json.dumps(candidate,separators=(',',':')).encode())+1<=131072,'MATERIALIZATION_BUDGET_BOUND')
 return roots,expected,extra
def materialize(plan,scratch,rows):
 from stage_native import identity
 from stage_discovery import source_inputs
 core=plan['object'];entry=Path(core['output'])/'entry';out=entry.parent;end=scratch.end
 m=admitted(plan['runtime'],core['profile'],rows);roots,planned,extra=preflight(plan,m,rows);inputs=current(plan['runtime'],m,rows,end);expected={}
 def directory(p):
  scratch.verify()
  if p==out:return
  if p not in expected:
   if p.parent!=out and p.parent not in expected:directory(p.parent)
   os.mkdir(p,0o700);expected[p]=('d','',0o700)
  require(absolute_real(p)==p and p.is_dir() and not p.is_symlink(),'MATERIALIZED_DIRECTORY')
 def write(p,data,mode,parent_fd=None):
  require(time.monotonic()<end,'MATERIALIZATION_ORIGINAL_END');scratch.verify()
  if parent_fd is None and p.parent not in (entry,out) and p.parent not in expected:directory(p.parent)
  errors=Owner();owned=Releases(errors)
  try:
   parent=absolute_real(p.parent)
   fdp=parent_fd if parent_fd is not None else owned.own('materialization_parent',os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW),os.close)
   before={k:getattr(os.fstat(fdp),'st_'+k) for k in ('dev','ino','uid','mode')}
   if parent_fd is not None:require(before=={k:getattr(parent.stat(follow_symlinks=False),'st_'+k) for k in before},'CLI_SOURCE_DIRECTORY')
   fd=owned.own('materialization_file',os.open(p.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode,dir_fd=fdp),os.close)
   os.fchmod(fd,mode);at=0
   while at<len(data):
    require(time.monotonic()<end,'MATERIALIZATION_ORIGINAL_END');n=os.write(fd,data[at:at+65536]);require(n>0,'MATERIALIZATION_SHORT_WRITE');at+=n
   os.fsync(fd);s=os.fstat(fd);require(s.st_nlink==1 and s.st_uid==os.getuid() and object_id(p.stat(follow_symlinks=False))==object_id(s),'MATERIALIZATION_REPLACED')
   require(before=={k:getattr(parent.stat(follow_symlinks=False),'st_'+k) for k in before},'MATERIALIZATION_PARENT_REPLACED')
  except BaseException as e:errors.capture('existing_runtime_copy',e)
  finally:owned.all();rows.extend(owned.rows)
  errors.raise_original();expected[p]=('f',sha(data),mode)
  return object_id(s)
 for f,data,_ in inputs['files']:write(roots['runtime']/f['path'],data,f['mode'])
 py=next(data for f,data,_ in inputs['files'] if f['path']=='python/bin/python3.12');write(roots['install']/'bin/python3.12',py,0o755)
 for p,(data,mode) in extra.items():write(p,data,mode)
 require({str(k):v for k,v in expected.items()}==planned,'MATERIALIZATION_PLANNED_SET')
 original=F.objects(inputs,plan['runtime']['manifest']['sha256'])
 require(original==F.objects(current(plan['runtime'],m,rows,end),plan['runtime']['manifest']['sha256']),'RUNTIME_INPUT_REPLACED')
 template=roots['install']/'lib/python3.12/site-packages/bridge/mac_local/data/native/NativePrestart.swift'
 require(template in expected and expected[template][1]==selected_template(plan)['sha256'],'MATERIALIZED_TEMPLATE_BINDING')
 descriptor=F.descriptor(roots,records(roots,planned,identity),anchors(plan),header=descriptor_header(m));F.parse_descriptor(descriptor,roots,anchors(plan))
 created={'descriptor':write(entry/'runtime.prestart',descriptor,0o600)}
 native=pinned(selected_template(plan),rows).replace(b'@DESCRIPTOR_SHA@',sha(descriptor).encode()).replace(b'@OWNER_UID@',str(plan['owner_uid']).encode());main=pinned(core['sources']['main'],rows)
 created['native']=write(entry/'NativePrestart.swift',native,0o600);created['main']=write(entry/'main.swift',main,0o600)
 def ref(p):b=p.read_bytes();return {'path':str(p),'size':len(b),'sha256':sha(b)}
 sources={'schema':'SAVED_NATIVE_SOURCE/1','template':selected_template(plan),'native':ref(entry/'NativePrestart.swift'),'main':ref(entry/'main.swift')};source_inputs(sources,rows)
 result={'schema':F.MATERIAL,'runtime':plan['runtime'],'wheel':plan['wheel'],'input_objects':original,'sources':sources,'descriptor':ref(entry/'runtime.prestart'),'owner_uid':plan['owner_uid'],'synthetic':core['profile']=='source','installation_admitted':False}
 if plan.get('schema')==SINGLE_SCHEMA:
  _verify_material(plan,result,rows,end)
  scratch.verify()
  errors=Owner();dirs=Releases(errors)
  try:
   efd=scratch.fds['entry']
   os.mkdir('cli-source',0o700,dir_fd=efd)
   dfd=dirs.own('cli_source_directory',os.open('cli-source',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=efd),os.close)
   parent_ids=source_directories(entry)
   require(owned_directory(os.fstat(efd))==parent_ids['entry'] and owned_directory(os.fstat(dfd))==parent_ids['cli_source'],'CLI_SOURCE_DIRECTORY')
   joined=native+main
   require(len(joined)<=65536 and time.monotonic()<end,'CLI_SOURCE_BOUND')
   created['joined']=write(entry/'cli-source/main.swift',joined,0o600,parent_fd=dfd)
   os.fsync(dfd)
   result.update(schema=SINGLE_MATERIAL,cli_source=source_binding(plan,result,rows,end))
   require(result['cli_source']['files']==created and result['cli_source']['directories']==parent_ids,'CLI_SOURCE_REPLACED')
   scratch.verify()
  except BaseException as error:errors.capture('join_wheel_cli_source',error)
  finally:dirs.all();rows.extend(dirs.rows)
  errors.raise_original()
 require(len(json.dumps(result,separators=(',',':')).encode())+1<=131072,'MATERIALIZATION_MANIFEST_BOUND')
 return result,publish_manifest(result,entry/'runtime-materialization.json',rows,compact=True)
def directory_members(path,rows,end):
 errors=Owner();owned=Releases(errors);names=None
 try:
  fd=owned.own('materialized_inventory_directory',os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW),os.close);before=object_id(os.fstat(fd))
  iterator=owned.own('materialized_inventory_iterator',os.scandir(fd),lambda x:x.close());names=[]
  for x in iterator:
   require(time.monotonic()<end,'RUNTIME_ORIGINAL_END')
   require(len(names)<MAX['files'],'MATERIALIZATION_NODE_BOUND');names.append(x.name)
  require(before==object_id(os.fstat(fd))==object_id(Path(path).stat(follow_symlinks=False)),'MATERIALIZATION_DIRECTORY_CHANGED')
 except BaseException as e:errors.capture('materialized_inventory',e)
 finally:owned.all();rows.extend(owned.rows)
 errors.raise_original();return sorted(names)
def _verify_material(plan,m,rows,end):
 from stage_native import identity
 from stage_discovery import source_inputs
 require(type(m) is dict and m.get('schema')==F.MATERIAL,'MATERIALIZATION_VERSION')
 require(set(m)=={'schema','runtime','wheel','input_objects','sources','descriptor','owner_uid','synthetic','installation_admitted'} and m['runtime']==plan['runtime'] and m['wheel']==plan['wheel'] and m['owner_uid']==plan['owner_uid'] and m['synthetic'] is (plan['object']['profile']=='source') and m['installation_admitted'] is False,'MATERIALIZATION_INPUT_BINDING')
 manifest=admitted(plan['runtime'],plan['object']['profile'],rows);F.check_objects(m['input_objects'],len(manifest['files']),plan['runtime']['manifest']['sha256'],len(F.input_directories(manifest)))
 require(m['input_objects']==F.objects(current(plan['runtime'],manifest,rows,end),plan['runtime']['manifest']['sha256']),'RUNTIME_INPUT_REPLACED')
 entry=Path(plan['object']['output'])/'entry'
 require(type(m['descriptor']['size']) is int and 0<m['descriptor']['size']<=131072,'RUNTIME_DESCRIPTOR_BOUND')
 require(m['descriptor']['path']==str(entry/'runtime.prestart') and m['sources']['template']==selected_template(plan) and m['sources']['native']['path']==str(entry/'NativePrestart.swift') and m['sources']['main']['path']==str(entry/'main.swift'),'MATERIALIZED_SOURCE_PATH')
 source_inputs(m['sources'],rows);descriptor=pinned(m['descriptor'],rows);template=pinned(selected_template(plan),rows)
 require(pinned(m['sources']['native'],rows)==template.replace(b'@DESCRIPTOR_SHA@',sha(descriptor).encode()).replace(b'@OWNER_UID@',str(plan['owner_uid']).encode()),'MATERIALIZED_SOURCE_BINDING')
 require(m['sources']['main']['sha256']==plan['object']['sources']['main']['sha256'],'MATERIALIZED_MAIN_BINDING')
 roots,expected,extra=layout(plan,manifest,rows);verify_template(plan,manifest,roots,expected,extra,rows);require(descriptor.split(b'\n',1)[0]==descriptor_header(manifest).encode(),'RUNTIME_DESCRIPTOR_VERSION');nodes=F.parse_descriptor(descriptor,roots,anchors(plan))
 require({r['path']:(r['kind'],r['expected'],r['mode']) for r in nodes}==expected,'MATERIALIZATION_EXPECTED_SET')
 observed_ids={}
 membership=child_names(n['path'] for n in nodes)
 for i,r in enumerate(nodes):
  require(time.monotonic()<end,'MATERIALIZATION_ORIGINAL_END');p=absolute_real(r['path']);st=p.stat(follow_symlinks=False)
  require(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==r['mode'] and (current_id:=identity(p))==r['identity'],'MATERIALIZATION_OBJECT_CHANGED')
  if plan.get('schema')==SINGLE_SCHEMA:observed_ids[p]=current_id
  if r['kind']=='f':require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and sha(pinned({'path':str(p),'size':st.st_size,'sha256':r['expected']},rows,runtime_node=('output',i)))==r['expected'],'MATERIALIZATION_FILE_CHANGED')
  else:
   require(stat.S_ISDIR(st.st_mode),'MATERIALIZATION_TYPE')
   children=membership.get(str(p),[])
   require(directory_members(p,rows,end)==children,'MATERIALIZATION_DIRECTORY_SET')
  require(object_id(p.stat(follow_symlinks=False))==object_id(st),'MATERIALIZATION_OBJECT_CHANGED')
 if plan.get('schema')==SINGLE_SCHEMA:
  regenerated=F.descriptor(roots,records(roots,expected,observed_ids.__getitem__),anchors(plan),header=descriptor_header(manifest))
  require(regenerated==descriptor and time.monotonic()<end,'CLI_DESCRIPTOR_REPLAY')
 return True


def source_directories(entry):
    result = {}
    for label,path in (('entry',entry),('cli_source',entry/'cli-source')):
        st = absolute_real(path).stat(follow_symlinks=False)
        result[label] = owned_directory(st)
    return result


def source_binding(plan, material, rows, end):
    from stage_discovery import source_inputs
    require(time.monotonic()<end and material['owner_uid']==plan['owner_uid']==os.getuid()==os.geteuid(),
            'CLI_SOURCE_OWNER_OR_END')
    source_inputs(plan['object']['sources'],rows)
    entry = Path(plan['object']['output'])/'entry'
    directory = entry/'cli-source'
    parents = source_directories(entry)
    require(directory_members(directory,rows,end)==['main.swift'], 'CLI_SOURCE_MEMBERS')
    objects = {}
    data = {}
    paths = {'descriptor':entry/'runtime.prestart','native':entry/'NativePrestart.swift',
             'main':entry/'main.swift','joined':directory/'main.swift'}
    for key,path in paths.items():
        data[key],obj = snapshot(path,131072 if key=='descriptor' else 65536,rows,with_identity=True)
        require(obj['uid']==plan['owner_uid'] and stat.S_IMODE(obj['mode'])==0o600, 'CLI_SOURCE_MODE')
        objects[key] = obj
    descriptor = material['descriptor']
    guard = material['sources']['native']
    stub = material['sources']['main']
    for key,reference in (('descriptor',descriptor),('native',guard),('main',stub)):
        require(reference=={'path':str(paths[key]),'size':len(data[key]),'sha256':sha(data[key])},'CLI_SOURCE_INPUT')
    template = pinned(selected_template(plan),rows)
    derived = template.replace(b'@DESCRIPTOR_SHA@',sha(data['descriptor']).encode()).replace(b'@OWNER_UID@',str(plan['owner_uid']).encode())
    require(data['native']==derived and data['main']==b'NativePrestart.main(desktop:false)\n'
            and data['joined']==derived+data['main'], 'CLI_SOURCE_BYTES')
    require(directory_members(directory,rows,end)==['main.swift'] and source_directories(entry)==parents
            and all(object_id(absolute_real(path).stat(follow_symlinks=False))==objects[k] for k,path in paths.items())
            and time.monotonic()<end, 'CLI_SOURCE_REPLACED')
    return {'schema':'WHEEL_CLI_SOURCE/1','directories':parents,'files':objects,'parts':[guard,stub],
            'wheel':plan['wheel'],'template':selected_template(plan),'descriptor':descriptor,
            'joined':{'path':str(paths['joined']),'size':len(data['joined']),'sha256':sha(data['joined'])}}


def verify(plan, material, rows, end):
    if plan.get('schema')!=SINGLE_SCHEMA:
        return _verify_material(plan,material,rows,end)
    require(type(material) is dict and material.get('schema')==SINGLE_MATERIAL and 'cli_source' in material,
            'CLI_MATERIALIZATION_VERSION')
    original = {k:v for k,v in material.items() if k!='cli_source'}
    original['schema'] = F.MATERIAL
    _verify_material(plan,original,rows,end)
    require(source_binding(plan,original,rows,end)==material['cli_source'], 'CLI_SOURCE_REPLACED')
    return True
