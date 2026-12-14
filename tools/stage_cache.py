"""Finite descriptor-relative cache checkpoints inside the existing operation.
The object/aggregate limits are checked at each checkpoint, not a filesystem
quota during command execution. No peak-occupancy guarantee is implied.
"""
import hashlib,json,os,re,stat
from pathlib import Path
from stage_io import require,Releases
from stage_errors import Owner
SCHEMA='OWNED_CACHE_NAMESPACE/2'
LIMITS={'max_objects':64,'max_depth':4,'max_bytes':16777216,'max_file_bytes':16777216,'max_scans':6}
def contract(entry,nodes=()):
 return {'schema':SCHEMA,'root':str(Path(entry)/'module-cache'),**LIMITS,
         'nodes':list(nodes),'mode':'precreated_single_mutable_file',
         'enforcement':'pre_and_post_collected_job','peak_occupancy':'NOT_MEASURED'}
def validate(value,entry):
 if type(value) is dict and value.get('schema') in PUBLICATION_SCHEMAS:return validate_publication(value,entry)
 require(type(value) is dict and set(value)==set(contract(entry)) and type(value['nodes']) is list and value==contract(entry,value['nodes']),'CACHE_CONTRACT')
 nodes=value['nodes'];require(len(nodes)<64,'CACHE_OBJECT_BOUND');paths={};order=[]
 for n in nodes:
  require(type(n) is dict and set(n)=={'path','kind'} and n['kind'] in ['directory','regular'] and type(n['path']) is str,'CACHE_NODE_SCHEMA')
  parts=n['path'].split('/')
  require(1<=len(parts)<=4 and all(re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',p) and p not in ['.','..'] for p in parts),'CACHE_COMPONENT')
  require(n['path'] not in paths,'CACHE_DUPLICATE')
  require(len(parts)==1 or paths.get('/'.join(parts[:-1]))=='directory','CACHE_PARENT')
  paths[n['path']]=n['kind'];order.append((len(parts),n['path']))
 require(order==sorted(order),'CACHE_NODE_ORDER')
 require(sum(n['kind']=='regular' for n in nodes)<=1,'CACHE_SINGLE_MUTABLE_FILE')
 return value
def identity(s):
 return {k:getattr(s,'st_'+k) for k in ['dev','ino','uid','mode','nlink','size','mtime_ns','ctime_ns']}
class Checkpoints:
 def __init__(self,entry,common,rows):
  self.root=Path(entry)/'module-cache';self.contract=validate(common['cache'],entry)
  self.rows=rows;self.root_identity=None;self.node_identities=None;self.scans=[];self.previous=None;self.generators={};self.publication=self.contract['schema'] in PUBLICATION_SCHEMAS
 def _prepare(self,fd,owned,errors):
  for n in self.contract['nodes']:
   acquired=[];parent=fd
   try:
    parts=n['path'].split('/')
    for part in parts[:-1]:
     parent=owned.own('cache:prepare-parent:'+n['path'],os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent),os.close);acquired.append(owned.slots[-1])
    if n['kind']=='directory':os.mkdir(parts[-1],0o700,dir_fd=parent)
    else:
     child=owned.own('cache:prepare-file:'+n['path'],os.open(parts[-1],os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent),os.close);acquired.append(owned.slots[-1])
     s=os.fstat(child);require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and s.st_size==0,'CACHE_PREPARED_FILE')
   except BaseException as e:errors.capture('cache_prepare',e);raise
   finally:
    for slot in reversed(acquired):owned.release(slot)
   errors.raise_original()
 def scan(self,context=None):
  require(len(self.scans)<LIMITS['max_scans'],'CACHE_SCAN_BOUND')
  errors=Owner();owned=Releases(errors);items=[];seen=set();total=0
  expected={'.':'directory',**{n['path']:n['kind'] for n in self.contract['nodes']}}
  if self.publication:
   require(type(context) is dict,'CACHE_PHASE_CONTEXT');validate_context(context,len(self.scans))
   expected.update({f['final']:'regular' for f in self.contract['families']})
   expected.update({f['final']+'.timestamp':'regular' for f in self.contract['families'] if f['timestamp']=='final-timestamp'})
  def own(name,fd):
   return owned.own('cache:'+name,fd,os.close)
  def visit(fd,relative,depth):
   nonlocal total
   before=os.fstat(fd);require(stat.S_ISDIR(before.st_mode) and before.st_uid==os.getuid() and not before.st_mode&0o022,'CACHE_DIRECTORY_OBJECT')
   key=(before.st_dev,before.st_ino);require(key not in seen,'CACHE_ALIAS');seen.add(key)
   items.append({'path':relative or '.','kind':'directory','object':identity(before)})
   require(len(items)<=LIMITS['max_objects'],'CACHE_OBJECT_BOUND')
   it=owned.own('cache:scandir:'+relative,os.scandir(fd),lambda x:x.close())
   iterator_slot=owned.slots[-1]
   try:
    names=[]
    for e in it:
     require(len(names)<LIMITS['max_objects'],'CACHE_OBJECT_BOUND');names.append(e.name)
   except BaseException as e:errors.capture('cache_iteration',e);raise
   finally:owned.release(iterator_slot)
   errors.raise_original()
   for name in sorted(names):
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name) is not None and name not in ['.','..'],'CACHE_COMPONENT')
    require(depth+1<=LIMITS['max_depth'],'CACHE_DEPTH_BOUND')
    s=os.stat(name,dir_fd=fd,follow_symlinks=False);rel=relative+'/'+name if relative else name
    require(stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode),'CACHE_NODE_TYPE')
    require(expected.get(rel)==('directory' if stat.S_ISDIR(s.st_mode) else 'regular'),'CACHE_NAMESPACE')
    require(s.st_uid==os.getuid() and not s.st_mode&0o022,'CACHE_NODE_OWNER')
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
    if stat.S_ISDIR(s.st_mode):flags|=os.O_DIRECTORY
    child=own(rel,os.open(name,flags,dir_fd=fd));slot=owned.slots[-1]
    try:
     require(identity(s)==identity(os.fstat(child)),'CACHE_SUBSTITUTED')
     if stat.S_ISDIR(s.st_mode):visit(child,rel,depth+1)
     else:
      require(s.st_nlink==1,'CACHE_HARDLINK')
      require(0<=s.st_size<=LIMITS['max_file_bytes'],'CACHE_FILE_BOUND')
      total+=s.st_size;require(total<=LIMITS['max_bytes'],'CACHE_TOTAL_BOUND')
      key=(s.st_dev,s.st_ino);require(key not in seen,'CACHE_ALIAS');seen.add(key)
      item={'path':rel,'kind':'regular','object':identity(s)}
      if self.publication:
       require(s.st_size>0 or rel.endswith('.timestamp'),'CACHE_EMPTY_MODULE')
       digest=hashlib.sha256();remaining=s.st_size
       while remaining:
        data=os.read(child,min(65536,remaining));require(bool(data),'CACHE_SHORT_READ');digest.update(data);remaining-=len(data)
       require(os.read(child,1)==b'','CACHE_GREW');item['sha256']=digest.hexdigest()
      items.append(item)
      require(len(items)<=LIMITS['max_objects'],'CACHE_OBJECT_BOUND')
     require(identity(s)==identity(os.fstat(child))==identity(os.stat(name,dir_fd=fd,follow_symlinks=False)),'CACHE_SUBSTITUTED')
    except BaseException as e:errors.capture('cache_visit:'+rel,e);raise
    finally:owned.release(slot)
    errors.raise_original()
   require(identity(before)==identity(os.fstat(fd)),'CACHE_CHANGED_DURING_SCAN')
  try:
   if not self.scans:self.root.mkdir(mode=0o700)
   s=self.root.lstat();require(stat.S_ISDIR(s.st_mode),'CACHE_ROOT_ALIAS')
   fd=own('.',os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC))
   require(identity(s)==identity(os.fstat(fd)),'CACHE_ROOT_SUBSTITUTED')
   stable={k:identity(s)[k] for k in ['dev','ino','uid','mode']}
   if self.root_identity is None:self.root_identity=stable;self._prepare(fd,owned,errors)
   require(self.root_identity==stable,'CACHE_ROOT_SUBSTITUTED')
   visit(fd,'',0)
   require(identity(os.fstat(fd))==identity(self.root.lstat()),'CACHE_ROOT_SUBSTITUTED')
   if self.publication:
    actual={x['path']:x['kind'] for x in items};dirs={k:v for k,v in expected.items() if v=='directory'}
    require(all(actual.get(k)==v for k,v in dirs.items()),'CACHE_DIRECTORY_MISSING')
    if not self.scans:require(actual==dirs,'CACHE_FINAL_MUST_START_ABSENT')
   else:require({x['path']:x['kind'] for x in items}==expected,'CACHE_NAMESPACE')
   ids={x['path']:{k:x['object'][k] for k in ['dev','ino','uid','mode','nlink']} for x in items}
   if self.publication:ids={k:{q:v[q] for q in ['dev','ino','uid','mode']} for k,v in ids.items() if expected[k]=='directory'}
   if self.node_identities is None:self.node_identities=ids
   require(self.node_identities==ids,'CACHE_REPLACED_OBJECT')
   if self.publication:self._publication_transition(items,context)
  except BaseException as e:errors.capture('cache_checkpoint',e)
  finally:owned.all()
  self.rows.extend(owned.rows);errors.raise_original()
  result={'schema':'CACHE_CHECKPOINT/2','sequence':len(self.scans),'root':self.root_identity,
          'objects':len(items),'directories':sum(x['kind']=='directory' for x in items),
          'files':sum(x['kind']=='regular' for x in items),'bytes':total,
          'inventory_sha256':hashlib.sha256(json.dumps(items,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
          'namespace_sha256':hashlib.sha256(json.dumps(self.contract['nodes'],separators=(',',':')).encode()).hexdigest(),
          'max_depth':max((0 if x['path']=='.' else len(x['path'].split('/'))) for x in items),
          'acquisitions':len(owned.rows),'release_once':all(x['state']=='RELEASED' and x['attempts']==1 for x in owned.rows),
          'peak_occupancy':'NOT_MEASURED'}
  if self.publication:
   result.update(schema=checkpoint_schema(self.contract),namespace_sha256=cache_digest(self.contract),context=context,inventory=items,generators=dict(self.generators),semantic_status='STRUCTURAL_ONLY')
  self.scans.append(result);return result

def validate_result(value,scans,entry):
 validate(value,entry)
 if value['schema'] in PUBLICATION_SCHEMAS:return validate_publication_result(value,scans,entry)
 require(type(scans) is list and len(scans)==LIMITS['max_scans'],'CACHE_CHECKPOINT_COUNT')
 keys={'schema','sequence','root','objects','directories','files','bytes','inventory_sha256','namespace_sha256','max_depth','acquisitions','release_once','peak_occupancy'}
 first=None;nodes=value['nodes'];directories=1+sum(n['kind']=='directory' for n in nodes);files=sum(n['kind']=='regular' for n in nodes)
 preparation=sum(len(n['path'].split('/'))-1+(n['kind']=='regular') for n in nodes)
 for i,x in enumerate(scans):
  require(type(x) is dict and set(x)==keys and x['schema']=='CACHE_CHECKPOINT/2' and type(x['sequence']) is int and x['sequence']==i,'CACHE_CHECKPOINT_SCHEMA')
  require(all(type(x[k]) is int for k in ['objects','directories','files','bytes','max_depth','acquisitions']),'CACHE_CHECKPOINT_TYPES')
  require(x['objects']==directories+files<=64 and x['directories']==directories and x['files']==files and 0<=x['bytes']<=16777216 and x['max_depth']==max([0]+[len(n['path'].split('/')) for n in nodes]) and x['acquisitions']==2*directories+files+(preparation if i==0 else 0),'CACHE_CHECKPOINT_BOUND')
  require(type(x['root']) is dict and set(x['root'])=={'dev','ino','uid','mode'} and x['root']['uid']==os.getuid(),'CACHE_CHECKPOINT_ROOT')
  if first is None:first=x['root']
  require(x['root']==first and x['release_once'] is True and x['peak_occupancy']=='NOT_MEASURED' and type(x['inventory_sha256']) is str and re.fullmatch('[0-9a-f]{64}',x['inventory_sha256']) is not None and x['namespace_sha256']==hashlib.sha256(json.dumps(nodes,separators=(',',':')).encode()).hexdigest(),'CACHE_CHECKPOINT_BINDING')
 return True



# Version 3 is an explicit publication contract. Version 2 above retains its
# precreated fixed-object meaning. Names are generated from closed templates,
# never caller-supplied regular expressions or a subtree write capability.
PUBLICATION_SCHEMA='OWNED_CACHE_NAMESPACE/3'
MODULE_PUBLICATION_SCHEMA='OWNED_CACHE_NAMESPACE/4'
PUBLICATION_SCHEMAS=(PUBLICATION_SCHEMA,MODULE_PUBLICATION_SCHEMA)
SWIFT_SOURCE_ROLES={'Swift':'swift_module','Darwin':'darwin_module','Foundation':'foundation_module','CryptoKit':'cryptokit_module'}
def checkpoint_schema(v):return 'CACHE_CHECKPOINT/'+v['schema'].rsplit('/',1)[1]
def module_publication_contract(entry,nodes,families):
 v=publication_contract(entry,nodes,families);v['schema']=MODULE_PUBLICATION_SCHEMA;return v
def cache_digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def publication_contract(entry,nodes,families):
 return {'schema':PUBLICATION_SCHEMA,'root':str(Path(entry)/'module-cache'),**LIMITS,'nodes':nodes,'families':families,'mode':'declared_publication','enforcement':'pre_and_post_collected_job','peak_occupancy':'NOT_MEASURED','aggregate_guarantee':'CHECKPOINT_ONLY','semantic_status':'STRUCTURAL_ONLY','native_admission':False}
def validate_publication(v,entry):
 extended=type(v) is dict and v.get('schema')==MODULE_PUBLICATION_SCHEMA
 constructor=module_publication_contract if extended else publication_contract
 require(type(v) is dict and type(v.get('nodes')) is list and type(v.get('families')) is list and v==constructor(entry,v['nodes'],v['families']) and v.get('native_admission') is False,'PUBLICATION_CONTRACT')
 # Reuse the fixed grammar/order/parent validation for directories alone.
 validate(contract(entry,v['nodes']),entry)
 require(all(n['kind']=='directory' for n in v['nodes']),'PUBLICATION_DIRECTORIES_ONLY')
 dirs={n['path'] for n in v['nodes']};names=set()
 require(1<=len(v['families'])<=16,'PUBLICATION_FAMILY_BOUND')
 for f in v['families']:
  require(type(f) is dict and set(f)==({'module','final','publish_jobs','temporary','lock','timestamp','evidence','kind','source_role'} if extended else {'module','final','publish_jobs','temporary','lock','timestamp','evidence'}),'PUBLICATION_FAMILY_SCHEMA')
  require(type(f['module']) is str and re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,63}',f['module']) is not None,'PUBLICATION_MODULE')
  swift=extended and f['kind']=='swift_module'
  if extended:
   require(f['kind'] in ('clang_pcm','swift_module'),'PUBLICATION_KIND')
   require(f['source_role'] in SWIFT_SOURCE_ROLES.values() and (not swift or SWIFT_SOURCE_ROLES.get(f['module'])==f['source_role']),'PUBLICATION_SOURCE_ROLE')
  final=f['final']
  if extended:require(type(final) is str and not Path(final).is_absolute() and str(Path(final))==final and all(p not in ('.','..') for p in final.split('/')),'PUBLICATION_PARENT')
  require(type(final) is str and len(final.split('/'))<=4 and str(Path(final).parent) in (dirs|{'.'} if swift else dirs),'PUBLICATION_PARENT')
  require(re.fullmatch(re.escape(f['module'])+r'-[A-Z0-9]{1,32}[.]'+('swiftmodule' if swift else 'pcm'),Path(final).name) is not None,'PUBLICATION_FINAL')
  require(final not in names and final not in dirs,'PUBLICATION_OVERLAP');names.add(final)
  require(type(f['publish_jobs']) is list and all(type(i) is int for i in f['publish_jobs']) and f['publish_jobs'] in ([0],[1],[0,1]),'PUBLICATION_PHASE')
  # Swift direct-final publication is deliberately narrower than unknown
  # installed temporary/back-end grammars. No implicit PCM suffix substitution.
  require((f['temporary']==f['lock']==f['timestamp']=='none') if swift else (f['temporary']=='stem-eight-hex-pcm-tmp' and f['lock'] in ('none','unique-eight-hex-and-stable') and f['timestamp'] in ('none','final-timestamp')),'PUBLICATION_NAMES')
  r=f['evidence'];require(type(r) is dict and set(r)=={'path','size','sha256'} and type(r['path']) is str and type(r['size']) is int and 0<r['size']<=1048576 and type(r['sha256']) is str and re.fullmatch('[0-9a-f]{64}',r['sha256']) is not None,'PUBLICATION_EVIDENCE')
 require(all(sum(i in f['publish_jobs'] and f['lock']!='none' for f in v['families'])<=1 for i in [0,1]),'PUBLICATION_LOCK_PHASE')
 require(1+len(dirs)+sum(1+(f['timestamp']!='none') for f in v['families'])<=64,'PUBLICATION_SLOT_BOUND')
 return v
def publication_patterns(v,index,locks_only=False):
 require(type(index) is int and index in (0,1,2),'PUBLICATION_JOB_INDEX')
 patterns=[]
 for f in v['families']:
  if index not in f['publish_jobs']:continue
  base=str(Path(v['root'])/f['final']);require(re.fullmatch(r'[A-Za-z0-9_./ -]+',base) is not None,'PUBLICATION_POLICY_PATH')
  parent=str(Path(base).parent).replace('.','[.]');name=Path(base).name.replace('.','[.]');stem=Path(base).stem.replace('.','[.]')
  hex8='[0-9a-f]'*8
  alternatives=[name]
  if f['temporary']=='stem-eight-hex-pcm-tmp':alternatives.append(stem+'-'+hex8+'[.]pcm[.]tmp')
  if f['lock']!='none':alternatives.extend([name+'[.]lock',name+'[.]lock-'+hex8])
  if f['timestamp']!='none':alternatives.append(name+'[.]timestamp')
  if locks_only:alternatives=([name+'[.]lock',name+'[.]lock-'+hex8] if f['lock']!='none' else [])
  if not alternatives:continue
  patterns.append('^'+parent+'/('+'|'.join(alternatives)+')$')
 return patterns
def validate_context(c,sequence):
 require(type(c) is dict and set(c)=={'phase','job_index','invocation','registration_sha256','argv_sha256','source_hashes','sdk'},'PUBLICATION_CONTEXT_SCHEMA')
 require(c['phase']==('before' if sequence%2==0 else 'after') and type(c['job_index']) is int and c['job_index']==sequence//2,'PUBLICATION_CONTEXT_PHASE')
 require(type(c['invocation']) is str and type(c['source_hashes']) is dict and len(c['source_hashes'])==2 and type(c['sdk']) is dict,'PUBLICATION_CONTEXT_BINDING')
 for h in [c['registration_sha256'],c['argv_sha256'],*c['source_hashes'].values()]:require(type(h) is str and re.fullmatch('[0-9a-f]{64}',h) is not None,'PUBLICATION_CONTEXT_DIGEST')
def _publication_transition(self,items,context):
 sequence=len(self.scans);index=context['job_index'];current={x['path']:x for x in items};previous=self.previous
 if previous is not None and (sequence%2==0 or index==2):require(current==previous,'CACHE_INTERJOB_CHANGED')
 if sequence%2:
  require({k:v for k,v in context.items() if k!='phase'}=={k:v for k,v in self.scans[-1]['context'].items() if k!='phase'},'CACHE_GENERATING_CONTEXT')
  for f in self.contract['families']:
   name=f['final'];item=current.get(name)
   if min(f['publish_jobs'])<=index:require(item is not None and item['object']['size']>0,'CACHE_REQUIRED_MODULE')
   for path in [name,name+'.timestamp']:
    if current.get(path)!=previous.get(path):
     require(index in f['publish_jobs'],'CACHE_PHASE_MUTATION:'+path+':'+json.dumps({k:[(previous.get(path) or {}).get('object',{}).get(k),(current.get(path) or {}).get('object',{}).get(k)] for k in ['dev','ino','uid','mode','nlink','size','mtime_ns','ctime_ns'] if (previous.get(path) or {}).get('object',{}).get(k)!=(current.get(path) or {}).get('object',{}).get(k)},sort_keys=True,separators=(',',':')))
     if path==name and item is not None:self.generators[name]={'context':context,'size':item['object']['size'],'sha256':item['sha256'],'semantic_status':'STRUCTURAL_ONLY'}
 self.previous=current
Checkpoints._publication_transition=_publication_transition

def validate_publication_result(value,scans,entry):
 require(type(scans) is list and len(scans)==6,'CACHE_CHECKPOINT_COUNT')
 expected_dirs={'.',*[n['path'] for n in value['nodes']]};allowed={*expected_dirs,*[f['final'] for f in value['families']],*[f['final']+'.timestamp' for f in value['families'] if f['timestamp']!='none']}
 state=object.__new__(Checkpoints);state.contract=value;state.scans=[];state.previous=None;state.generators={};directory_ids=None
 for i,x in enumerate(scans):
  require(type(x) is dict and set(x)=={'schema','sequence','root','objects','directories','files','bytes','inventory_sha256','namespace_sha256','max_depth','acquisitions','release_once','peak_occupancy','context','inventory','generators','semantic_status'},'CACHE_CHECKPOINT_SCHEMA')
  require(x['schema']==checkpoint_schema(value) and type(x['sequence']) is int and x['sequence']==i and x['semantic_status']=='STRUCTURAL_ONLY','CACHE_CHECKPOINT_SCHEMA')
  validate_context(x['context'],i);items=x['inventory'];require(type(items) is list and 1<=len(items)<=64,'CACHE_OBJECT_BOUND')
  require(all(type(x[k]) is int for k in ['sequence','objects','directories','files','bytes','max_depth','acquisitions']),'CACHE_CHECKPOINT_TYPES')
  paths=set();dirs={};total=0;object_ids=set()
  for n in items:
   require(type(n) is dict and n.get('path') in allowed and n['path'] not in paths,'CACHE_NAMESPACE');paths.add(n['path'])
   directory=n['path'] in expected_dirs;require(n.get('kind')==('directory' if directory else 'regular'),'CACHE_NODE_TYPE')
   require(set(n)==({'path','kind','object'} if directory else {'path','kind','object','sha256'}),'CACHE_INVENTORY_SCHEMA')
   o=n['object'];require(type(o) is dict and set(o)=={'dev','ino','uid','mode','nlink','size','mtime_ns','ctime_ns'} and all(type(k) is int for k in o.values()) and o['uid']==os.getuid() and not o['mode']&0o022,'CACHE_NODE_OWNER')
   require((o['dev'],o['ino']) not in object_ids,'CACHE_ALIAS');object_ids.add((o['dev'],o['ino']))
   if directory:
    require(stat.S_ISDIR(o['mode']),'CACHE_NODE_TYPE');dirs[n['path']]={k:o[k] for k in ('dev','ino','uid','mode')}
   else:
    require(stat.S_ISREG(o['mode']) and o['nlink']==1 and 0<=o['size']<=16777216 and (o['size']>0 or n['path'].endswith('.timestamp')),'CACHE_FILE_BOUND')
    require(type(n['sha256']) is str and re.fullmatch('[0-9a-f]{64}',n['sha256']) is not None,'CACHE_CONTENT_DIGEST');total+=o['size']
  require(set(dirs)==expected_dirs and total<=16777216,'CACHE_TOTAL_BOUND')
  if directory_ids is None:directory_ids=dirs;require(paths==expected_dirs,'CACHE_FINAL_MUST_START_ABSENT')
  require(dirs==directory_ids and x['objects']==len(items) and x['directories']==len(dirs) and x['files']==len(items)-len(dirs) and x['bytes']==total and x['max_depth']==max(0 if p=='.' else len(p.split('/')) for p in paths),'CACHE_CHECKPOINT_BOUND')
  require(x['inventory_sha256']==cache_digest(items) and x['namespace_sha256']==cache_digest(value) and x['release_once'] is True and x['peak_occupancy']=='NOT_MEASURED','CACHE_CHECKPOINT_BINDING')
  preparation=sum(len(n['path'].split('/'))-1 for n in value['nodes']) if i==0 else 0
  require(x['acquisitions']==2*len(dirs)+len(items)-len(dirs)+preparation,'CACHE_CHECKPOINT_ACQUISITIONS')
  require(x['root']=={k:directory_ids['.'][k] for k in ('dev','ino','uid','mode')},'CACHE_CHECKPOINT_ROOT')
  _publication_transition(state,items,x['context']);require(x['generators']==state.generators,'CACHE_GENERATOR_BINDING');state.scans.append(x)
 return True
