"""Discovery-only original-byte reference transport, using the existing file owner.

Each chunk retains the 262144-byte bound; the index retains the 131072-byte
input bound. Sixteen chunks reuse the existing native reference record ceiling.
This is disk evidence, never extra command stdout/stderr or execution authority.
"""
import json,os,stat,time
from pathlib import Path
from stage_io import require,sha,parse,pinned,absolute_real,object_id,Releases,file_io
from stage_errors import Owner
CHUNK=262144
PARTS=16
INDEX=131072
KINDS=('owner','observed')
def directory(path):
 p=absolute_real(path);s=p.stat(follow_symlinks=False)
 require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o022,'CAPTURE_DIRECTORY')
 return {k:getattr(s,'st_'+k) for k in ('dev','ino','uid','mode')}
def contract(c):
 purpose=c.get('purpose','dependency-discovery')
 if purpose=='integrated-staging-observation':
  from stage_integrated import SCHEMA,SINGLE_SCHEMA,SIGNED_SCHEMAS,LIMITED_SCHEMAS,versioned
  schema=c.get('input_schema');require(schema in (SCHEMA,*SIGNED_SCHEMAS) and ('link_review_sha256' in c)==(schema in SIGNED_SCHEMAS) and ('link_limit_sha256' in c)==(schema in LIMITED_SCHEMAS),'CAPTURE_PURPOSE_CORRELATION')
  if schema==SINGLE_SCHEMA and c.get('scope')=='native_data_observation':
   require(c.get('commands')==2,'CAPTURE_TWO_JOB_GRAPH')
  return schema,versioned('INTEGRATED_PUBLIC_CAPTURE',schema)
 if purpose=='dependency-discovery':return ('DEPENDENCY_DISCOVERY_INPUT/2','DISCOVERY_PUBLIC_CAPTURE/2')
 require(purpose=='object-compilation-observation' and c.get('input_schema') in ('OBJECT_COMPILATION_INPUT/1','OBJECT_COMPILATION_INPUT/2'),'CAPTURE_PURPOSE_CORRELATION')
 return (c['input_schema'],'OBJECT_PUBLIC_CAPTURE/'+c['input_schema'].rsplit('/',1)[1])
def binding(c,ends):
 return _binding(c,ends,None)
def _binding(c,ends,rows):
 v={'invocation':c['invocation'],'admission':c['admission'],'output':c['output'],
  'request_ends':ends,'source':sha(file_io(Path(__file__),'rb',lambda f:f.read(),rows))}
 if c.get('purpose') in ('object-compilation-observation','integrated-staging-observation'):v.update(purpose=c['purpose'],input_schema=contract(c)[0])
 if 'link_limit_sha256' in c:v['link_limit_sha256']=c['link_limit_sha256']
 if 'link_review_sha256' in c:v['link_review_sha256']=c['link_review_sha256']
 return v
def write(path,data,rows):
 errors=Owner();owned=Releases(errors);identity=None
 try:
  fd=owned.own(str(path),os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),os.close)
  start=os.fstat(fd);require(stat.S_ISREG(start.st_mode) and start.st_nlink==1 and start.st_uid==os.getuid(),'CAPTURE_WRITE_OBJECT')
  at=0
  while at<len(data):
   n=os.write(fd,data[at:]);require(n>0,'CAPTURE_SHORT_WRITE');at+=n
  os.fsync(fd);identity=object_id(os.fstat(fd));require(identity==object_id(Path(path).stat(follow_symlinks=False)),'CAPTURE_WRITE_REPLACED')
 except BaseException as e:errors.capture('capture_write',e)
 finally:owned.all()
 rows.extend(owned.rows);errors.raise_original()
 ref={'path':str(path),'size':len(data),'sha256':sha(data)}
 require(pinned(ref,rows)==data and object_id(Path(path).stat(follow_symlinks=False))==identity,'CAPTURE_READBACK')
 return {'reference':ref,'object':identity}
class Publication:
 def __init__(self,c,ends):
  self.root=absolute_real(Path(c['admission']['path']).parent/'capture');self.parent=directory(self.root.parent)
  require(not self.root.exists() and not self.root.is_symlink(),'CAPTURE_REENTRY')
  self.root.mkdir(mode=0o700);self.identity=directory(self.root);self.bound=binding(c,ends);self.rows=[]
 def current(self):
  require(directory(self.root.parent)==self.parent and directory(self.root)==self.identity,'CAPTURE_ROOT_REPLACED')
 def save(self,kind,value):
  require(kind in KINDS,'CAPTURE_KIND');self.current()
  # Keep the original serialization; no decoded reserialization is used as
  # byte-identity proof by the reader. No stream projection or truncation.
  data=json.dumps(value,separators=(',',':'),allow_nan=False).encode()
  require(0<len(data)<=PARTS*CHUNK,'CAPTURE_FILE_BOUND')
  parts=[]
  for i in range(0,len(data),CHUNK):
   self.current();parts.append(write(self.root/(kind+'-'+str(len(parts))+'.raw'),data[i:i+CHUNK],self.rows))
  index={'schema':'DISCOVERY_CAPTURE_PARTS/1','kind':kind,'binding':self.bound,'root_object':self.identity,'parent_object':self.parent,'size':len(data),'sha256':sha(data),'parts':parts,'resources':list(self.rows)}
  raw=json.dumps(index,separators=(',',':')).encode();require(len(raw)<=INDEX,'CAPTURE_INDEX_BOUND')
  self.current();saved=write(self.root/(kind+'.json'),raw,self.rows)
  return {'schema':'DISCOVERY_CAPTURE_REFERENCE/1',**saved}
def read(reference,c,ends,kind,rows):
 require(type(reference) is dict and set(reference)=={'schema','reference','object'} and reference['schema']=='DISCOVERY_CAPTURE_REFERENCE/1','CAPTURE_REFERENCE_SCHEMA')
 root=absolute_real(Path(c['admission']['path']).parent/'capture');ref=reference['reference']
 require(type(ref) is dict and set(ref)=={'path','size','sha256'} and ref['path']==str(root/(kind+'.json')) and type(ref['size']) is int and 0<ref['size']<=INDEX,'CAPTURE_REFERENCE_SCOPE')
 raw=pinned(ref,rows);require(object_id(Path(ref['path']).stat(follow_symlinks=False))==reference['object'],'CAPTURE_INDEX_REPLACED');v=parse(raw)
 require(type(v) is dict and set(v)=={'schema','kind','binding','root_object','parent_object','size','sha256','parts','resources'} and v['schema']=='DISCOVERY_CAPTURE_PARTS/1' and v['kind']==kind and v['binding']==_binding(c,ends,rows),'CAPTURE_INDEX_BINDING')
 require(directory(root)==v['root_object'] and directory(root.parent)==v['parent_object'],'CAPTURE_ROOT_REPLACED')
 require(type(v['size']) is int and 0<v['size']<=PARTS*CHUNK and type(v['parts']) is list and len(v['parts'])==(v['size']+CHUNK-1)//CHUNK,'CAPTURE_PART_BOUND')
 require(type(v['resources']) is list and all(r['attempts']==1 and r['state']=='RELEASED' for r in v['resources']),'CAPTURE_RELEASE_UNKNOWN')
 pieces=[]
 for i,part in enumerate(v['parts']):
  require(type(part) is dict and set(part)=={'reference','object'},'CAPTURE_PART_SCHEMA');r=part['reference']
  require(type(r) is dict and r.get('path')==str(root/(kind+'-'+str(i)+'.raw')) and type(r.get('size')) is int and r['size']==min(CHUNK,v['size']-i*CHUNK),'CAPTURE_PART_SCOPE')
  pieces.append(pinned(r,rows));require(object_id(Path(r['path']).stat(follow_symlinks=False))==part['object'],'CAPTURE_PART_REPLACED')
 data=b''.join(pieces);require(len(data)==v['size'] and sha(data)==v['sha256'],'CAPTURE_ORIGINAL_BYTES')
 require(directory(root)==v['root_object'] and directory(root.parent)==v['parent_object'],'CAPTURE_ROOT_REPLACED')
 return data
def observed(reference,c,rows,expected_ends=None):
 # Ends are frozen in the index, then independently checked against the owner
 # and the registered current tool by the unchanged required consumer.
 ref=reference.get('reference',{});root=Path(c['admission']['path']).parent/'capture'
 require(ref.get('path')==str(root/'observed.json') and type(ref.get('size')) is int and 0<ref['size']<=INDEX,'CAPTURE_REFERENCE_SCOPE')
 index=parse(pinned(ref,rows));ends=index['binding']['request_ends']
 if expected_ends is not None:require(ends=={'work_wall_ms':float(expected_ends['work']),'outer_wall_ms':float(expected_ends['outer']),'batch_wall_ms':float(expected_ends['batch']),'end':None},'CAPTURE_REGISTERED_ENDS')
 raw=read(reference,c,ends,'observed',rows);value=parse(raw)
 require(value['schema']==contract(c)[1] and value['request_ends']==ends,'CAPTURE_END_BINDING')
 original=read(value['owner_reference'],c,ends,'owner',rows)
 require(parse(original)==value['result']['record'],'CAPTURE_OWNER_DECODED_BINDING')
 require(value['owner_sha256']==sha(original),'CAPTURE_OWNER_ORIGINAL_HASH')
 return raw,value
