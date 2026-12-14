"""Required staging file duties; callers run inside the fixed operation child."""
import hashlib,json,os,stat
from pathlib import Path
from stage_errors import Owner

def require(value,reason):
 if not value:raise ValueError(reason)
def encode(value):return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
def sha(value):return hashlib.sha256(value).hexdigest()
def object_id(s):return {k:getattr(s,'st_'+k) for k in ['dev','ino','uid','mode','nlink','size']}
class Releases:
 def __init__(self,errors):self.errors=errors;self.slots=[];self.rows=[]
 def own(self,name,value,close):
  row={'name':name,'state':'OWNED','attempts':0};self.rows.append(row);self.slots.append([value,close,row]);return value
 def release(self,slot):
  value,close,row=slot
  if value is None:return
  slot[0]=None;row['state']='RELEASE_ATTEMPTED';row['attempts']+=1
  try:close(value);row['state']='RELEASED'
  except BaseException as error:row['state']='UNKNOWN_AFTER_RELEASE_ERROR';self.errors.record('release:'+row['name'],error)
 def all(self):
  for slot in self.slots:self.release(slot)

def file_io(path,mode,action,rows=None):
 errors=Owner();resources=Releases(errors);result=None
 try:
  f=resources.own(str(path),Path(path).open(mode),lambda x:x.close());result=action(f)
 except BaseException as error:errors.capture('file_operation',error)
 finally:resources.all()
 if rows is not None:rows.extend(resources.rows)
 errors.raise_original();return result

def absolute_real(path):
 p=Path(path)
 require(p.is_absolute() and '..' not in p.parts,'ABSOLUTE_PATH')
 # One fresh no-follow stat per component also detects dangling symlinks.
 # No result is cached across opens or verification boundaries.
 current=str(p)
 while True:
  try:mode=os.lstat(current).st_mode
  except FileNotFoundError:pass
  else:require(not stat.S_ISLNK(mode),'ALIAS_REFUSED')
  parent=os.path.dirname(current)
  if parent==current:break
  current=parent
 return p

def pinned(ref,rows,*,runtime_node=None):
 require(set(ref)=={'path','size','sha256'},'PIN_SCHEMA');p=absolute_real(ref['path'])
 require(type(ref['size']) is int and ref['size']>=0,'PIN_SIZE')
 errors=Owner();resources=Releases(errors);data=None
 label=str(p)
 if runtime_node is not None:
  require(type(runtime_node) is tuple and len(runtime_node)==2 and runtime_node[0] in ('input','output') and type(runtime_node[1]) is int and 0<=runtime_node[1]<10000,'RUNTIME_RESOURCE_NODE')
  label='@runtime-'+runtime_node[0]+':'+str(runtime_node[1])
 try:
  fd=resources.own(label,os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),os.close);st=os.fstat(fd)
  require(stat.S_ISREG(st.st_mode) and st.st_uid in (0,os.getuid()) and not st.st_mode&0o022 and st.st_nlink==1 and st.st_size==ref['size'],'PIN_OBJECT')
  chunks=[];remaining=ref['size']+1
  while remaining:
   b=os.read(fd,min(65536,remaining))
   if not b:break
   chunks.append(b);remaining-=len(b)
  data=b''.join(chunks)
  require(len(data)==ref['size'] and sha(data)==ref['sha256'],'PIN_BYTES')
  require(object_id(os.fstat(fd))==object_id(st)==object_id(p.stat(follow_symlinks=False)),'PIN_REPLACED')
 except BaseException as error:errors.capture('pinned_read',error)
 finally:resources.all()
 rows.extend(resources.rows);errors.raise_original();return data

def publish_manifest(value,path,rows=None,compact=False):
 # The complete scoped manifest stays on disk. The exact serialized length is
 # derived from the pinned inputs/recipe result, never the stream allowance.
 raw=(json.dumps(value,separators=(',',':'))+'\n').encode() if compact else (json.dumps(value,indent=2)+'\n').encode()
 def write(f):
  require(f.write(raw)==len(raw),'SHORT_WRITE');f.flush();os.fsync(f.fileno())
 file_io(path,'xb',write,rows)
 actual=file_io(path,'rb',lambda f:f.read(len(raw)+1),rows)
 require(actual==raw,'PUBLICATION_READBACK')
 return {'path':str(path),'size':len(raw),'sha256':sha(raw)}

def parse(data):
 def unique(items):
  result={}
  for key,value in items:
   require(key not in result,'DUPLICATE_KEY');result[key]=value
  return result
 def invalid(value):raise ValueError('NONFINITE_JSON')
 return json.loads(data,object_pairs_hook=unique,parse_constant=invalid)
