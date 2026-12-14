"""Closed runtime tables and descriptor3. No filesystem adoption or execution."""
import base64,json,re,struct
from pathlib import PurePosixPath
from stage_io import require
from stage_materialize import name,MAX
CAP=131072
LEGACY_CONTENTS='EXISTING_RUNTIME_CONTENTS/2'
CONTENTS='EXISTING_RUNTIME_CONTENTS/3'
MATERIAL='EXISTING_RUNTIME_MATERIALIZATION/2'
HEADER='AIEB-NATIVE-PRESTART-3'
PARENT_HEADER='AIEB-NATIVE-PRESTART-4'
OBJECT_FIELDS=('dev','ino','uid','mode','nlink','size')
ROLES=('runtime','install')
def encoded(value):return base64.b64encode(value).decode('ascii')
def decoded(value,limit,reason):
 require(type(value) is str and len(value)<=4*((limit+2)//3),'RUNTIME_ENCODING_BOUND')
 try:data=base64.b64decode(value,validate=True)
 except (ValueError,TypeError):raise ValueError(reason)
 require(encoded(data)==value and len(data)<=limit,reason);return data
def hash64(value):
 raw=decoded(value,32,'RUNTIME_HASH_ENCODING');require(len(raw)==32,'RUNTIME_HASH_ENCODING');return raw.hex()
def relpath(value,empty=False):
 require(type(value) is str and (empty and value=='' or value and name(value)==value) and '\\' not in value and '\t' not in value and '\n' not in value and '\r' not in value,'RUNTIME_RELATIVE_PATH')
 return value
def content_table(files,kind='synthetic',*,schema=CONTENTS):
 return {'schema':schema,'kind':kind,'complete':True,'python_version':'3.12.14','roots':['runtime'],'files':[[i,0,f['path'],f['size'],encoded(bytes.fromhex(f['sha256'])),f['mode']] for i,f in enumerate(files)]}
def contents(value):
 require(type(value) is dict and value.get('schema') in (LEGACY_CONTENTS,CONTENTS),'RUNTIME_MANIFEST_VERSION')
 require(set(value)=={'schema','kind','complete','python_version','roots','files'} and value['roots']==['runtime'] and value['complete'] is True and value['python_version']=='3.12.14','RUNTIME_MANIFEST_SCHEMA')
 require(type(value['files']) is list and 1<=len(value['files'])<=MAX['files'],'RUNTIME_FILE_BOUND')
 result=[];seen=set();total=0
 for i,row in enumerate(value['files']):
  require(type(row) is list and len(row)==6,'RUNTIME_FILE_SCHEMA');nid,rid,path,size,digest,mode=row
  require(type(nid) is int and nid==i,'RUNTIME_NODE_ID')
  require(type(rid) is int and rid==0,'RUNTIME_ROOT_ID')
  relpath(path);require(path.startswith('python/') and path not in seen and '__pycache__' not in PurePosixPath(path).parts and PurePosixPath(path).suffix not in ('.pyc','.pyo'),'RUNTIME_FILE_PATH')
  require(type(size) is int and 0<=size<=MAX['member_bytes'] and type(mode) is int and mode in (0o644,0o755),'RUNTIME_FILE_SCHEMA')
  file_sha=hash64(digest)
  if size==0:require(file_sha=='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855','RUNTIME_EMPTY_DIGEST')
  seen.add(path);total+=size;require(total<=MAX['expanded_bytes'],'RUNTIME_EXPANDED_BOUND')
  result.append({'path':path,'size':size,'sha256':file_sha,'mode':mode})
 require('python/bin/python3.12' in seen and result==sorted(result,key=lambda x:x['path']),'RUNTIME_CONTENT_ORDER')
 return {**value,'files':result}
def input_directories(manifest):
 paths={''}
 for f in manifest['files']:
  paths.update('' if str(p)=='.' else str(p) for p in PurePosixPath(f['path']).parents)
 return sorted(paths)
def objects(inputs,manifest_sha):
 return {'schema':'RUNTIME_INPUT_OBJECTS/2','manifest_sha256':manifest_sha,'nodes':[[i,*[obj[k] for k in OBJECT_FIELDS]] for i,(_,_,obj) in enumerate(inputs['files'])],'directories':[[i,*[obj[k] for k in OBJECT_FIELDS]] for i,obj in enumerate(inputs['directories'])]}

def check_objects(v,count,manifest_sha,directory_count):
 require(type(v) is dict and set(v)=={'schema','manifest_sha256','nodes','directories'} and v['schema']=='RUNTIME_INPUT_OBJECTS/2' and v['manifest_sha256']==manifest_sha and type(v['nodes']) is list and len(v['nodes'])==count,'RUNTIME_OBJECT_TABLE')
 require(type(v['directories']) is list and len(v['directories'])==directory_count,'RUNTIME_OBJECT_TABLE')
 for i,r in list(enumerate(v['nodes']))+list(enumerate(v['directories'])):
  require(type(r) is list and len(r)==7 and all(type(x) is int and 0<=x<2**64 for x in r) and r[0]==i,'RUNTIME_OBJECT_TABLE')
def decimal(v,maximum=2**64-1):
 require(type(v) is str and re.fullmatch(r'0|[1-9][0-9]*',v) is not None and int(v)<=maximum,'RUNTIME_ID_ENCODING');return int(v)
def split_identity(v):
 require(type(v) is str and len(v)<=96,'RUNTIME_PERSISTENT_ID')
 c=v.split(':');require(len(c)==4 and re.fullmatch('[0-9a-f]{32}',c[0]) is not None and c[0]!='0'*32,'RUNTIME_PERSISTENT_ID')
 decimal(c[1]);decimal(c[2],2**63-1);decimal(c[3],999999999);return c
def descriptor(roots,records,anchors,*,header=HEADER):
 require(list(roots)==list(ROLES) and set(anchors)=={'runtime_manifest','wheel','recipe'},'RUNTIME_DESCRIPTOR_ROOTS')
 volumes=[]
 for r in records:
  v=split_identity(r['identity'])[0]
  if v not in volumes:volumes.append(v)
 require(1<=len(volumes)<=2,'RUNTIME_VOLUME_BOUND')
 require(header in (HEADER,PARENT_HEADER),'RUNTIME_DESCRIPTOR_VERSION')
 directories={}
 lines=[header]+['anchor\t'+k+'\t'+anchors[k] for k in ('runtime_manifest','wheel','recipe')]
 lines+=['root\t'+k+'\t'+encoded(str(roots[k]).encode()) for k in ROLES]
 lines+=['volume\t'+str(i)+'\t'+v for i,v in enumerate(volumes)]
 for i,r in enumerate(records):
  c=split_identity(r['identity']);digest=encoded(bytes.fromhex(r['expected'])) if r['kind']=='f' else ''
  relative=r['relative']
  path_field=encoded(relative.encode())
  if header==PARENT_HEADER:
   parent,_,leaf=relative.rpartition('/')
   if relative:
    key=(r['root'],parent)
    require(key in directories,'RUNTIME_DESCRIPTOR_PARENT')
    path_field=str(directories[key])+':'+encoded(leaf.encode())
   else:
    path_field='-'
   if r['kind']=='d':directories[r['root'],relative]=i
  lines.append('\t'.join(['node',str(i),r['root'],r['kind'],path_field,digest,format(r['mode'],'o'),str(volumes.index(c[0]))+':'+':'.join(c[1:])]))
 raw=('\n'.join(lines)+'\n').encode();require(len(raw)<=CAP,'RUNTIME_DESCRIPTOR_BOUND');return raw
def parse_descriptor(raw,expected_roots=None,expected_anchors=None):
 require(type(raw) is bytes and 0<len(raw)<=CAP,'RUNTIME_DESCRIPTOR_BOUND')
 try:text=raw.decode('utf-8')
 except UnicodeDecodeError:raise ValueError('RUNTIME_DESCRIPTOR_ENCODING')
 require(text.endswith('\n') and '\r' not in text and '\0' not in text,'RUNTIME_DESCRIPTOR_ENCODING')
 lines=text[:-1].split('\n');require(lines[0] in (HEADER,PARENT_HEADER),'RUNTIME_DESCRIPTOR_VERSION');require(len(lines)<=15000,'RUNTIME_DESCRIPTOR_NODES')
 anchors={};roots={};volumes=[];records=[];seen=set();stage=0
 for line in lines[1:]:
  c=line.split('\t')
  if c[0]=='anchor':
   require(stage==0 and len(c)==3 and c[1] in ('runtime_manifest','wheel','recipe') and c[1] not in anchors and re.fullmatch('[0-9a-f]{64}',c[2]) is not None,'RUNTIME_DESCRIPTOR_ANCHOR');anchors[c[1]]=c[2]
  elif c[0]=='root':
   require(stage<=1 and len(c)==3 and c[1] in ROLES and c[1] not in roots,'RUNTIME_DESCRIPTOR_ROOT');stage=1
   root=decoded(c[2],4096,'RUNTIME_ROOT_ENCODING').decode('utf-8')
   require(root.startswith('/') and not root.startswith('//') and root!='/' and '\r' not in root and str(PurePosixPath(root))==root and '..' not in PurePosixPath(root).parts and '\0' not in root and '\n' not in root and '\t' not in root,'RUNTIME_ROOT_ENCODING');roots[c[1]]=root
  elif c[0]=='volume':
   require(stage<=2 and len(c)==3 and decimal(c[1])==len(volumes) and len(volumes)<2 and re.fullmatch('[0-9a-f]{32}',c[2]) is not None and c[2]!='0'*32 and c[2] not in volumes,'RUNTIME_VOLUME_ID');stage=2;volumes.append(c[2])
  else:
   stage=3;require(len(records)<10000,'RUNTIME_DESCRIPTOR_NODES');require(len(c)==8 and c[0]=='node' and decimal(c[1])==len(records),'RUNTIME_DESCRIPTOR_NODE_ID')
   require(c[2] in roots and c[3] in ('d','f'),'RUNTIME_DESCRIPTOR_NODE_ROOT')
   if lines[0]==HEADER:
    rel=relpath(decoded(c[4],1024,'RUNTIME_PATH_ENCODING').decode('utf-8'),True)
   elif c[4]=='-':
    rel=''
   else:
    pid,sep,component=c[4].partition(':')
    require(sep and decimal(pid)<len(records),'RUNTIME_DESCRIPTOR_PARENT')
    parent=records[int(pid)]
    require(parent['root']==c[2] and parent['kind']=='d','RUNTIME_DESCRIPTOR_PARENT')
    leaf=decoded(component,255,'RUNTIME_PATH_ENCODING').decode('utf-8')
    require(leaf not in ('','.','..') and '/' not in leaf,'RUNTIME_DESCRIPTOR_COMPONENT')
    rel=relpath((parent['relative']+'/' if parent['relative'] else '')+leaf)
   require((c[2],rel) not in seen,'RUNTIME_DESCRIPTOR_DUPLICATE_PATH');seen.add((c[2],rel))
   require(c[6] in (('700',) if c[3]=='d' else ('644','755')),'RUNTIME_DESCRIPTOR_MODE')
   ident=c[7].split(':');require(len(ident)==4,'RUNTIME_PERSISTENT_ID');vid=decimal(ident[0]);require(vid<len(volumes),'RUNTIME_VOLUME_ID')
   full=volumes[vid]+':'+':'.join(ident[1:]);split_identity(full)
   value=hash64(c[5]) if c[3]=='f' else '';require(c[3]=='f' or c[5]=='','RUNTIME_DIRECTORY_VALUE')
   records.append({'root':c[2],'relative':rel,'path':roots[c[2]]+('/'+rel if rel else ''),'kind':c[3],'expected':value,'mode':int(c[6],8),'identity':full})
 require(list(roots)==list(ROLES) and len(anchors)==3 and volumes and records,'RUNTIME_DESCRIPTOR_COMPLETE')
 require(roots['runtime']!=roots['install'] and not any(a.startswith(b+'/') for a,b in ((roots['runtime'],roots['install']),(roots['install'],roots['runtime']))),'RUNTIME_DESCRIPTOR_ROOT_OVERLAP')
 require(records==sorted(records,key=lambda r:(ROLES.index(r['root']),r['relative'])),'RUNTIME_DESCRIPTOR_ORDER')
 for role in ROLES:
  nodes=[r for r in records if r['root']==role];require(nodes and nodes[0]['relative']=='' and nodes[0]['kind']=='d','RUNTIME_DESCRIPTOR_ROOT_NODE')
  paths={r['relative']:r for r in nodes}
  for r in nodes:
   require(split_identity(r['identity'])[0]==split_identity(nodes[0]['identity'])[0],'RUNTIME_VOLUME_ROOT')
   if r['relative']:
    parent=str(PurePosixPath(r['relative']).parent);parent='' if parent=='.' else parent
    require(parent in paths and paths[parent]['kind']=='d','RUNTIME_DESCRIPTOR_PARENT')
 require(descriptor(roots,records,anchors,header=lines[0])==raw,'RUNTIME_DESCRIPTOR_NONCANONICAL')
 if expected_roots is not None:require(roots=={k:str(v) for k,v in expected_roots.items()},'RUNTIME_DESCRIPTOR_ROOT_BINDING')
 if expected_anchors is not None:require(anchors==expected_anchors,'RUNTIME_DESCRIPTOR_ANCHOR_BINDING')
 return records
RELEASE_STATES=('OWNED','RELEASE_ATTEMPTED','RELEASED','UNKNOWN_AFTER_RELEASE_ERROR')
def legacy_release_table(rows):
 # Lossless first-occurrence dictionary; every acquisition/close occurrence
 # remains ordered, including duplicate names and UNKNOWN/attempt values.
 names=[];lookup={};out=[]
 for r in rows:
  require(type(r) is dict and set(r)=={'name','state','attempts'} and type(r['name']) is str and r['state'] in RELEASE_STATES and type(r['attempts']) is int and r['attempts'] in (0,1),'RUNTIME_RELEASE_SCHEMA')
  n=r['name']
  if n not in lookup:lookup[n]=len(names);names.append(n)
  out.append([lookup[n],RELEASE_STATES.index(r['state']),r['attempts']])
 return {'schema':'INTEGRATED_RELEASE_TABLE/2','names':names,'rows':out}
def release_table(rows):
 if len(rows)<=128:
  return legacy_release_table(rows)
 names=[];indexes={};wire=bytearray()
 for row in rows:
  require(type(row) is dict and set(row)=={'name','state','attempts'} and type(row['name']) is str and row['state'] in RELEASE_STATES and type(row['attempts']) is int and row['attempts'] in (0,1),'RUNTIME_RELEASE_SCHEMA')
  label=row['name'];node=re.fullmatch(r'@runtime-(input|output):(0|[1-9][0-9]{0,3})',label)
  if node:
   tag=1 if node[1]=='input' else 2
   index=int(node[2])
  else:
   tag=0
   if label not in indexes:indexes[label]=len(names);names.append(label)
   index=indexes[label]
  require(index<2**27,'RUNTIME_RELEASE_NAMES')
  wire.extend(struct.pack('>I',(tag<<30)|(index<<3)|(RELEASE_STATES.index(row['state'])<<1)|row['attempts']))
 return {'schema':'INTEGRATED_RELEASE_TABLE/3','names':names,'entries':encoded(wire)}

def release_rows(table):
 if type(table) is dict and table.get('schema')=='INTEGRATED_RELEASE_TABLE/3':
  require(set(table)=={'schema','names','entries'} and type(table['names']) is list,'RUNTIME_RELEASE_SCHEMA')
  names=table['names'];require(all(type(name) is str for name in names) and len(set(names))==len(names),'RUNTIME_RELEASE_NAMES')
  # Bound by the existing complete public capture. A malformed wire cannot request expansion.
  raw=decoded(table['entries'],16*262144,'RUNTIME_RELEASE_ROW')
  require(len(raw)%4==0,'RUNTIME_RELEASE_ROW');rows=[]
  for (word,) in struct.iter_unpack('>I',raw):
   tag=word>>30;index=(word>>3)&((1<<27)-1)
   if tag==0:
    require(index<len(names),'RUNTIME_RELEASE_ROW');label=names[index]
   else:
    require(tag in (1,2) and index<10000,'RUNTIME_RELEASE_ROW')
    label='@runtime-'+('input' if tag==1 else 'output')+':'+str(index)
   rows.append({'name':label,'state':RELEASE_STATES[(word>>1)&3],'attempts':word&1})
  require(release_table(rows)==table,'RUNTIME_RELEASE_NONCANONICAL')
  return rows
 require(type(table) is dict and set(table)=={'schema','names','rows'} and table['schema']=='INTEGRATED_RELEASE_TABLE/2' and type(table['names']) is list and type(table['rows']) is list,'RUNTIME_RELEASE_SCHEMA')
 names=table['names'];require(all(type(n) is str for n in names) and len(set(names))==len(names),'RUNTIME_RELEASE_NAMES')
 result=[]
 for row in table['rows']:
  require(type(row) is list and len(row)==3 and all(type(x) is int for x in row) and 0<=row[0]<len(names) and 0<=row[1]<len(RELEASE_STATES) and row[2] in (0,1),'RUNTIME_RELEASE_ROW')
  result.append(dict(name=names[row[0]],state=RELEASE_STATES[row[1]],attempts=row[2]))
 require(legacy_release_table(result)==table,'RUNTIME_RELEASE_NONCANONICAL')
 return result
