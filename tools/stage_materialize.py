"""One verified acquisition per input, finite in-memory extraction inventory."""
from pathlib import Path,PurePosixPath
import io,posixpath,stat,tarfile,zipfile,gzip
from stage_io import require,pinned
MAX={'archive_bytes':33554432,'wheel_bytes':8388608,'members':10000,'expanded_bytes':134217728,'files':10000,'member_bytes':33554432}
def limits(v):
 require(type(v) is dict and set(v)==set(MAX) and all(type(v[k]) is int and 0<v[k]<=MAX[k] for k in MAX),'MATERIALIZATION_LIMITS')
def name(n):
 require(type(n) is str and n and len(n.encode())<=1024 and all(len(x.encode())<=255 for x in PurePosixPath(n).parts) and not n.startswith('/') and '\x00' not in n and '..' not in PurePosixPath(n).parts and posixpath.normpath(n)==n.rstrip('/'),'MEMBER_PATH')
 return n.rstrip('/')
def acquire(archive,wheel,plan,archive_sha,wheel_sha,resource_rows=None):
 rows=[]
 try:return acquired(archive,wheel,plan,archive_sha,wheel_sha,rows)
 finally:
  if resource_rows is not None:resource_rows.extend(rows)
def acquired(archive,wheel,plan,archive_sha,wheel_sha,rows):
 require(type(plan) is dict and set(plan)=={'archive','wheel','bounds'},'ACQUIRED_PLAN_REQUIRED');v=plan['bounds'];limits(v)
 contents=[]
 for key,p,h in [('archive',archive,archive_sha),('wheel',wheel,wheel_sha)]:
  r=plan[key];require(r['path']==str(p) and r['sha256']==h and type(r['size']) is int and 0<r['size']<=v[key+'_bytes'],'ACQUIRED_INPUT_BINDING')
  contents.append(pinned(r,rows))
 # Bound decompressed tar headers/padding as well as member payloads before
 # tarfile may allocate or parse an extended header.
 tar_cap=v['expanded_bytes']+v['members']*1024+10240
 with gzip.GzipFile(fileobj=io.BytesIO(contents[0]),mode='rb') as g:tar_bytes=g.read(tar_cap+1)
 require(len(tar_bytes)<=tar_cap,'ARCHIVE_DECODED_BOUND')
 total=0;count=0;files=0;names=set();links={};layout=set()
 def layout_add(n):
  p=PurePosixPath(n)
  layout.update(str(q) for q in [p,*p.parents] if str(q)!='.')
  require(len(layout)<=v['files'],'OUTPUT_NODE_BOUND')
 for n in ['install/bin/python3.12','install/pyvenv.cfg']:layout_add(n)
 with tarfile.open(fileobj=io.BytesIO(tar_bytes),mode='r:') as t:
  for m in t:
   count+=1;require(count<=v['members'],'MEMBER_COUNT_BOUND');n=name(m.name)
   require(n.split('/')[0]=='python' and n not in names,'RUNTIME_MEMBER_IDENTITY');names.add(n);layout_add('runtime/'+n)
   require(m.isdir() or m.isfile() or m.issym(),'RUNTIME_MEMBER_TYPE')
   require(type(m.size) is int and 0<=m.size<=v['member_bytes'],'MEMBER_SIZE_BOUND')
   if m.isfile():files+=1;total+=m.size
   require(files<=v['files'] and total<=v['expanded_bytes'],'EXPANDED_INPUT_BOUND')
   if m.issym():
    require(m.linkname and not m.linkname.startswith('/') and '\x00' not in m.linkname,'RUNTIME_LINK_TARGET')
    target=posixpath.normpath(posixpath.join(posixpath.dirname(n),m.linkname));require(target.startswith('python/'),'RUNTIME_LINK_ESCAPE');links[n]=target
 for n in names:
  require(not any(str(p) in links for p in PurePosixPath(n).parents),'MEMBER_THROUGH_LINK')
 for n,target in links.items():
  seen={n}
  while target in links:
   require(target not in seen,'RUNTIME_LINK_CYCLE');seen.add(target);target=links[target]
  require(target in names,'RUNTIME_LINK_ABSENT')
 dests={'bin/python3.12'};wheel_names=set()
 with zipfile.ZipFile(io.BytesIO(contents[1])) as z:
  for m in z.infolist():
   count+=1;require(count<=v['members'],'MEMBER_COUNT_BOUND');n=name(m.filename)
   require(n not in wheel_names,'WHEEL_DUPLICATE');wheel_names.add(n)
   kind=(m.external_attr>>16)&0o170000
   require(kind in (0,stat.S_IFREG,stat.S_IFDIR) and not m.flag_bits&1,'WHEEL_MEMBER_TYPE')
   require(0<=m.file_size<=v['member_bytes'],'MEMBER_SIZE_BOUND')
   if m.is_dir():continue
   files+=1;total+=m.file_size
   require(files<=v['files'] and total<=v['expanded_bytes'],'EXPANDED_INPUT_BOUND')
   q=PurePosixPath(n);dest='bin/'+q.name if '.data/scripts/' in n else 'site/'+n
   require(dest not in dests,'WHEEL_DESTINATION_COLLISION');dests.add(dest)
   layout_add('install/'+(dest if dest.startswith('bin/') else 'lib/python3.12/site-packages/'+n))
 require(files<=v['files'] and total<=v['expanded_bytes'],'EXPANDED_INPUT_BOUND')
 require(all(r['attempts']==1 and r['state']=='RELEASED' for r in rows),'ACQUISITION_RELEASE_REQUIRED')
 return tar_bytes,contents[1],{'schema':'MATERIALIZATION_INPUT_ACQUISITION/1','archive':plan['archive'],'wheel':plan['wheel'],'acquisitions':2,'releases':rows,'inventory':{'members':count,'files':files,'expanded_bytes':total,'runtime_links':len(links),'input_derived_nodes':len(layout),'reserved_generated_cache_nodes':128,'decoded_tar_bytes':len(tar_bytes),'decoded_tar_cap':tar_cap},'bounds':v,'content':'immutable verified bytes; all tar/zip readers use these bytes, never reopen original pathname'}
