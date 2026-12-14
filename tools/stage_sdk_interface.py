"""Explicit SDK graph spellings, verified against selected no-follow objects.

Only interface declarations opt in. This does not change absolute_real or
authorize execution. Identities describe this mount; same-UID changes between
observations are not a persistent or continuous filesystem guarantee.
"""
import os,stat
from pathlib import Path
from stage_io import require,absolute_real,object_id

SCHEMA='SDK_INTERFACE_BINDING/1'
def directory_id(s):
 return {k:getattr(s,'st_'+k) for k in ('dev','ino','uid','mode')}

def opened(ref,plan,resources):
 """Return the exact selected file FD; every intermediate FD closes once."""
 b=ref['sdk_binding']
 require(type(b) is dict and set(b)=={'schema','graph_path','sdk_path','sdk_object','module','links','directories'} and b['schema']==SCHEMA,'SDK_INTERFACE_BINDING_SCHEMA')
 root=absolute_real(b['sdk_path']);canonical=absolute_real(ref['path'])
 require(b['sdk_path']==plan['sdk']['path'] and ref['role']=='sdk' and canonical.is_relative_to(root),'SDK_INTERFACE_ROOT_ROLE')
 graph=b['graph_path'];p=Path(graph) if type(graph) is str else Path('.')
 require(type(graph) is str and 0<len(graph.encode())<=4096 and str(p)==graph and p.is_absolute() and '..' not in p.parts and '\x00' not in graph and p.is_relative_to(root) and p.suffix=='.swiftinterface','SDK_INTERFACE_GRAPH_PATH')
 require(type(b['module']) is str and 0<len(b['module'])<=128,'SDK_INTERFACE_MODULE')
 links=b['links'];dirs=b['directories']
 require(type(links) is list and len(links)<=8 and type(dirs) is list and 1<=len(dirs)<=64,'SDK_INTERFACE_PATH_BOUND')
 require(all(type(x) is dict and set(x)=={'path','target','object'} for x in links) and len({x['path'] for x in links})==len(links),'SDK_INTERFACE_LINK_SCHEMA')
 require(all(type(x) is dict and set(x)=={'path','object'} for x in dirs) and len({x['path'] for x in dirs})==len(dirs),'SDK_INTERFACE_DIRECTORY_SCHEMA')
 expected_links={x['path']:x for x in links};expected_dirs={x['path']:x['object'] for x in dirs};seen_links=[];seen_dirs={}
 def own(path,flags,parent=None,name=None):
  fd=os.open(path,flags,dir_fd=parent)
  resources.own('sdk-interface:'+str(name or path),fd,os.close)
  return fd,resources.slots[-1]
 fd,slot=own(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK);current=root
 require(directory_id(os.fstat(fd))==b['sdk_object'],'SDK_INTERFACE_SDK_OBJECT')
 require({k:os.fstat(fd).__getattribute__('st_'+k) for k in ('dev','ino','uid')}==plan['sdk']['object'],'SDK_INTERFACE_SDK_BINDING')
 pending=list(p.relative_to(root).parts);steps=0
 while pending:
  steps+=1;require(steps<=64,'SDK_INTERFACE_PATH_BOUND')
  ds=os.fstat(fd);require(stat.S_ISDIR(ds.st_mode) and ds.st_uid in (0,os.getuid()) and not ds.st_mode&0o022,'SDK_INTERFACE_DIRECTORY_OBJECT')
  seen_dirs[str(current)]=directory_id(ds)
  require(expected_dirs.get(str(current))==directory_id(ds),'SDK_INTERFACE_DIRECTORY_CHANGED')
  part=pending.pop(0);require(part not in ('','.','..') and '/' not in part,'SDK_INTERFACE_COMPONENT')
  q=current/part;s=os.stat(part,dir_fd=fd,follow_symlinks=False)
  if stat.S_ISLNK(s.st_mode):
   selected=expected_links.get(str(q));require(selected is not None and str(q) not in seen_links,'SDK_INTERFACE_UNLISTED_LINK')
   target=os.readlink(part,dir_fd=fd);t=Path(target)
   require(selected['object']==object_id(s) and selected['target']==target and object_id(os.stat(part,dir_fd=fd,follow_symlinks=False))==object_id(s),'SDK_INTERFACE_LINK_CHANGED')
   require(target and '\x00' not in target and not t.is_absolute() and str(t)==target and all(x not in ('','.','..') for x in t.parts),'SDK_INTERFACE_LINK_ESCAPE')
   seen_links.append(str(q));pending=list(t.parts)+pending;continue
  flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|(os.O_DIRECTORY if pending else 0)
  new,newslot=own(part,flags,fd,str(q));actual=os.fstat(new)
  require(object_id(actual)==object_id(s),'SDK_INTERFACE_OPEN_CHANGED')
  resources.release(slot);fd,slot=new,newslot;current=q
 require(current==canonical and set(seen_links)==set(expected_links) and seen_dirs==expected_dirs,'SDK_INTERFACE_SPELLING_BINDING')
 require(object_id(os.fstat(fd))==ref['object'],'SDK_INTERFACE_TARGET_CHANGED')
 return fd
