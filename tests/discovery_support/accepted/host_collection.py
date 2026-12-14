"""Small collected-children notification to the owning ordinary test caller.

This is not a receipt or execution permission. The caller still observes this
process's actual exit/EOF, and the unchanged required gate validates its record.
Only the selected owner inherits the pipe; its children do not inherit it.
"""
import base64,json,os
def notify(record):
 value=os.environ.get('AIEB_HOST_COLLECTION_FD')
 if value is None:return
 fd=int(value)
 from .process_observation import identity
 from .safe_errors import Owner
 from .command_supervision import Releases
 errors=Owner();releases=Releases(errors);releases.own('host_notice',fd,os.close)
 try:
  os.set_blocking(fd,False)
  nodes=[]
  for name,n in record.get('nodes',{}).items():
   item={k:n.get(k) for k in ('pid','parent','acquired','exit','physical_collection','group_absent','eof','forwarded')}
   item['blocked_witness']=any(t in base64.b64decode(n.get('streams',{}).get('stderr','')) for t in (b'REACHED_blocked_output',b'REACHED_blocked_close'))
   nodes.append(item)
  wire=json.dumps({'schema':'HOST_COLLECTION/1','token':os.environ['AIEB_HOST_COLLECTION_TOKEN'],'pid':os.getpid(),'identity':identity(os.getpid()),'invocation':record.get('invocation'),'input_sha256':record.get('input_sha256'),'physical_collection':record.get('physical_collection'),'deadline_stop':record.get('deadline_stop'),'response_absent':record.get('response') is None,'nodes':nodes},separators=(',',':')).encode()+b'\n'
  if len(wire)>4096:raise ValueError('HOST_COLLECTION_BOUND')
  if os.write(fd,wire)!=len(wire):raise OSError('HOST_COLLECTION_SHORT_WRITE')
 except BaseException as error:errors.capture('host_notice_publication',error)
 finally:releases.all()
 errors.raise_original()
