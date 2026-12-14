"""Private receipt capture around the actual public main; no test substitution."""
import os
def capture(stage,args,preserve=None):
 if preserve is not None:return captured(stage,args,preserve)
 saved=os.dup(1);r,w=os.pipe();os.dup2(w,1);os.close(w)
 try:code,record=stage.main(args)
 finally:os.dup2(saved,1);os.close(saved)
 os.set_blocking(r,False);data=b'';eof=False
 try:
  while True:
   try:b=os.read(r,65536)
   except BlockingIOError:break
   if not b:eof=True;break
   data+=b
   if len(data)>262144:raise ValueError('PUBLIC_CAPTURE_BOUND')
 finally:os.close(r)
 return {'code':code,'record':record,'stdout':data.decode(),'public_pipe_eof':eof,'owned_pipe_ends_closed':2,'saved_fd_closed':1}


def captured(stage,args,preserve):
 from stage_io import Releases
 from stage_errors import Owner
 errors=Owner();owned=Releases(errors);saved=r=w=None;code=1;record=None;data=b'';eof=False;redirected=False
 try:
  saved=owned.own('public_saved_stdout',os.dup(1),os.close)
  r,w=os.pipe();owned.own('public_capture_read',r,os.close);owned.own('public_capture_write',w,os.close)
  os.dup2(w,1);redirected=True
  try:
   code,record=stage.main(args)
   # Original complete owner is durable before pipe/transport cleanup can fail.
   preserve(record)
  except BaseException as e:errors.capture('public_operation_or_preservation',e)
  finally:
   if redirected:
    try:os.dup2(saved,1)
    except BaseException as e:errors.record('public_stdout_restore',e)
    redirected=False
   owned.release(owned.slots[2]);owned.release(owned.slots[0])
  os.set_blocking(r,False)
  while True:
   try:b=os.read(r,65536)
   except BlockingIOError:break
   if not b:eof=True;break
   data+=b
   if len(data)>262144:raise ValueError('PUBLIC_CAPTURE_BOUND')
 except BaseException as e:errors.capture('public_capture',e)
 finally:owned.all()
 return {'code':code,'record':record,'stdout':data.decode(errors='strict'),'public_pipe_eof':eof,
  'owned_pipe_ends_closed':sum(x['state']=='RELEASED' for x in owned.rows if x['name'].startswith('public_capture_')),
  'saved_fd_closed':sum(x['state']=='RELEASED' for x in owned.rows if x['name']=='public_saved_stdout'),
  'capture_errors':errors.wire(),'capture_releases':owned.rows}
