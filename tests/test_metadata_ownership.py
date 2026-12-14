"""Real descriptor acquisition faults; inert admitted-context and ACK seams."""
import os,socket,time,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from bridge.mac_local import metadata_gate as G,isolated_runner as X
class Ownership(unittest.TestCase):
 def test_bind_acquisition_and_finalization(self):
  for mode in ('valid','dup','wrap','pair','request','receive','ack_close','request_close','channel_close','exit_close'):
   with self.subTest(mode=mode):
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM);root=Path('/inert-unit-context')
    cfg={'root':str(root/'domain'),'source_sha256':'inert'};v={'kind':X.KIND,'source_sha256':'inert','supervision':{'protocol':G.PROTOCOL,'channel':G.channel_object(a.fileno()),'parent':G.identity(os.getppid()),'owner':G.identity(os.getpid()),'max_children':1,'stream_cap':64}}
    ctx=X.Context(cfg,root/'config',root/'input','inert',v,root,SimpleNamespace(test=True,system=root),None,time.monotonic()+1,time.monotonic()+2)
    gate=G.Gate(ctx);first=OSError('ORIGINAL');late=OSError('LATER');fds=[];calls={};realdup=os.dup;realsocket=socket.socket;realpair=socket.socketpair
    class Owned:
     def __init__(self,s,label):self.s=s;self.label=label;self.fd=s.fileno();fds.append(self.fd)
     def __getattr__(self,k):return getattr(self.s,k)
     def close(self):
      calls[self.fd]=calls.get(self.fd,0)+1;self.s.close()
      if (self.label=='left' and mode in ('ack_close','request_close','channel_close')) or (self.label=='channel' and mode in ('channel_close','exit_close')):raise first if mode in ('ack_close','exit_close') else late
    def dup(fd):
     if mode=='dup':raise first
     q=realdup(fd);fds.append(q);return q
    def wrap(*args,**kw):
     if 'fileno' not in kw:return realsocket(*args,**kw)
     os.fstat(kw['fileno'])
     if mode=='wrap':raise first
     return Owned(realsocket(*args,**kw),'channel')
    def pair(*args,**kw):
     if mode=='pair':raise first
     with patch.object(G.socket,'socket',realsocket):l,r=realpair(*args,**kw)
     return Owned(l,'left'),Owned(r,'right')
    def request(*args):
     if mode in ('request','request_close'):raise first
    def receive(*args):
     if mode=='receive':raise first
    caught=None
    try:
     with patch.object(X.Context,'assert_config',lambda *a:None),patch.object(G.os,'dup',dup),patch.object(G.socket,'socket',wrap),patch.object(G.socket,'socketpair',pair),patch.object(G.Gate,'request',request),patch.object(G.Gate,'receive',receive):
      try:
       with gate:pass
      except BaseException as error:caught=error
      gate.__exit__(None,None,None) # repeated caller cleanup cannot repeat release
     self.assertIs(G.subprocess.Popen,G.REAL_POPEN);self.assertIsNone(gate.channel)
     if mode!='valid':self.assertIs(caught,late if mode=='channel_close' else first)
     else:self.assertIsNone(caught)
     for fd in set(fds):
      with self.assertRaises(OSError):os.fstat(fd)
     self.assertTrue(all(n==1 for n in calls.values()))
     if mode in ('ack_close','request_close','channel_close','exit_close'):self.assertTrue(gate.cleanup_unknown)
     if mode in ('request_close','channel_close'):
      self.assertIn(late,BaseException.__dict__['__dict__'].__get__(caught).get('metadata_gate_secondary',()))
    finally:
     a.close();b.close()
     # Test cleanup is never included in candidate assertions.
     for fd in set(fds):
      try:os.fstat(fd)
      except OSError:continue
      os.close(fd)

 def test_launch_partial_transfer_and_finalizer(self):
  # No process is spawned: only the external Popen constructor is inert.
  for mode in ('valid','pipe_second','offer','ack','stdout_wrap','stderr_wrap','endpoint_after_close','release_after_close'):
   with self.subTest(mode=mode):
    value={'supervision':{'protocol':G.PROTOCOL,'channel':{'fd':3,'dev':0,'ino':0,'uid':os.getuid()},'parent':{k:1 for k in ('pid','ppid','uid','pgid','start_sec','start_usec')},'owner':{k:1 for k in ('pid','ppid','uid','pgid','start_sec','start_usec')},'max_children':1,'stream_cap':64}}
    gate=G.Gate(SimpleNamespace(value=value,local_end=time.monotonic()+1));first=OSError('PRIMARY');fds=[];attempts={};realpipe=os.pipe;realpair=socket.socketpair;realopen=os.fdopen;realclose=os.close;wrapped=[];pcalls=[]
    def pipe():
     if mode=='pipe_second' and len(fds)>=4:raise first
     pair=realpipe();fds.extend(pair);return pair
    class Endpoint:
     def __init__(self,s):self.s=s;self.fd=s.fileno();fds.append(self.fd)
     def fileno(self):return self.s.fileno()
     def close(self):
      attempts[self.fd]=attempts.get(self.fd,0)+1;self.s.close()
      if mode=='endpoint_after_close':raise first
    def pair(*args):
     a,b=realpair(*args);return Endpoint(a),Endpoint(b)
    def request(*args):
     if mode=='offer':raise first
    def receive(*args):
     if mode=='ack':raise first
    def fdopen(fd,*args,**kw):
     if mode=='stdout_wrap' or mode=='stderr_wrap' and wrapped:raise first
     stream=realopen(fd,*args,**kw);wrapped.append(stream);return stream
    def close(fd):
     attempts[fd]=attempts.get(fd,0)+1;realclose(fd)
     if mode=='release_after_close':raise first
    def popen(*args,**kw):pcalls.append(args);return SimpleNamespace(pid=0,stdout=None,stderr=None)
    caught=None;result=None
    try:
     with patch.object(G.os,'pipe',pipe),patch.object(G.socket,'socketpair',pair),patch.object(G.os,'fdopen',fdopen),patch.object(G.os,'close',close),patch.object(G,'REAL_POPEN',popen),patch.object(gate,'request',request),patch.object(gate,'receive',receive):
      try:result=gate.launch(['/usr/sbin/sysctl','-n','kern.boottime'],stdout=G.subprocess.PIPE,stderr=G.subprocess.PIPE)
      except BaseException as error:caught=error
     if mode=='valid':
      self.assertIsNone(caught);result.stdout.close();result.stderr.close()
     else:self.assertIs(caught,first)
     self.assertTrue(all(n==1 for n in attempts.values()))
     for fd in fds:
      with self.assertRaises(OSError):os.fstat(fd)
     if mode in ('endpoint_after_close','release_after_close'):self.assertTrue(gate.cleanup_unknown)
     self.assertLessEqual(len(pcalls),1)
    finally:
     for stream in wrapped:
      if not stream.closed:stream.close()
     for fd in fds:
      try:os.fstat(fd)
      except OSError:continue
      realclose(fd)
