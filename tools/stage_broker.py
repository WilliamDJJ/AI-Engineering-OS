"""Process-local fixed operation channel. No worker can create a command process."""
import json,socket
CURRENT=None
class Broker:
 def __init__(self,fd):self.socket=socket.socket(fileno=fd);self.buffer=b''
 def send(self,value):self.socket.sendall(json.dumps(value,separators=(',',':')).encode()+b'\n')
 def receive(self):
  while b'\n' not in self.buffer:
   data=self.socket.recv(65536)
   if not data:raise EOFError('OWNER_CHANNEL_CLOSED')
   self.buffer+=data
   if len(self.buffer)>800000:raise ValueError('OWNER_CHANNEL_BOUND')
  line,self.buffer=self.buffer.split(b'\n',1);return json.loads(line)
 def command(self,spec):
  self.send({'kind':'command','invocation':spec['invocation'],'argv':spec['argv'],'admission':spec['admission'],'job_index':spec.get('job_index')})
  result=self.receive()
  if result.get('kind')!='command_result':raise ValueError('COMMAND_RESULT_REQUIRED')
  return result['result']
