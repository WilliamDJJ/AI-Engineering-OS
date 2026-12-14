"""Source-only protocol/ownership regressions; no installation or Domain."""
import errno
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from bridge.mac_local import metadata_gate as G, runner, lifecycle

def value():
    identity=dict(pid=10,ppid=9,uid=1,pgid=10,start_sec=1,start_usec=2)
    return dict(protocol=G.PROTOCOL,channel=dict(fd=9,dev=1,ino=2,uid=1),parent=identity.copy(),owner=identity.copy(),max_children=1,stream_cap=64)

def gate():
    return G.Gate(SimpleNamespace(value={'supervision':value()},local_end=time.monotonic()+1))

ARGV=['/bin/ps','-p','10','-o','uid=','-o','lstart=','-o','command=']

class MetadataGateTests(unittest.TestCase):
    def test_exact_schema_and_no_adapter(self):
        v=value();G.shape(v)
        for key in ('module','callable','executable','payload'):
            with self.subTest(key=key),self.assertRaises(G.GateError):G.shape(dict(v,**{key:'untrusted'}))
    def test_typed_identity_and_caps(self):
        for field in ('max_children','stream_cap'):
            for invalid in (0,True,999999):
                v=value();v[field]=invalid
                with self.subTest(field=field,invalid=invalid),self.assertRaises(G.GateError):G.shape(v)
        v=value();v['owner']['pid']=True
        with self.assertRaises(G.GateError):G.shape(v)
    def test_exact_metadata_argv(self):
        self.assertTrue(G.legal(ARGV));self.assertTrue(G.legal(['/usr/sbin/sysctl','-n','kern.boottime']))
        for argv in (ARGV+['extra'],['/bin/sh','-c','ps'],['/bin/ps','-p','-1',*ARGV[3:]]):self.assertFalse(G.legal(argv))
    def test_executable_and_environment_override_refused(self):
        for key,arg in [('executable','/bin/echo'),('env',{}),('cwd','/'),('pass_fds',(3,)),('preexec_fn',lambda:None),('shell',True)]:
            with self.subTest(key=key),patch.object(G,'REAL_POPEN') as spawn,self.assertRaises(G.GateError):
                gate().launch(ARGV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**{key:arg})
            spawn.assert_not_called()
    def test_original_end_and_child_cap_before_acquisition(self):
        g=gate();g.end=time.monotonic()-1
        with self.assertRaises(G.GateError):g.launch(ARGV,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        g=gate();g.count=1
        with patch.object(G.socket,'socketpair') as acquire,self.assertRaises(G.GateError):g.launch(ARGV,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        acquire.assert_not_called()
    def test_partial_pipe_acquisition_releases_actual_descriptors(self):
        g=gate();created=[];original=OSError('PIPE_ACQUISITION');real=os.pipe
        def pipe():
            if len(created)==4:raise original
            pair=real();created.extend(pair);return pair
        with patch.object(G.os,'pipe',pipe):
            try:g.launch(ARGV,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            except BaseException as caught:self.assertIs(caught,original)
            else:self.fail('expected acquisition error')
        self.assertEqual(len(created),4)
        for fd in created:
            with self.assertRaises(OSError) as result:os.fstat(fd)
            self.assertEqual(result.exception.errno,errno.EBADF)
    def test_existing_primary_and_real_close_then_error(self):
        g=gate();original=OSError('ACK');later=OSError('CLOSE');closed=[];real=os.close
        def request(*args):raise original
        def close(fd):real(fd);closed.append(fd);raise later
        g.request=request
        with patch.object(G.os,'close',close):
            try:g.launch(ARGV,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            except BaseException as caught:self.assertIs(caught,original)
            else:self.fail('expected primary')
        self.assertEqual(len(closed),8);self.assertEqual(len(set(closed)),8)
        state=BaseException.__dict__['__dict__'].__get__(original)
        self.assertEqual(state['metadata_gate_secondary'],(later,)*8)
        self.assertEqual(set(g.cleanup_unknown),set(closed))
    def test_retention_uses_no_user_formatting_or_attribute_dispatch(self):
        calls=[]
        class Meta(type):
            @property
            def __name__(cls):calls.append('name');raise AssertionError
        class Hostile(Exception,metaclass=Meta):
            def __getattribute__(self,key):calls.append(key);raise AssertionError
            def __str__(self):calls.append('str');raise AssertionError
            def __repr__(self):calls.append('repr');raise AssertionError
        primary=Hostile();later=Hostile()
        for _ in range(20):G.retain(primary,later)
        state=BaseException.__dict__['__dict__'].__get__(primary)
        self.assertEqual(state['metadata_gate_secondary'],(later,)*16);self.assertEqual(state['metadata_gate_overflow'],4);self.assertEqual(calls,[])
    def test_default_runner_ignores_channel_environment(self):
        events=[]
        domain=SimpleNamespace(close=lambda:events.append('close'))
        worker=SimpleNamespace(serve=lambda **kw:events.append(('serve',kw)))
        with patch.object(sys,'argv',['runner','--config','config.json']),patch.dict(os.environ,{'AIOS_HARD_FD':'3'}),patch.object(lifecycle,'open_runtime',return_value=(domain,worker)) as opened,patch.object(G,'Gate') as isolated:
            runner.main()
        opened.assert_called_once_with(Path('config.json'));isolated.assert_not_called();self.assertEqual(events,[('serve',{'interval':5,'samples':None}),'close'])
    def test_exact_isolated_parser_connection(self):
        from bridge.mac_local import isolated_runner as X
        with patch.object(sys,'argv',['runner','--config','config.json','--isolated-input','input.json','--isolated-sha256','a'*64]),patch.object(X,'run',return_value=19) as run:
            self.assertEqual(runner.main(),19)
        run.assert_called_once_with(Path('config.json'),Path('input.json'),'a'*64)

if __name__=='__main__':unittest.main()
