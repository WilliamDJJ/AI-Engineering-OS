"""Linux API protocol tests with explicit fake kernel/systemd on non-Linux hosts."""
import ctypes,json,os,sys,tempfile,unittest,uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from bridge.mac_local import linux_platform as P,platform_service as S
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.fs_identity import opened
from bridge.mac_local.local import Rejected

class LinuxBoundary(unittest.TestCase):
    def test_unit_render_roundtrip_rejects_extra_directive_and_ambiguous_arguments(self):
        v={'Label':'ai.engineeringos.linuxbridge.synthetic','ProgramArguments':['/owned/python3.12','-I','-B','-S','/owned/bootstrap.py','runner','--config','/owned/config.json'],'WorkingDirectory':'/owned/work','StandardOutPath':'/owned/log/stdout','StandardErrorPath':'/owned/log/stderr'}
        self.assertEqual(P.decode_unit(P.encode_unit(v)),v)
        self.assertIn(b'SendSIGKILL=no\n',P.encode_unit(v))
        with self.assertRaises(Rejected):P.decode_unit(P.encode_unit(v).replace(b'SendSIGKILL=no',b'SendSIGKILL=yes'))
        with self.assertRaises(Rejected):P.decode_unit(P.encode_unit(v)+b'ExecStart=/foreign\n')
        for arg in ('/space path','%h','${HOME}','/x;other','/x\nOther=1'):
            with self.subTest(arg=arg),self.assertRaises(Rejected):P.encode_unit({**v,'ProgramArguments':[arg]})
    def test_deployment_mode_and_legacy_mac_identity_remain_distinct(self):
        with tempfile.TemporaryDirectory() as t:
            v=Deployment.mock(Path(t).resolve()).value;v.update(mode='NATIVE_LINUX',endpoint='https://synthetic.invalid',profile='synthetic')
            d=Deployment(json.dumps(v).encode());self.assertFalse(d.test)
            self.assertEqual(S.filename({'domain_id':'synthetic','deployment_mode':'NATIVE_LINUX_NEW_REQUESTS'}),'ai.engineeringos.linuxbridge.synthetic.service')
            self.assertEqual(S.filename({'domain_id':'synthetic'}),'ai.engineeringos.macbridge.synthetic.plist')
    def test_identity_uses_same_fd_uuid_and_handle_and_rejects_missing_or_alias(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t).resolve()/'file';path.write_bytes(b'content');seen=[]
            with opened(path) as fd:
                st=os.fstat(fd)
                def statfs(actual,buffer):seen.append(actual);ctypes.memmove(buffer,bytes.fromhex('53ef000000000000'),8);return 0
                def handle(actual,name,out,mount,flags):
                    seen.append(actual);self.assertEqual((name,flags),(b'',0x1000));ctypes.memmove(out,(8).to_bytes(4,sys.byteorder)+(1).to_bytes(4,sys.byteorder)+b'INODEGEN',16);ctypes.cast(mount,ctypes.POINTER(ctypes.c_int))[0]=42;return 0
                lib=SimpleNamespace(fstatfs=statfs,name_to_handle_at=handle)
                mount=f'42 1 {os.major(st.st_dev)}:{os.minor(st.st_dev)} / / rw - ext4 /dev/synthetic rw\n'
                def read(p,*a,**k):return 'mnt_id:\t42\n' if 'fdinfo' in str(p) else mount
                def ioctl(actual,op,arg):seen.append(actual);self.assertEqual(op,0x80111500);return bytes([16])+bytes.fromhex('12345678123456781234567812345678')
                with patch.object(P,'require_linux'),patch.object(P,'LIB',lib),patch.object(P.fcntl,'ioctl',side_effect=ioctl),patch.object(Path,'read_text',read),patch.object(P.os,'readlink',return_value=str(path)):
                    proof=P.persistent_fd(fd,path);self.assertEqual(proof['handle'],b'INODEGEN'.hex());self.assertEqual(set(seen),{fd});self.assertNotIn('device',proof)
                    with patch.object(P.fcntl,'ioctl',return_value=bytes(17)),self.assertRaises(Rejected):P.persistent_fd(fd,path)
                    with patch.object(P.os,'readlink',return_value='/alias'),self.assertRaises(Rejected):P.persistent_fd(fd,path)
                    mount=mount.replace('/ / rw','/bind / rw')
                    with self.assertRaises(Rejected):P.persistent_fd(fd,path)
    def test_systemd_no_manager_or_foreign_target_is_not_absence(self):
        c={'domain_id':'synthetic','service':{'launchagents':'/owned/units'}};b=P.SystemdUser(c)
        with patch.object(P,'require_linux'),patch.object(P,'cgroup_empty',return_value=True),patch.object(P.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout=b'',stderr=b'Failed to connect to bus')) as run:
            with self.assertRaises(Rejected):b.call('print','ai.engineeringos.linuxbridge.synthetic')
            with self.assertRaises(Rejected):b.call('print','foreign')
            self.assertEqual(run.call_count,1)
        raw=b'Id=ai.engineeringos.linuxbridge.synthetic.service\nLoadState=not-found\nActiveState=inactive\nMainPID=0\nControlGroup=\n'
        with patch.object(P,'require_linux'),patch.object(P,'cgroup_empty',return_value=True),patch.object(P.subprocess,'run',return_value=SimpleNamespace(returncode=4,stdout=raw,stderr=b'')):
            self.assertTrue(b.call('print','ai.engineeringos.linuxbridge.synthetic')['absent'])
    def test_systemd_loaded_entry_positive_and_independent_negative_fields(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();label='ai.engineeringos.linuxbridge.synthetic';path=root/(label+'.service');args=['/owned/python','/owned/runner','--config','/owned/config.json']
            unit={'ProgramArguments':args,'WorkingDirectory':'/owned/work','StandardOutPath':'/owned/out','StandardErrorPath':'/owned/err'};path.write_bytes(P.encode_unit(unit));path.chmod(0o600)
            c={'domain_id':'synthetic','schema_version':3,'config_path':'/owned/config.json','service':{'launchagents':str(root),'interpreter':args[0],'program':args[1]}}
            props={'Id':label+'.service','LoadState':'loaded','ActiveState':'active','MainPID':'1234','FragmentPath':str(path),'ExecStart':'{ path=/owned/python ; argv[]='+' '.join(args)+' ; ignore_errors=no ; pid=1234 ; code=(null) ; status=0/0 }','InvocationID':uuid.uuid4().hex,'DropInPaths':'','ControlGroup':'/user.slice/user-'+str(os.getuid())+'.slice/user@'+str(os.getuid())+'.service/app.slice/'+label+'.service','KillMode':'control-group','KillSignal':'15','SendSIGKILL':'no','SendSIGHUP':'no','TimeoutStopUSec':'15s'}
            def call(argv,**kw):return SimpleNamespace(returncode=0,stdout=('\n'.join(k+'='+v for k,v in props.items())).encode(),stderr=b'')
            with patch.object(P,'require_linux'),patch.object(P,'cgroup_empty',side_effect=lambda _:props['MainPID']=='0'),patch.object(P.subprocess,'run',side_effect=call):
                self.assertEqual(P.SystemdUser(c).call('print',label)['pid'],1234)
                for key,value in [('Id','foreign'),('FragmentPath','/foreign'),('ExecStart','foreign'),('DropInPaths','/override.conf'),('MainPID','bad'),('SendSIGKILL','yes'),('KillMode','process'),('KillSignal','9'),('SendSIGHUP','yes'),('TimeoutStopUSec','1min'),('ControlGroup','/foreign')]:
                    old=props[key];props[key]=value
                    with self.subTest(key=key),self.assertRaises((Rejected,ValueError)):P.SystemdUser(c).call('print',label)
                    props[key]=old
                props.update(ActiveState='inactive',MainPID='0');self.assertTrue(P.SystemdUser(c).call('print',label)['absent'])

    def test_remaining_cgroup_blocks_absence_start_and_restart_with_one_cooperative_stop(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();label='ai.engineeringos.linuxbridge.synthetic';path=root/(label+'.service');args=['/owned/python','/owned/runner','--config','/owned/config.json']
            unit={'ProgramArguments':args,'WorkingDirectory':'/owned/work','StandardOutPath':'/owned/out','StandardErrorPath':'/owned/err'};path.write_bytes(P.encode_unit(unit));path.chmod(0o600)
            c={'domain_id':'synthetic','schema_version':3,'config_path':'/owned/config.json','service':{'launchagents':str(root),'interpreter':args[0],'program':args[1]}}
            props={'Id':label+'.service','LoadState':'loaded','ActiveState':'failed','MainPID':'0','FragmentPath':str(path),'ExecStart':'{ path=/owned/python ; argv[]='+' '.join(args)+' ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }','InvocationID':uuid.uuid4().hex,'DropInPaths':'','ControlGroup':'/user.slice/user-'+str(os.getuid())+'.slice/user@'+str(os.getuid())+'.service/app.slice/'+label+'.service','KillMode':'control-group','KillSignal':'15','SendSIGKILL':'no','SendSIGHUP':'no','TimeoutStopUSec':'15s'}
            effects=[];empty=False
            def call(argv,**kw):
                if argv[2]!='show':effects.append(argv[2]);return SimpleNamespace(returncode=0,stdout=b'',stderr=b'')
                return SimpleNamespace(returncode=0,stdout=('\n'.join(k+'='+v for k,v in props.items())).encode(),stderr=b'')
            class Isolated(P.SystemdUser):production=False
            b=Isolated(c)
            with patch.object(P,'require_linux'),patch.object(P,'cgroup_empty',side_effect=lambda _:empty),patch.object(P.subprocess,'run',side_effect=call):
                status=b.call('print',label);self.assertIsNone(status['pid']);self.assertFalse(status['absent']);self.assertFalse(status['cgroup_empty'])
                for verb in ('bootstrap','kickstart'):
                    with self.subTest(verb=verb),self.assertRaises(Rejected):b.call(verb,label)
                self.assertEqual(effects,[]);self.assertEqual(b.call('bootout',label)['returncode'],0);self.assertEqual(effects,['stop'])
                self.assertFalse(b.call('print',label)['absent'])
                props['SendSIGKILL']='yes'
                with self.assertRaises(Rejected):b.call('bootout',label)
                self.assertEqual(effects,['stop']);props['SendSIGKILL']='no'
                empty=True;self.assertTrue(b.call('print',label)['absent']);self.assertEqual(b.call('bootstrap',label)['returncode'],0);self.assertEqual(effects,['stop','start'])
                with patch.object(P.subprocess,'run',side_effect=__import__('subprocess').TimeoutExpired(['systemctl'],15,stderr=b'bounded failure')),self.assertRaises(Rejected):b.call('bootout',label)
                self.assertEqual(effects,['stop','start'])
    def test_cgroup_v2_descendant_population_missing_and_replacement_checks(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();child=root/'owned';child.mkdir();events=child/'cgroup.events';events.write_text('populated 1\nfrozen 0\n')
            original_open=os.open;original_stat=os.stat;seen=[]
            def op(path,*a,**kw):
                if path=='/sys/fs/cgroup':path=root
                fd=original_open(path,*a,**kw);seen.append(fd);return fd
            def stat_path(path,*a,**kw):return original_stat(root if path=='/sys/fs/cgroup' else path,*a,**kw)
            def statfs(fd,buffer):ctypes.memmove(buffer,(0x63677270).to_bytes(8,sys.byteorder),8);return 0
            with patch.object(P,'require_linux'),patch.object(P,'LIB',SimpleNamespace(fstatfs=statfs)),patch.object(P.os,'open',side_effect=op),patch.object(P.os,'stat',side_effect=stat_path):
                self.assertFalse(P.cgroup_empty('/owned'));events.write_text('populated 0\n');self.assertTrue(P.cgroup_empty('/owned'));self.assertTrue(P.cgroup_empty('/missing'))
                events.write_text('populated 0\npopulated 1\n')
                with self.assertRaises(Rejected):P.cgroup_empty('/owned')
                events.write_text('populated 0\n');(root/'alias').symlink_to(child)
                with self.assertRaises(Rejected):P.cgroup_empty('/alias')
                def replaced(path,*a,**kw):
                    s=stat_path(path,*a,**kw)
                    return SimpleNamespace(st_dev=s.st_dev,st_ino=s.st_ino+1) if path=='owned' else s
                with patch.object(P.os,'stat',side_effect=replaced),self.assertRaises(Rejected):P.cgroup_empty('/owned')
                with self.assertRaises(Rejected):P.cgroup_empty('/owned/../other')
            for fd in set(seen):
                with self.assertRaises(OSError):os.fstat(fd)
