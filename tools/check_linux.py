"""Actual Linux scratch capabilities; never real provider/systemd mutations."""
import argparse,json,os,platform,subprocess,sys,tempfile,time
from pathlib import Path

def check():
    if not sys.flags.isolated or not sys.flags.no_site or not getattr(sys, '_aieb_native_prestart', None):
        raise ValueError('Use the verified installed native launcher run-script with this file hash')
    from bridge.mac_local.installation import require_entry
    require_entry()
    from bridge.mac_local import linux_platform as L,fs_identity as I
    from bridge.mac_local.initializer import rename_exclusive
    from bridge.mac_local.local import Rejected
    if sys.platform!='linux':raise RuntimeError('Must execute on actual Linux; no emulated result')
    result={'kernel':platform.release(),'architecture':platform.machine(),'python':platform.python_version(),'uid':os.getuid(),'real_syscalls':{},'native_service_effects':0,'provider_effects':0,'systemd_login_reboot':'NOT_RUN'}
    with tempfile.TemporaryDirectory(prefix='aieb-linux-') as tmp:
        root=Path(tmp).resolve();a=root/'source';b=root/'target';a.mkdir();rename_exclusive(a,b);a.mkdir()
        try:rename_exclusive(a,b)
        except OSError:result['real_syscalls']['exclusive_publication']='PASS'
        else:raise AssertionError('Replaced existing target')
        f=root/'file';f.write_bytes(b'isolated');f.chmod(0o600)
        try:
            before=I.persistent(f);selfsame=I.persistent(f);assert before==selfsame
            copy=root/'copy';copy.write_bytes(f.read_bytes());assert I.persistent(copy)!=before
            f.unlink();f.write_bytes(b'isolated');assert I.persistent(f)!=before
            result['real_syscalls']['persistent_identity']={'result':'PASS','filesystem':before['filesystem']}
        except Rejected as e:result['real_syscalls']['persistent_identity']={'result':'UNAVAILABLE_FAIL_CLOSED','reason':str(e)}
        # The real process consumer deliberately rejects whitespace in argv.
        child=subprocess.Popen([str(Path(sys.executable).resolve()),'-I','-B','-c',"__import__('time').sleep(10)"])
        try:
            first=L.process_identity(child.pid);assert first==L.process_identity(child.pid);result['real_syscalls']['process_incarnation']='PASS'
        finally:child.terminate();child.wait(timeout=5)
        result['probe_child']={'pid':child.pid,'returncode':child.returncode,'reaped':True}
        try:L.process_identity(child.pid)
        except Rejected:result['real_syscalls']['exited_process']='PASS'
        else:raise AssertionError('Accepted exited process')
        for kind in ('symlink','hardlink'):
            q=root/kind
            if kind=='symlink':q.symlink_to(f)
            else:os.link(f,q)
            try:I.persistent(q)
            except (Rejected,OSError):result['real_syscalls'][kind+'_reject']='PASS'
            else:raise AssertionError('Accepted alias')
    try:
        cp=subprocess.run(['/usr/bin/systemctl','--user','is-system-running'],capture_output=True,timeout=5)
        # Record only manager reachability/exit status; no environment or credentials.
        result['user_manager']={'reachable':cp.returncode==0,'returncode':cp.returncode}
    except (OSError,subprocess.TimeoutExpired) as e:result['user_manager']={'reachable':False,'reason':type(e).__name__}
    result['native_acceptance']=False
    return result

if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        result = check()
    except ValueError as error:
        parser.exit(2, str(error) + chr(10))
    print(json.dumps(result,indent=2))
