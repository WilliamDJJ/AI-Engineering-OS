"""Platform selection from the explicit deployment, retaining Mac record bytes."""
import plistlib,sys
from .local import Rejected

def linux(config):return config.get('deployment_mode')=='NATIVE_LINUX_NEW_REQUESTS'
def label(config):return ('ai.engineeringos.linuxbridge.' if linux(config) else 'ai.engineeringos.macbridge.')+config['domain_id']
def filename(config):return label(config)+('.service' if linux(config) else '.plist')
def encode(config,value):
    if linux(config):
        from .linux_platform import encode_unit
        return encode_unit(value)
    return plistlib.dumps(value,sort_keys=True)
def decode(config,raw):
    if linux(config):
        from .linux_platform import decode_unit
        return decode_unit(raw)
    return plistlib.loads(raw)
def boundary(config=None):
    if config is not None and linux(config):
        from .linux_platform import SystemdUser
        return SystemdUser(config)
    from .lifecycle import NativeLaunchctl
    return NativeLaunchctl()
def boot_identity():
    if sys.platform=='linux':
        from .linux_platform import boot_identity as read
        return read()
    import subprocess
    cp=subprocess.run(['/usr/sbin/sysctl','-n','kern.boottime'],capture_output=True,timeout=5,check=True)
    if not cp.stdout.strip():raise Rejected('Boot identity unavailable')
    return cp.stdout.decode().strip()
