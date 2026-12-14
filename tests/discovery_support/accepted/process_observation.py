"""Darwin process start/parent/group observations; no ps or environment reads."""
import ctypes, os, sys
if sys.platform != 'darwin': raise RuntimeError('DARWIN_REQUIRED')
class BSD(ctypes.Structure):
    _fields_ = [(n,ctypes.c_uint32) for n in ('flags','status','xstatus','pid','ppid','uid','gid','ruid','rgid','svuid','svgid','reserved')] + [('comm',ctypes.c_char*16),('name',ctypes.c_char*32)] + [(n,ctypes.c_uint32) for n in ('nfiles','pgid','jobc','dev','tpgid')] + [('nice',ctypes.c_int32),('start_sec',ctypes.c_uint64),('start_usec',ctypes.c_uint64)]
lib=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True)
lib.proc_pidinfo.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_int]
lib.proc_pidinfo.restype=ctypes.c_int
def identity(pid):
    b=BSD();n=lib.proc_pidinfo(pid,3,0,ctypes.byref(b),ctypes.sizeof(b))
    if n==0:return None
    if n!=ctypes.sizeof(b):raise OSError('PROCESS_IDENTITY_SIZE')
    return {n:int(getattr(b,n)) for n in ('pid','ppid','pgid','uid','start_sec','start_usec','status')}
def same(a,b):return b is not None and all(a[k]==b[k] for k in ('pid','uid','start_sec','start_usec'))

