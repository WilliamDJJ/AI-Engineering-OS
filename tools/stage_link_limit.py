"""Process-limit contract for the versioned, reviewed direct-link job on Darwin."""
import base64
import json
import math
import os
from pathlib import Path
import resource
import stat
import sys
import time

from stage_io import absolute_real, parse, pinned, require, sha

BOUNDARY = 'PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'
DECLARATION = 'SIGNED_LINK_PROCESS_LIMIT/1'
OBSERVATION = 'LINK_PROCESS_LIMIT_OBSERVATION/1'
IDENTITY = ('pid', 'ppid', 'pgid', 'uid', 'start_sec', 'start_usec')
ZERO = (0, 0)


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())


def resource_id():
    value = getattr(resource, 'RLIMIT_NPROC', None)
    require(sys.platform == 'darwin' and type(value) is int, 'LINK_PROCESS_LIMIT_UNAVAILABLE')
    return value


def read_limits():
    try:
        return list(resource.getrlimit(resource_id()))
    except (ValueError,OSError) as error:
        raise ValueError('LINK_PROCESS_LIMIT_QUERY') from error


def uids():
    real, effective = os.getuid(), os.geteuid()
    require(real == effective and real > 0, 'LINK_NONPRIVILEGED_UID')
    return real, effective


def declaration(request_ends):
    """Prepare the prospective input. The operator supplies the original absolute ends."""
    real, effective = uids()
    path = Path(__file__).resolve(strict=True)
    data = path.read_bytes()
    return {'schema':DECLARATION, 'resource':'RLIMIT_NPROC', 'soft':0, 'hard':0,
            'real_uid':real, 'effective_uid':effective, 'request_ends':dict(request_ends),
            'checker':{'path':str(path), 'size':len(data), 'sha256':sha(data)}}


def validate_declaration(v):
    require(type(v) is dict and set(v)=={'schema','resource','soft','hard','real_uid','effective_uid','request_ends','checker'}
            and v['schema']==DECLARATION and v['resource']=='RLIMIT_NPROC'
            and all(type(v[k]) is int and v[k]==0 for k in ('soft','hard')), 'LINK_PROCESS_LIMIT_DECLARATION')
    require(all(type(v[k]) is int for k in ('real_uid','effective_uid'))
            and (v['real_uid'], v['effective_uid'])==uids(), 'LINK_NONPRIVILEGED_UID')
    ends=v['request_ends']
    require(type(ends) is dict and set(ends)=={'work_wall_ms','outer_wall_ms','batch_wall_ms','end'}
            and ends['end'] is None and all(type(ends[k]) in (int,float) and math.isfinite(ends[k])
                for k in ('work_wall_ms','outer_wall_ms','batch_wall_ms'))
            and 0<ends['work_wall_ms']<=ends['outer_wall_ms']<=ends['batch_wall_ms'], 'LINK_REVIEWED_ENDS')
    ref=v['checker']
    require(type(ref) is dict and set(ref)=={'path','size','sha256'} and ref['path']==str(Path(__file__).resolve(strict=True))
            and type(ref['size']) is int and 0<ref['size']<=65536, 'LINK_LIMIT_CHECKER')
    resource_id()


def job_contract(plan, b):
    v=plan['process_limit']
    validate_declaration(v)
    require(plan['owner_uid']==v['real_uid'], 'LINK_NONPRIVILEGED_UID')
    gates=[r for r in plan['object']['source'] if r['path']==str(Path(__file__).with_name('stage_exec.py'))]
    require(len(gates)==1,'LINK_LIMIT_GATE_BINDING')
    gate=gates[0]
    operands={'gate':gate,'wrapper':b['common']['wrapper'],'linker':plan['linker'],
              'sdk':plan['object']['sdk'],'sdk_version':plan['sdk_version'],'inputs':plan['link_inputs'],
              'runtime':plan['link_runtime'],'common':b['common'],'logical_argv':b['logical_argv'],
              'physical_argv':b['physical_argv'],'policy_sha256':b['policy_sha256'],'output':b['output']}
    return {'declaration':v,'invocation':plan['invocation'],'inputs_sha256':digest(operands),
            'gate':gate,'wrapper':b['common']['wrapper'],'linker':plan['linker']}


def check_images(contract, rows):
    for ref in (contract['gate'],contract['declaration']['checker'],contract['wrapper'],contract['linker']):
        path=absolute_real(ref['path'])
        mode=path.stat(follow_symlinks=False).st_mode
        require(stat.S_ISREG(mode) and not mode & (stat.S_ISUID | stat.S_ISGID | 0o022), 'LINK_LIMIT_IMAGE_MODE')
        pinned(ref,rows)


def check_boundary(b):
    require(b['schema']==BOUNDARY and b.get('role')=='link' and b.get('child_umask')==0o077,
            'LINK_LIMIT_ROLE')
    c=b['process_limit']
    require(type(c) is dict and set(c)=={'declaration','invocation','inputs_sha256','gate','wrapper','linker'}
            and type(c['inputs_sha256']) is str and len(c['inputs_sha256'])==64
            and c['gate']['path']==str(Path(__file__).with_name('stage_exec.py'))
            and c['wrapper']==b['common']['wrapper'] and c['wrapper']['path']==b['physical_argv'][0]
            and c['linker']['path']==b['logical_argv'][0], 'LINK_LIMIT_JOB')
    validate_declaration(c['declaration'])
    return c


def apply(b, end):
    """Called after the child consumes its owner permit and before the literal wrapper exec."""
    from stage_process import identity
    contract=check_boundary(b)
    rows=[]
    check_images(contract,rows)
    require(all(r['attempts']==1 and r['state']=='RELEASED' for r in rows), 'LINK_LIMIT_RELEASE')
    deadline=float(end)
    require(math.isfinite(deadline) and time.monotonic()<deadline, 'LINK_LIMIT_END')
    ident=identity(os.getpid())
    require(ident is not None and ident['uid']==contract['declaration']['real_uid']
            and ident['pgid']==ident['pid']==os.getpid(), 'LINK_LIMIT_CHILD_IDENTITY')
    before=read_limits()
    try:
        resource.setrlimit(resource_id(),ZERO)
    except (ValueError,OSError) as error:
        raise ValueError('LINK_PROCESS_LIMIT_SET') from error
    after=read_limits()
    require(tuple(after)==ZERO, 'LINK_PROCESS_LIMIT_READBACK')
    require(uids()==(contract['declaration']['real_uid'],contract['declaration']['effective_uid']), 'LINK_NONPRIVILEGED_UID')
    require(time.monotonic()<deadline, 'LINK_LIMIT_END')
    return {'schema':OBSERVATION,'contract_sha256':digest(contract),'invocation':contract['invocation'],
            'identity':{k:ident[k] for k in IDENTITY},'real_uid':os.getuid(),'effective_uid':os.geteuid(),
            'resource':'RLIMIT_NPROC','resource_id':resource_id(),'before':before,'after':after,
            'request_ends':contract['declaration']['request_ends'],'inherited_end':end}


def collected(raw, job, end):
    """Authenticate the original child handoff against the independently collected owner record."""
    b=job['confinement'];contract=check_boundary(b);decl=contract['declaration']
    stderr=base64.b64decode(raw['streams']['stderr'],validate=True)
    lines=[line for line in stderr.splitlines() if line.startswith(b'{"kind":"PUBLIC_CONFINEMENT_HANDOFF"')]
    require(len(lines)==1 and stderr.splitlines()[0]==lines[0], 'LINK_LIMIT_HANDOFF_COUNT')
    h=parse(lines[0])
    from stage_confinement import ENV_KEYS, tool_environment
    extra_env = tool_environment(b)
    wire=lambda a:sha(json.dumps(a,separators=(',',':')).encode())
    require(set(h)=={'kind','pid','policy_sha256','physical_sha256','logical_sha256','environment_keys',
                     'inherited_end','child_umask','process_limit'} | ({'developer_dir'} if extra_env else set())
            and h['pid']==raw['pid'] and h['policy_sha256']==b['policy_sha256'] and h['child_umask']==0o077
            and h['physical_sha256']==wire(b['physical_argv']) and h['logical_sha256']==wire(job['argv'])
            and h['environment_keys']==sorted((*ENV_KEYS, *extra_env)) and h.get('developer_dir')==extra_env.get('DEVELOPER_DIR') and h['inherited_end']==str(end), 'LINK_LIMIT_HANDOFF_BINDING')
    obs=h['process_limit'];parent=raw['parent_process_limit']
    expected={'schema':OBSERVATION,'contract_sha256':digest(contract),'invocation':contract['invocation'],
              'identity':{k:raw['acquired'][k] for k in IDENTITY},'real_uid':decl['real_uid'],
              'effective_uid':decl['effective_uid'],'resource':'RLIMIT_NPROC','resource_id':resource_id(),
              'before':parent['before'],'after':[0,0],'request_ends':decl['request_ends'],'inherited_end':str(end)}
    require(type(parent) is dict and set(parent)=={'pid','before','after'}
            and parent['pid']==raw['acquired']['ppid'] and type(parent['before']) is list and len(parent['before'])==2
            and all(type(v) is int for v in parent['before'])
            and digest(parent['before'])==digest(parent['after']), 'LINK_PARENT_LIMIT_CHANGED')
    require(digest(obs)==digest(expected), 'LINK_PROCESS_LIMIT_READBACK')
    return {**obs,'parent':parent}
