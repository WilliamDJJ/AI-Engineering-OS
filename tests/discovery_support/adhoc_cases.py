"""Inert format fixtures for the versioned signature check. No entry point or instructions."""
import json
from pathlib import Path
import struct
import time

import stage_existing_runtime as runtime
import stage_integrated as integrated
from stage_io import sha


def fixture(case='valid'):
    # The table describes data for a parser. Its small page holds no runnable program.
    import hashlib
    identifier = b'ai-engineering-os\0'
    offset = 512
    hashes = 88 + len(identifier)
    cd_length = hashes + 32
    used = 20 + cd_length
    extent = (used + 15) & ~15
    def segment(name, start, length, protection):
        return struct.pack('<II16sQQQQiiII', 0x19, 72, name, start, length, start,
                           length, protection, protection, 0, 0)
    build = struct.pack('<8I', 0x32, 32, 1, 13 << 16, 27 << 16, 1, 3, 1 << 16)
    sig = struct.pack('<4I', 0x1d, 16, offset, extent)
    commands = segment(b'__TEXT', 0, offset, 5) + segment(b'__LINKEDIT', offset, extent, 1) + build + sig
    commands += struct.pack('<2I2Q', 0x80000028, 24, 320, 0)
    count = 5
    if case == 'duplicate':
        commands += sig
        count += 1
    header = struct.pack('<8I', 0xfeedfacf, 0x0100000c, 0, 2, count, len(commands), 0, 0)
    page = (header + commands).ljust(offset, b'\0')
    flags = 2 if case == 'flags' else 0x20002
    prefix = struct.pack('>9I4B4I4Q', 0xfade0c02, cd_length, 0x20400, flags,
                         hashes, 88, 0, 1, offset, 32, 2, 0, 12, 0, 0, 0, 0, 0, 0, offset, 1)
    slot = 0x10000 if case == 'cms_slot' else 0
    cd = prefix + identifier + hashlib.sha256(page).digest()
    blob = struct.pack('>5I', 0xfade0cc0, used, 1, slot, 20) + cd
    data = page + blob.ljust(extent, b'\0')
    if case == 'content':
        return data[:offset-1] + b'\x01' + data[offset:]
    if case == 'page_hash':
        at = offset + 20 + hashes
        return data[:at] + bytes([data[at] ^ 1]) + data[at+1:]
    if case == 'truncated':
        return data[:-1]
    return data


OUTPUT = {'valid':None, 'missing':'LINK_SIGNATURE_MISSING','flags':'LINK_CODEDIRECTORY_SIGNER',
          'cms_slot':'LINK_SIGNATURE_SLOTS','duplicate':'LINK_SIGNATURE_COMMAND',
          'truncated':'LINK_SEGMENT','page_hash':'LINK_CODE_PAGE_HASH'}
SAVED = {'content':'LINK_CODE_PAGE_HASH', 'page_hash':'LINK_CODE_PAGE_HASH',
         'replaced':'INTEGRATED_PRODUCT_CHANGED','receipt':'INTEGRATED_RECEIPT_NOT_EQUAL'}
BINDING = {'tool':'LINK_REVIEW_SUBJECT','operand':'LINK_REVIEW_SUBJECT','argv':'INTEGRATED_JOBS_BINDING',
           'descendants':'INTEGRATED_LINK_SAFETY_UNRESOLVED','network':'INTEGRATED_LINK_SAFETY_UNRESOLVED',
           'unknown':'INTEGRATED_LINK_SAFETY_UNRESOLVED','approval':'LINK_INDEPENDENT_REVIEW_REQUIRED'}
CASES = {}
FAMILIES = {}
for phase, variants in [('output', OUTPUT), ('saved', SAVED), ('binding', BINDING)]:
    modes = []
    for suffix, error in variants.items():
        mode = 'integrated_adhoc_' + phase + '_' + suffix
        modes.append(mode)
        CASES[mode] = (error is None, 0 if phase == 'saved' or not error else 1,
                       0 if phase == 'binding' else 3, error)
    FAMILIES['signature_adhoc_' + phase] = modes


LIMIT_CASES = {
    'integrated_adhoc_limit_normal': (True,0,3,None),
    'integrated_adhoc_limit_approval': (False,1,0,'LINK_INDEPENDENT_REVIEW_REQUIRED'),
    'integrated_adhoc_limit_evidence': (False,1,0,'LINK_LIMIT_REVIEW_EVIDENCE'),
    'integrated_adhoc_limit_deadline': (False,1,0,'LINK_REVIEWED_ENDS'),
    'integrated_adhoc_saved_limit_receipt': (False,0,3,'INTEGRATED_RECEIPT_NOT_EQUAL'),
}
CASES.update(LIMIT_CASES)
FAMILIES['link_limit_normal']=['integrated_adhoc_limit_normal']
FAMILIES['link_limit_admission']=[n for n in LIMIT_CASES if n.startswith('integrated_adhoc_limit_') and not n.endswith('_normal')]
FAMILIES['link_limit_saved']=['integrated_adhoc_saved_limit_receipt']


from wheel_source_cases import CASES as SINGLE_CASES, FAMILIES as SINGLE_FAMILIES
CASES.update(SINGLE_CASES)
FAMILIES.update(SINGLE_FAMILIES)


def configure(plan, root, mode, write, ref, request_ends=None):
    from stage_runtime_format import objects
    single=mode in SINGLE_CASES
    limited=single or mode in LIMIT_CASES
    plan['schema'] = integrated.SINGLE_SCHEMA if single else integrated.LIMITED_SCHEMA if limited else integrated.SIGNED_SCHEMA
    if limited:
        import stage_link_limit as limits
        plan['process_limit']=limits.declaration(request_ends)
        plan['jobs']=integrated.jobs(plan)
    rows = []
    admitted = runtime.admitted(plan['runtime'], 'source', rows)
    observed = runtime.current(plan['runtime'], admitted, rows, time.monotonic() + 3)
    plan['runtime_objects'] = write(root/'runtime-objects.json',
                                    objects(observed, plan['runtime']['manifest']['sha256']))
    source = {'tools/'+Path(r['path']).name:r['sha256'] for r in plan['object']['source']}
    verifier = Path(integrated.__file__).with_name('stage_link_signature.py')
    if limited:
        source['tools/stage_link_limit.py']=plan['process_limit']['checker']['sha256']
    source['tools/'+verifier.name] = ref(verifier)['sha256']
    source['bridge/mac_local/data/native/NativePrestart.swift'] = plan['materialization_template']['sha256']
    plan['release_manifest'] = write(root/'release-manifest.json', {
        'version':plan['package_version'], 'source_files':source,
        'artifacts':{'dist/'+Path(plan['wheel']['path']).name:plan['wheel']['sha256']}})
    witness = write(root/'fixture-effects.json', {'scope':'inert source fixture only'})
    effect = {'schema':'DIRECT_LINK_EFFECTS/2','kind':'synthetic','signing':'linker-ad-hoc',
              'subject_sha256':integrated.signed_subject(plan),'linker_version':'1.0',
              'argv_sha256':sha(json.dumps(plan['jobs'][-1]['argv'],separators=(',',':')).encode()),
              'descendants':0,'network':False,'unresolved':[],
              'descendants_evidence':witness,'network_evidence':witness}
    if limited:
        c=plan['jobs'][-1]['confinement']['process_limit']
        effect.update(schema='DIRECT_LINK_EFFECTS/3',process_limit_sha256=integrated.digest(c))
        evidence={'schema':'LINK_PROCESS_LIMIT_REVIEW/1','kind':'synthetic','subject_sha256':effect['subject_sha256'],
                  'contract_sha256':effect['process_limit_sha256'],'evidence':witness}
        if mode.endswith('_evidence'):
            evidence['contract_sha256']='0'*64
        effect['descendants_evidence']=write(root/'inert-limit-review.json',evidence)
    if mode.endswith('_descendants'):
        effect['descendants'] = 1
    elif mode.endswith('_network'):
        effect['network'] = True
    elif mode.endswith('_unknown'):
        effect['descendants'] = None
    if single and mode.endswith('_old_effect'):
        effect['subject_sha256']='0'*64
    if single and mode.endswith('_sdk'):
        plan['sdk_version']='27.1'
    if single and mode.endswith('_role'):
        plan['jobs'][0]['role']='native_object'
    if single and mode.endswith('_owner'):
        plan['owner_uid']+=1
    plan['link_effects'] = write(root/'link-review.json', effect)
    if mode.endswith('_tool') or mode.endswith('_operand'):
        target = plan['linker'] if mode.endswith('_tool') else plan['link_inputs']['swift']
        p = Path(target['path'])
        p.rename(p.with_suffix('.original'))
        p.write_bytes(p.with_suffix('.original').read_bytes())
        p.chmod(p.with_suffix('.original').stat().st_mode & 0o777)
    elif mode.endswith('_argv'):
        plan['jobs'][-1]['argv'][1] = '-unexpected'


def verify_benign(config, reference, ends, receipt):
    return _verify_benign(config, reference, ends, receipt, [])


def _verify_benign(config, reference, ends, receipt, rows):
    """Read the harmless operand's own post-exec observation from the original owner bytes."""
    import base64
    from stage_capture import observed
    from stage_io import parse, require
    _, value=observed(reference,config,rows,ends)
    owner=value['result']['record']
    witness=receipt['link_process_limit']
    roles=integrated.roles_for(config['input_schema'])
    raw=owner['nodes']['command_'+str(roles.index('link'))]
    output=parse(base64.b64decode(raw['streams']['stdout'],validate=True))
    expected={'kind':'BENIGN_LIMIT_READBACK','pid':raw['pid'],'ppid':witness['parent']['pid'],
              'real_uid':witness['real_uid'],'effective_uid':witness['effective_uid'],
              'limits':[0,0],'end':str(owner['outer_end'])}
    require(output==expected and output['pid']==witness['identity']['pid']
            and output['limits']==witness['after'] and output['end']==witness['inherited_end'], 'BENIGN_AFTER_EXEC_READBACK')
    for name in ['command_'+str(i) for i,role in enumerate(roles) if role!='link']:
        node=owner['nodes'][name]
        require('parent_process_limit' not in node and b'"process_limit"' not in base64.b64decode(node['streams']['stderr']),
                'LIMIT_ON_OBJECT_JOB')
    return output


def after(config):
    mode = config['mode']
    if mode in SINGLE_CASES:
        from wheel_source_cases import after as after_single
        return after_single(config)
    if not mode.startswith('integrated_adhoc_saved_'):
        return
    path = Path(config['output'])/'entry/ai-engineering-os'
    case = mode.rsplit('_saved_', 1)[1]
    if case == 'limit_receipt':
        stored=path.with_name('integrated-assessment.json')
        v=json.loads(stored.read_bytes())
        v['link_process_limit']['after']=[0,1]
        stored.write_text(json.dumps(v))
    elif case == 'replaced':
        original = path.with_suffix('.retained')
        path.rename(original)
        path.write_bytes(original.read_bytes())
        path.chmod(original.stat().st_mode & 0o777)
    elif case == 'receipt':
        stored = path.with_name('integrated-assessment.json')
        value = json.loads(stored.read_bytes())
        value['link_observation_sha256'] = '0'*64
        stored.write_text(json.dumps(value))
    else:
        path.write_bytes(fixture(case))
