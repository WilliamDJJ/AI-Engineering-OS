"""Offline controls for the closed two-job source graph. All tools are inert fixtures."""
from pathlib import Path
import base64
import json
import os

OUTCOMES = {
    'normal': (True,0,2,None),
    'prelink_cache': (False,1,1,'INTEGRATED_CACHE_STABILITY'),
    'prelaunch_source_mode': (False,1,0,'CLI_SOURCE_MODE'),
    'diagnostic_cache': (False,1,2,'INTEGRATED_DIAGNOSTIC_ERRORS'),
    'nonzero_diagnostic_cache': (False,1,2,'COMPILER_EXIT_NONZERO'),
    'frontend_fail': (False,1,1,'COMPILER_EXIT_NONZERO'),
    'link_fail': (False,1,2,'COMPILER_EXIT_NONZERO'),
    'approval': (False,1,0,'LINK_INDEPENDENT_REVIEW_REQUIRED'),
    'old_effect': (False,1,0,'LINK_REVIEW_SUBJECT'),
    'role': (False,1,0,'INTEGRATED_JOBS_BINDING'),
    'argv': (False,1,0,'INTEGRATED_JOBS_BINDING'),
    'seed': (False,1,0,'SOURCE_TEMPLATE_RELATIONSHIP'),
    'template': (False,1,0,'SINGLE_SOURCE_RELEASE_TEMPLATE'),
    'owner': (False,1,0,'INTEGRATED_OWNER_BINDING'),
    'tool': (False,1,0,'LINK_REVIEW_SUBJECT'),
    'deadline': (False,1,0,'LINK_REVIEWED_ENDS'),
    'sdk': (False,1,0,'INTEGRATED_SDK_VERSION'),
    'saved_descriptor': (False,0,2,'PIN_BYTES'),
    'saved_alias': (False,0,2,'ALIAS_REFUSED'),
    'saved_mode': (False,0,2,'CLI_SOURCE_MODE'),
    'saved_old_receipt': (False,0,2,'INTEGRATED_RECEIPT_NOT_EQUAL'),
    'saved_identity': (False,0,2,'CLI_SOURCE_REPLACED'),
    'saved_order': (False,0,2,'CLI_SOURCE_BYTES'),
    'saved_extra': (False,0,2,'SINGLE_SOURCE_ENTRY_SET'),
    'saved_receipt': (False,0,2,'INTEGRATED_RECEIPT_NOT_EQUAL'),
}
def mode(variant):
    if variant.startswith('saved_'):
        return 'integrated_adhoc_saved_single_'+variant.removeprefix('saved_')
    return 'integrated_adhoc_single_'+variant

CASES = {mode(k):v for k,v in OUTCOMES.items()}
FAMILIES = {'wheel_source_'+k:[mode(k)] for k in OUTCOMES}


def after(config):
    entry=Path(config['output'])/'entry'
    case=config['mode']
    joined=entry/'cli-source/main.swift'
    if case==mode('saved_identity'):
        data=joined.read_bytes()
        joined.rename(entry/'original-source')
        joined.write_bytes(data)
        joined.chmod(0o600)
    elif case==mode('saved_descriptor'):
        descriptor=entry/'runtime.prestart'
        data=descriptor.read_bytes()
        descriptor.write_bytes(b'X'+data[1:])
    elif case==mode('saved_alias'):
        held=entry.parent.parent/'saved-original-source'
        joined.rename(held)
        joined.symlink_to(held)
    elif case==mode('saved_mode'):
        joined.chmod(0o640)
    elif case==mode('saved_old_receipt'):
        path=entry/'integrated-assessment.json'
        receipt=json.loads(path.read_bytes())
        receipt['schema']='INTEGRATED_STAGING_ASSESSMENT/4'
        receipt.pop('single_source_sha256')
        path.write_text(json.dumps(receipt))
    elif case==mode('saved_order'):
        joined.write_bytes((entry/'main.swift').read_bytes()+(entry/'NativePrestart.swift').read_bytes())
    elif case==mode('saved_extra'):
        (entry/'unexpected.o').write_bytes(b'ordinary unused fixture')
    elif case==mode('saved_receipt'):
        path=entry/'integrated-assessment.json'
        receipt=json.loads(path.read_bytes())
        receipt['single_source_sha256']='0'*64
        path.write_text(json.dumps(receipt))



# The fixture owner changes metadata on one of its own synthetic files. These controls run in the ordinary host poll, outside the product.
CHECKPOINT_CASES = {
    mode('prelink_cache'): ('after_0', 1),
    mode('prelaunch_source_mode'): ('materialized', None),
    mode('diagnostic_cache'): ('before_1', 2),
    mode('nonzero_diagnostic_cache'): ('before_1', 2),
}


def checkpoint_observer(config):
    label = config['mode']
    if label not in CHECKPOINT_CASES:
        return None
    if config['scope'] != 'inert_source_fixture':
        raise ValueError('INERT_CHECKPOINT_FIXTURE_REQUIRED')
    entry = Path(config['output'])/'entry'
    phase, ordinal = CHECKPOINT_CASES[label]
    checkpoint = entry/'runtime-materialization.json' if ordinal is None else entry/f'cache-{ordinal}.json'

    def observe():
        try:
            data = checkpoint.read_bytes()
            recorded = json.loads(data)
        except (FileNotFoundError, json.JSONDecodeError):
            return None
        if ordinal is None:
            if recorded['schema']!='EXISTING_RUNTIME_MATERIALIZATION/3':
                raise ValueError('FIXTURE_MATERIALIZATION_SCHEMA')
            path=entry/'cli-source/main.swift'
            with path.open('rb') as joined:
                os.fchmod(joined.fileno(),0o640)
            return {'phase':phase,'source_path':str(path),'mode':0o640}
        if recorded['phase'] != phase:
            raise ValueError('FIXTURE_CHECKPOINT_PHASE')
        path = entry/'module-cache/combined_object.tmp'
        with path.open('rb') as cache:
            if cache.read(32) != b'opaque synthetic':
                raise ValueError('FIXTURE_CACHE_MEMBER')
            before = os.fstat(cache.fileno())
            os.utime(cache.fileno(), ns=(before.st_atime_ns, before.st_mtime_ns+1000000000))
            after = os.fstat(cache.fileno())
        return {'phase':phase,'cache_path':str(path),'before_mtime_ns':before.st_mtime_ns,
                'after_mtime_ns':after.st_mtime_ns}
    return observe


def partial_check(config, owner, count, rows, observation=None):
    from stage_io import parse, pinned, require
    entry=Path(config['output'])/'entry'
    response=owner['response']
    require(response['disposition']=='FAILED_PARTIAL_HELD' and response['accepted'] is False,
            'PARTIAL_WHEEL_JOB_DISPOSITION')
    names=['job-'+str(i)+'-raw.json' for i in range(count)]
    phases=[phase+'_'+str(i) for i in range(count) for phase in ('before','after')]
    case=config['mode']
    if case in (mode('prelink_cache'),mode('prelaunch_source_mode')):
        phases.append('before_'+str(count))
    names.extend('cache-'+str(i)+'.json' for i in range(len(phases)))
    refs=response['retained_evidence']
    require([r['path'] for r in refs]==[str(entry/name) for name in names],'PARTIAL_WHEEL_JOB_RECEIPTS')
    docs=[parse(pinned(r,rows)) for r in refs]
    require(all(v['physical_collection'] and v['group_absent'] for v in docs[:count])
            and [v['phase'] for v in docs[count:]]==phases,'PARTIAL_WHEEL_JOB_COLLECTION')
    if case in CHECKPOINT_CASES:
        require(observation and observation['phase']==CHECKPOINT_CASES[case][0],
                'CHECKPOINT_FIXTURE_OBSERVATION')
        require(not any((entry/n).exists() for n in ('integrated-staging.json','integrated-assessment.json'))
                and (entry.parent.parent/('.stage-attempt-'+config['invocation']+'.json')).is_file(),
                'FAILED_WHEEL_INVOCATION_STATE')
        errors=response['errors']
        chain=[v['error'] for v in [errors['primary'],*errors['secondaries']]]
        expected=[CASES[case][3]]
        if case==mode('nonzero_diagnostic_cache'):
            expected.append('INTEGRATED_DIAGNOSTIC_ERRORS')
        if case in (mode('diagnostic_cache'),mode('nonzero_diagnostic_cache')):
            expected.append('INTEGRATED_LINK_CACHE_CHANGED')
            require(b'error: benign fixture diagnostic' in base64.b64decode(docs[count-1]['streams']['stderr'],validate=True),
                    'RETAINED_FIXTURE_DIAGNOSTIC')
        require(len(chain)==len(expected) and all(reason in error for reason,error in zip(expected,chain)),
                'CHECKPOINT_PRIMARY_SECONDARY_ORDER')
        if case==mode('prelaunch_source_mode'):
            require((entry/'cli-source/main.swift').stat().st_mode & 0o777 == observation['mode'],'FIXTURE_SOURCE_MODE')
        else:
            before,after=[d['inventory'] for d in docs[-2:]]
            def cache_member(inv):
                return next(x for x in inv['objects'] if x['path']=='combined_object.tmp')
            left,right=cache_member(before),cache_member(after)
            require(before!=after and left['sha256']==right['sha256'] and
                    left['object']['mtime_ns']==observation['before_mtime_ns'] and
                    right['object']['mtime_ns']==observation['after_mtime_ns'] and
                    left['object']['mtime_ns']!=right['object']['mtime_ns'],'OBSERVED_FIXTURE_INVENTORY_CHANGE')
    return refs
