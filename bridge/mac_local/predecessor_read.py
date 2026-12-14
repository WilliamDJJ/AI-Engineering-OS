"""AIEB-PREDECESSOR-READ/1: explicit interpretation, never writer authority.

The binding stores immutable input bytes and references, not a successful
validation. Every use authenticates its native reviews and freshly verifies
both the executing consumer and the distinct target artifact.
"""
from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
from .local import Rejected, fields, strict_json
from .protocol.rendering import canonical_json_bytes

CONTRACT = 'AIEB-PREDECESSOR-READ/1'
PROFILE = 'AIEB-INSTALLED-1.1.1-COMPLETED/1'
TARGET_SOURCE = '8955e5c072a2d455a5a82ad3879bd8b02d1ddb57465a2f3176c7d472bc6bb66c'
TARGET_RUNNER = '49f07acbe9349fff3aadc51b97c107d74a1c8441ed23ae16e374c6d149dbfe08'
PURPOSE = 'RECOVERY_COMPLETED_PREDECESSOR_READ'


def require(value, reason):
    if not value:raise Rejected(reason)


def digest(value):
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def descriptor(value):
    fields(value, {'schema', 'contract', 'purpose', 'profile', 'target', 'consumer', 'procedure'})
    require(type(value['schema']) is int and value['schema'] == 1 and
            (value['contract'], value['purpose'], value['profile']) == (CONTRACT, PURPOSE, PROFILE),
            'Unsupported predecessor read contract/profile/purpose')
    t=value['target'];c=value['consumer']
    fields(t, {'config', 'config_sha256', 'domain_id', 'generation', 'root', 'genesis',
               'revision', 'schema_version', 'source_sha256', 'candidate_source_sha256',
               'installation_sha256', 'package_manifest_sha256', 'runner_sha256'})
    fields(c, {'installation', 'installation_sha256', 'source_sha256',
               'package_manifest_sha256', 'validator_sha256'})
    require(t['schema_version'] == 4 and type(t['schema_version']) is int and
            t['source_sha256'] == t['candidate_source_sha256'] == TARGET_SOURCE and
            t['runner_sha256'] == TARGET_RUNNER, 'Unsupported target validator/source')
    for ref in (t['config'], value['procedure']):fields(ref, {'path','sha256'})
    require(digest(c['installation']) == c['installation_sha256'] and
            c['installation']['source_sha256'] == c['source_sha256'] and
            c['installation']['package_manifest_sha256'] == c['package_manifest_sha256'],
            'Consumer installation descriptor differs')
    return value


def annex_descriptor(annex, *, acquisition=None):
    from . import maintenance_recovery as R
    require(annex['schema'] == 3, 'Explicit schema 3 predecessor read required')
    ref=annex['predecessor_read']
    fields(ref, {'path','sha256'})
    require(ref in annex['source_binding']['sources'] and
            annex['source_binding']['predecessor_read'] == ref,
            'Read descriptor absent from reviewed source closure')
    value=descriptor(strict_json(R.reference(ref, objects=annex['objects'],acquisition=acquisition,role='read-descriptor')))
    require(value['target']['config'] == annex['predecessor'] and
            all(value['target'][k] == annex[k] for k in ('domain_id','generation','root')) and
            value['target']['source_sha256'] == annex['source_binding']['predecessor_source'],
            'Read target differs from recovery subject')
    require(value['procedure'] in annex['source_binding']['sources'],
            'Read procedure manifest must be independently source-bound')
    return value


@dataclass(frozen=True)
class Binding:
    envelope_bytes: bytes
    descriptor_bytes: bytes
    reader: object
    deployment: object
    boot: str
    forward: bool
    observation: bool = False

    @classmethod
    def from_envelope(cls, envelope, *, reader, deployment, boot, forward=True, observation=False):
        from . import maintenance_recovery as R
        annex=R.authenticate(envelope, reader, deployment, boot=boot,
                             forward=forward, observation=observation)['annex']
        value=annex_descriptor(annex)
        result=cls(canonical_json_bytes(envelope), canonical_json_bytes(value),
                   reader, deployment, boot, forward, observation)
        result.verify(strict_json(R.reference(annex['predecessor'], objects=annex['objects'])))
        return result

    def value(self):
        return descriptor(strict_json(self.descriptor_bytes))

    def verify(self, config):
        from . import installation as I, maintenance_recovery as R
        from .domain import OwnedTree
        from . import completed_unit
        from . import platform_service
        I.require_entry()
        require(platform_service.boot_identity()==self.boot,'Predecessor reader boot changed')
        envelope=strict_json(self.envelope_bytes)
        annex=R.authenticate(envelope, self.reader, self.deployment, boot=self.boot,
                             forward=self.forward, observation=self.observation)['annex']
        return self.verify_local(config, annex)

    def verify_local(self, config, annex, *, attempt=None):
        # The real boot subprocess is always outside the file-only segment.
        from . import installation as I, platform_service, verification_acquisition as A
        from contextlib import nullcontext
        supported=A.Acquisition.supported()
        I.require_entry()
        require(platform_service.boot_identity()==self.boot,'Predecessor reader boot changed')
        if attempt is None:attempt=annex.get('operation_id') or hashlib.sha256(self.descriptor_bytes).hexdigest()
        context=(A.segment(self.acquisition_requests(annex),attempt=attempt)
                 if supported else nullcontext(None))
        with context as acquisition:
            result=self._verify_local_files(config,annex,acquisition=acquisition)
        return result

    def _verify_local_files(self, config, annex, *, acquisition):
        from . import installation as I, maintenance_recovery as R, completed_unit, verification_acquisition as A
        from .domain import OwnedTree
        value=annex_descriptor(annex,acquisition=acquisition)
        require(canonical_json_bytes(value) == self.descriptor_bytes, 'Read descriptor changed')
        t=value['target'];c=value['consumer']
        target=strict_json(R.reference(t['config'],objects=annex['objects'],acquisition=acquisition,role='target-config'))
        require(target == config and digest(config) == t['config_sha256'] and
                all(config[k] == t[k] for k in ('domain_id','generation','root','genesis',
                    'revision','schema_version','source_sha256','candidate_source_sha256')) and
                digest(config['installation']) == t['installation_sha256'] and
                config['installation']['package_manifest_sha256'] == t['package_manifest_sha256'],
                'Exact target configuration required')
        i=c['installation']
        I.verify({'installation':i, 'service':{'interpreter':i['interpreter']},
                  'source_sha256':c['source_sha256']},acquisition=acquisition,role='current')
        I.verify_target(config,acquisition=acquisition,role='target')
        target_runner=Path(config['installation']['package_root'])/'mac_local/runner.py'
        require(hashlib.sha256(OwnedTree(target_runner.parent).read(target_runner.name) if acquisition is None else A.read(acquisition,target_runner,'target-runner',raw=True)).hexdigest() ==
                t['runner_sha256'], 'Target completed validator changed')
        actual=Path(completed_unit.__file__)
        require(hashlib.sha256(OwnedTree(actual.parent).read(actual.name) if acquisition is None else A.read(acquisition,actual,'current-validator',raw=True)).hexdigest() ==
                c['validator_sha256'], 'Actual completed validator changed')
        manifest=strict_json(R.reference(value['procedure'],objects=annex['objects'],acquisition=acquisition,role='procedure-manifest'))
        fields(manifest, {'schema','files'})
        require(manifest['schema'] == 1 and isinstance(manifest['files'],dict) and
                1 <= len(manifest['files']) <= 64, 'Bounded private procedure closure required')
        root=Path(value['procedure']['path']).parent
        for name, sha in manifest['files'].items():
            require(Path(name).name == name and name not in ('.','..'), 'Private procedure member')
            member = {'path':str(root/name), 'sha256':sha}
            matches = [ref for ref in annex['source_binding']['sources']
                       if isinstance(ref, dict) and ref.get('path') == member['path']]
            require(matches == [member], 'Private procedure member source proof missing or contradictory')
            R.reference(member,objects=annex['objects'],acquisition=acquisition,role='procedure-member')
        return self.identities()

    def acquisition_requests(self, annex):
        from . import installation as I, verification_acquisition as A, maintenance_recovery as R, completed_unit
        value=annex_descriptor(annex);t=value['target'];c=value['consumer']
        config=strict_json(R.reference(t['config'],objects=annex['objects']))
        manifest=strict_json(R.reference(value['procedure'],objects=annex['objects']))
        fields(manifest,{'schema','files'})
        require(manifest['schema']==1 and isinstance(manifest['files'],dict) and 1<=len(manifest['files'])<=64,
                'Bounded private procedure plan required')
        requests=[A.request(annex['predecessor_read']['path'],'read-descriptor',raw=True),
                  A.request(t['config']['path'],'target-config',raw=True)]
        i=c['installation']
        current={'installation':i,'service':{'interpreter':i['interpreter']},'source_sha256':c['source_sha256']}
        requests.extend(I.acquisition_requests(current,executing=True,role='current'))
        requests.extend(I.acquisition_requests(config,executing=False,role='target'))
        requests.extend([A.request(Path(config['installation']['package_root'])/'mac_local/runner.py','target-runner',raw=True),
                         A.request(Path(completed_unit.__file__),'current-validator',raw=True),
                         A.request(value['procedure']['path'],'procedure-manifest',raw=True)])
        root=Path(value['procedure']['path']).parent
        for name in manifest['files']:
            require(Path(name).name==name and name not in ('.','..'),'Private procedure member')
            requests.append(A.request(root/name,'procedure-member',raw=True))
        return requests

    def verify_historical(self):
        from . import maintenance_recovery as R
        self.verify(strict_json(R.reference(self.value()['target']['config'])))

    def identities(self):
        value=self.value()
        return {'contract':CONTRACT, 'profile':PROFILE, 'descriptor_sha256':digest(value),
                'consumer_source_sha256':value['consumer']['source_sha256'],
                'consumer_installation_sha256':value['consumer']['installation_sha256'],
                'target_source_sha256':value['target']['source_sha256'],
                'target_installation_sha256':value['target']['installation_sha256'],
                'validator_sha256':value['consumer']['validator_sha256']}


def from_reference(reference, *, reader, deployment, boot, forward=True, observation=False):
    from . import maintenance_recovery as R
    envelope=strict_json(R.reference(reference))
    annex=R.shape(strict_json(R.reference(envelope['annex'])))
    if annex['schema'] != 3:return None
    return Binding.from_envelope(envelope, reader=reader, deployment=deployment,
                                 boot=boot, forward=forward, observation=observation)
