"""One file-bound private namespace; no ambient project imports or fallback.

The same root selects the same carrier class inside an operation. Fresh owners,
acceptance commands and workers independently load the same closed source set.
"""
from pathlib import Path
import hashlib, importlib, importlib.util, sys, types

ROOT = Path(__file__).resolve().parent
NAMES = ('owned_supervision', 'error_transfer', 'safe_errors',
         'process_observation', 'broker_context', 'finite_dispatch',
         'command_supervision', 'receipt_contract', 'confinement', 'host_collection')
PACKAGE = '_bound_dependency_' + hashlib.sha256(str(ROOT).encode()).hexdigest()

def module(name):
    if name not in NAMES:
        raise ImportError('UNREGISTERED_MODULE')
    package = sys.modules.get(PACKAGE)
    if package is None:
        package = types.ModuleType(PACKAGE)
        package.__path__ = [str(ROOT)]
        package.__package__ = PACKAGE
        package.__bound_root__ = str(ROOT)
        sys.modules[PACKAGE] = package
    if getattr(package, '__bound_root__', None) != str(ROOT) or package.__path__ != [str(ROOT)]:
        raise ImportError('CACHED_PACKAGE_MISMATCH')
    result = importlib.import_module('.' + name, PACKAGE)
    for key, value in list(sys.modules.items()):
        if key.startswith(PACKAGE + '.'):
            leaf = key[len(PACKAGE) + 1:]
            if leaf not in NAMES or Path(value.__file__).resolve() != ROOT / (leaf + '.py') or value.__spec__.origin != str(ROOT / (leaf + '.py')):
                raise ImportError('CACHED_MODULE_MISMATCH')
    return result

def identities():
    result = {}
    for name in ('finite_dispatch', 'safe_errors', 'error_transfer', 'owned_supervision', 'process_observation'):
        value = module(name)
        path = Path(value.__file__)
        result[name] = {**module('finite_dispatch').reference(path),
                        'qualified_name': value.__name__}
    d = module('finite_dispatch'); owner = module('safe_errors')
    if d.ET is not module('error_transfer') or owner.ET is not d.ET or d.Owner is not owner.Owner:
        raise ImportError('ERROR_OWNER_IDENTITY')
    return result

def ambient_observation():
    names=('finite_dispatch','safe_errors','owned_supervision','error_transfer')
    return {n:(sys.modules[n].__dict__.get('RLA_CACHE_SENTINEL')
               if type(sys.modules.get(n)) is types.ModuleType else None) for n in names}
