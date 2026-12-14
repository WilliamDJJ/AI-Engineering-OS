"""Projection of the single pinned wire contract; I/O uses the existing owner."""
from pathlib import Path
import json
from . import finite_dispatch as D

CONTRACT_PIN = {'path': str(Path(__file__).resolve().parent.parent / 'receipt-contract.json'), 'size': 1715, 'sha256': 'e47da68e33e03159caa4303d541a33b72dba8cb869e580ed85b9d4ac0d915dd2'}
P = json.loads(D.checked(CONTRACT_PIN))

def project(value):
    return {key: value[key] for key in P['binding_keys']}

def valid_binding(value, expected):
    return (type(value) is dict and list(value) == P['binding_keys']
            and type(value.get('assessor')) is dict
            and list(value['assessor']) == P['pin_keys']
            and value == project(expected))

def receipt(mode, binding, checks):
    return {'schema': P['assessment_schema'], 'mode': mode,
            'binding': project(binding), 'checks': checks,
            'PASS': bool(checks) and all(v is True for v in checks.values())}

def valid(value, expected, names, mode):
    return (type(value) is dict and set(value) == set(P['assessment_keys'])
            and value['schema'] == P['assessment_schema'] and value['mode'] == mode
            and value['PASS'] is True and valid_binding(value['binding'], expected)
            and type(value['checks']) is dict and bool(value['checks'])
            and set(value['checks']) == set(names)
            and all(v is True for v in value['checks'].values()))
