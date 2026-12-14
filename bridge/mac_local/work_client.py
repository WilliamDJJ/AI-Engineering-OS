"""Public Work protocol inspection and registration of the reviewed native P1 commands."""
import argparse
import json
from pathlib import Path
import sys


def register_native(commands):
    # Registration uses no optional crypto, credentials or external transport.
    from .relay_commands import parser
    parser(commands)
    commands.add_parser('relay-status')
    check = commands.add_parser('relay-return-verify')
    add_return_operands(check)
    commands.add_parser('relay-cycle').add_argument('--config', type=Path, required=True)


def is_native_command(name):
    from .relay_commands import COMMANDS
    return name in COMMANDS or name in ('relay-status', 'relay-return-verify', 'relay-cycle')


def run_native(args):
    from . import relay_commands
    if args.verb in relay_commands.COMMANDS:
        return relay_commands.main(args)
    if args.verb == 'relay-cycle':
        from . import relay_connection
        from .installation import require_entry
        require_entry()
        return relay_connection.cycle(args.config)
    if args.verb == 'relay-status':
        return registration()
    return verify_return(args)


def registration():
    from . import __version__, relay as protocol, relay_pairing as pairing
    from importlib.resources import files
    descriptor = pairing.mcp_descriptor()
    coordinator = files('bridge.mac_local').joinpath('data/entry/pairing_mcp.js')
    return {'version': __version__, 'pairing_version': descriptor['pairing_version'],
            'tools': {name: tool['qualified_name'] for name, tool in descriptor['tools'].items()},
            'coordinator_sha256': protocol.sha(coordinator.read_bytes()),
            'descriptor_sha256': pairing.MCP_DESCRIPTOR_SHA,
            'receiver': ['chat', 'pairing-dispatch', 'pairing-attest', 'pairing-receive'],
            'capability': protocol.capability(), 'execution_authority': False}


def add_return_operands(command):
    command.add_argument('--job', required=True, type=Path)
    command.add_argument('--event', required=True, type=Path)
    command.add_argument('--origin-binding-id', required=True)
    command.add_argument('--owner-binding', required=True)


def public_document(path):
    from .conversation import read_file
    from .relay import parse
    return parse(read_file(path), limit=262144)


def verify_return(args):
    """Check supplied public bytes against a separately supplied original destination."""
    from . import relay_site as site
    from .local import Rejected
    job = site.snapshot(public_document(args.job), owner=args.owner_binding)
    event = public_document(args.event)
    site.request('events', event)
    if job['origin_binding_id'] != args.origin_binding_id:
        raise Rejected('Original Work origin differs')
    for field in ('origin_binding_id', 'job_id', 'plan_id', 'revision', 'approved_material_sha256'):
        if job[field] != event[field]:
            raise Rejected('Work return differs from the approved revision or original destination')
    return {'scope': 'PUBLIC_DOCUMENT_VERIFICATION', 'origin_binding_id': job['origin_binding_id'],
            'revision': job['revision'], 'approved_material_sha256': job['approved_material_sha256'],
            'payload_sha256': event['payload_sha256'], 'return_id': event['return_id'],
            'delivery_authenticated': False, 'execution_authority': False}


def main():
    from .health import deadline_scope, poll
    from .local import Rejected
    from .package_identity import verify
    parser = argparse.ArgumentParser(description='Inspect installed Work contracts and public input')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('registration')
    commands.add_parser('public-proof-example')
    ref = commands.add_parser('public-reference')
    ref.add_argument('--input', type=Path, required=True)
    add_return_operands(commands.add_parser('verify-return'))
    args = parser.parse_args()
    try:
        with deadline_scope(seconds=3, category='INSTALLED_WORK_PUBLIC_INSPECTION'):
            verify(installed=True)
            if args.command == 'registration':
                result = registration()
            elif args.command == 'verify-return':
                result = verify_return(args)
            else:
                from . import relay_pairing as pairing
                if args.command == 'public-proof-example':
                    result = pairing.synthetic_check()
                else:
                    value = public_document(args.input)
                    pairing.reference(value)
                    result = {'scope': value['scope'], 'fingerprint': pairing.fingerprint(value['public_key']),
                              'owner_authenticated': False, 'execution_authority': False}
            poll()
            print(json.dumps(result, sort_keys=True))
        return 0
    except (Rejected, OSError, ValueError, RuntimeError, ImportError) as error:
        print(str(error), file=sys.stderr)
        return 2
