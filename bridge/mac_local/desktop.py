"""Versioned local planning knowledge; never provider or business execution authority."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import uuid
from pathlib import Path

from .fs_identity import persistent
from .local import Tree, Rejected, canonical_uuid, now, render_spec, strict_json, validate_discussion
from .protocol.rendering import canonical_json_bytes


def sha(value):
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def spec_sha(discussion):
    return hashlib.sha256(render_spec(discussion)).hexdigest()


class Plans:
    """Append-only revision/events under the selected project, with exact root binding.

    These files own planning knowledge only. Multica owns remote objects and the
    admitted core owns approvals/effects. A local planning approval cannot execute.
    """
    def __init__(self, root):
        self.root = Path(root)
        self.tree = Tree(self.root)
        self.identity = persistent(self.root)

    def verify(self):
        if persistent(self.root) != self.identity:
            raise Rejected('Selected project identity changed')

    def prefix(self, plan_id):
        return '.ai/desktop-plans/' + canonical_uuid(plan_id)

    def events(self, plan_id):
        prefix = self.prefix(plan_id)
        directory = self.tree.path(prefix)
        if not directory.exists():
            raise Rejected('Plan not found in the selected project')
        names = sorted(item.name for item in directory.iterdir())
        if len(names) > 10000:
            raise Rejected('Plan event limit reached; preserve history')
        values = []
        for name in names:
            if not name.endswith('.json') or not name[:-5].isdigit():
                raise Rejected('Unknown plan artifact; reconcile before continuing')
            event = strict_json(self.tree.read(prefix + '/' + name))
            sequence = len(values) + 1
            if (name != f'{sequence:08d}.json' or event['sequence'] != sequence
                    or event['project'] != self.identity or event['plan_id'] != plan_id
                    or event['previous'] != (sha(values[-1]) if values else None)):
                raise Rejected('Plan history or project binding differs')
            kind = event.get('kind')
            previous = self.view(values) if values else None
            if event.get('schema') != 1 or kind not in ('plan','change','approve','cancel','resume'):
                raise Rejected('Unsupported plan event')
            fields = {'schema','project','plan_id','sequence','previous','kind','revision','at','spec_sha256'}
            if kind in ('plan','change'):
                fields.add('discussion');validate_discussion(event.get('discussion'))
                if event.get('spec_sha256') != spec_sha(event['discussion']):
                    raise Rejected('Plan content and hash differ')
                if ((kind == 'plan' and (values or event['revision'] != 1)) or
                    (kind == 'change' and (not previous or event['revision'] != previous['revision'] + 1))):
                    raise Rejected('Invalid plan revision transition')
            elif (not previous or event['revision'] != previous['revision'] or
                  event.get('spec_sha256') != previous['spec_sha256'] or
                  (kind == 'approve' and previous['state'] == 'CANCELLED') or
                  (kind == 'resume' and previous['state'] != 'CANCELLED')):
                raise Rejected('Invalid decision transition or binding')
            if set(event) != fields or not isinstance(event.get('at'),str):
                raise Rejected('Invalid event fields')
            values.append(event)
        if not values or values[0]['kind'] != 'plan':
            raise Rejected('Incomplete plan history; preserve inputs')
        self.verify()
        return values

    @staticmethod
    def view(events):
        revisions = [event for event in events if event['kind'] in ('plan', 'change')]
        current = revisions[-1]
        state = 'DRAFT'
        for event in events:
            if event['revision'] != current['revision']:
                continue
            if event['kind'] in ('plan', 'change', 'resume'):
                state = 'DRAFT'
            elif event['kind'] == 'approve':
                state = 'PLANNING_APPROVED'
            elif event['kind'] == 'cancel':
                state = 'CANCELLED'
        return {'plan_id': current['plan_id'], 'revision': current['revision'],
                'project': current['project'], 'discussion': current['discussion'],
                'spec_sha256': current['spec_sha256'], 'state': state,
                'events': len(events), 'publication_approved': False,
                'execution_approved': False, 'provider_effects': 0,
                'authority': 'Local planning knowledge only; native publication/execution decisions remain separate.',
                'next_action': 'Review the exact spec and approve planning.' if state == 'DRAFT' else
                    'Use the reviewed native workflow for publication and execution.' if state == 'PLANNING_APPROVED' else
                    'Resume creates a draft state and requires a fresh planning approval.'}

    def append(self, plan_id, events, kind, revision, **payload):
        self.verify()
        event = {'schema': 1, 'project': self.identity, 'plan_id': plan_id,
                 'sequence': len(events) + 1, 'previous': sha(events[-1]) if events else None,
                 'kind': kind, 'revision': revision, 'at': now(), **payload}
        self.tree.write(self.prefix(plan_id) + f'/{len(events) + 1:08d}.json', canonical_json_bytes(event))
        self.verify()
        return self.view(events + [event])

    def create(self, discussion, plan_id=None):
        validate_discussion(discussion)
        plan_id = canonical_uuid(plan_id) if plan_id else str(uuid.uuid4())
        with self.tree.lock('.ai/desktop-plans/.writer.lock'):
            if self.tree.path(self.prefix(plan_id)).exists():
                events = self.events(plan_id)
                if events[0]['discussion'] != discussion:
                    raise Rejected('Same plan ID has different original content')
                return self.view(events)
            return self.append(plan_id, [], 'plan', 1, discussion=discussion, spec_sha256=spec_sha(discussion))

    def operate(self, verb, plan_id, revision, discussion=None, expected_sha256=None):
        with self.tree.lock('.ai/desktop-plans/.writer.lock'):
            events = self.events(plan_id)
            current = self.view(events)
            if expected_sha256 is not None and expected_sha256 != current['spec_sha256']:
                raise Rejected('Reviewed plan hash changed')
            if revision != current['revision']:
                raise Rejected('Stale plan revision; read the current plan before deciding')
            if verb == 'change':
                validate_discussion(discussion)
                if discussion == current['discussion']:
                    return current
                return self.append(plan_id, events, verb, revision + 1,
                                   discussion=discussion, spec_sha256=spec_sha(discussion))
            if verb == 'approve':
                if current['state'] == 'CANCELLED':
                    raise Rejected('Cancelled planning cannot be approved; explicitly resume first')
                if current['state'] == 'PLANNING_APPROVED':
                    return current
            if verb == 'cancel' and current['state'] == 'CANCELLED':
                return current
            if verb == 'resume' and current['state'] != 'CANCELLED':
                return current
            if verb not in ('approve', 'cancel', 'resume'):
                raise Rejected('Unsupported plan operation')
            return self.append(plan_id, events, verb, revision, spec_sha256=current['spec_sha256'])

    def status(self, plan_id=None):
        self.verify()
        if plan_id:
            return self.view(self.events(plan_id))
        directory = self.tree.path('.ai/desktop-plans')
        if not directory.exists():
            return {'plans': [], 'provider_effects': 0}
        ids = [p.name for p in sorted(directory.iterdir()) if not p.name.startswith('.')]
        if len(ids) > 1000:
            raise Rejected('Too many local plans for one status read')
        return {'plans': [self.view(self.events(plan_id)) for plan_id in ids], 'provider_effects': 0}


def parser():
    p = argparse.ArgumentParser(prog='aios', description=__doc__)
    commands = p.add_subparsers(dest='verb', required=True)
    for verb in ('plan', 'status', 'approve', 'change', 'resume', 'cancel', 'request'):
        sub = commands.add_parser(verb)
        sub.add_argument('--root', type=Path, required=True)
        if verb in ('plan', 'status'):
            sub.add_argument('--plan-id')
        else:
            sub.add_argument('plan_id')
            sub.add_argument('revision', type=int)
        if verb in ('plan', 'change'):
            sub.add_argument('--input', type=Path, required=True)
        if verb == 'approve': sub.add_argument('--confirm-planning-only', action='store_true', required=True)
        if verb in ('approve','request'): sub.add_argument('--spec-sha256', required=True)
    env = commands.add_parser('environment'); env.add_argument('--cli', type=Path, required=True); env.add_argument('--profile')
    version = commands.add_parser('codex-version'); version.add_argument('--cli', type=Path, required=True)
    setup = commands.add_parser('setup-propose'); setup.add_argument('--cli', type=Path, required=True); setup.add_argument('--profile'); setup.add_argument('--squad',required=True); setup.add_argument('--mode',choices=('reuse','recommended'),required=True)
    apply = commands.add_parser('setup-apply'); apply.add_argument('--cli', type=Path, required=True); apply.add_argument('--profile'); apply.add_argument('--input',type=Path,required=True); apply.add_argument('--confirm-sha',required=True); apply.add_argument('--root',type=Path,required=True)
    create = commands.add_parser('setup-create-propose')
    for name in ('cli','root'): create.add_argument('--'+name,type=Path,required=True)
    create.add_argument('--profile');create.add_argument('--runtime',required=True);create.add_argument('--name',required=True)
    create.add_argument('--model',default='');create.add_argument('--thinking-level',default='');create.add_argument('--service-tier',default='default');create.add_argument('--frontend',default='Codex Local')
    for command in (env,setup,apply,create): command.add_argument('--workspace-id',help='Exact workspace discovered from this local daemon; required when ambiguous')
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.verb == 'codex-version':
            from .desktop_setup import codex_version
            print(canonical_json_bytes(codex_version(args.cli)).decode(),end='');return 0
        if args.verb in ('environment','setup-propose','setup-apply','setup-create-propose'):
            from . import desktop_setup as setup
            cli = setup.CLI(args.cli,args.profile,args.workspace_id)
            if args.verb == 'environment': result = setup.discover(cli)
            elif args.verb == 'setup-create-propose': result = setup.creation_proposal(cli,args.root,args.runtime,args.name,args.model,args.thinking_level,args.service_tier,args.frontend)
            elif args.verb == 'setup-propose': result = setup.propose(cli,args.squad,args.mode)
            else: result = setup.apply(cli,strict_json(args.input.read_bytes()),args.confirm_sha,args.root)
            print(canonical_json_bytes(result).decode(),end='');return 0
        plans = Plans(args.root)
        if args.verb == 'plan':
            result = plans.create(strict_json(args.input.read_bytes()), args.plan_id)
        elif args.verb == 'request':
            from .local import save_draft
            with plans.tree.lock('.ai/desktop-plans/.writer.lock'):
                current=plans.status(args.plan_id)
                if current['revision']!=args.revision or current['spec_sha256']!=args.spec_sha256 or current['state']!='PLANNING_APPROVED':
                    raise Rejected('Exact approved planning revision required for draft conversion')
                request_id=str(uuid.uuid5(uuid.UUID(args.plan_id),args.spec_sha256))
                result=save_draft(plans.root,current['discussion'],request_id=request_id)
                result['planning_reference']='LOCAL_PLAN:'+args.plan_id+':'+str(args.revision)+':'+args.spec_sha256
                result['publication_approved']=False;result['execution_approved']=False
        elif args.verb == 'status':
            result = plans.status(args.plan_id)
        else:
            result = plans.operate(args.verb, args.plan_id, args.revision,
                                   strict_json(args.input.read_bytes()) if args.verb == 'change' else None,
                                   getattr(args,'spec_sha256',None))
    except (Rejected, OSError, ValueError, KeyError, TypeError) as error:
        # Bounded classification only; no provider stderr or raw input reflection.
        print(json.dumps({'result': 'REJECTED', 'classification':'SETUP_CONTEXT' if args.verb in ('environment','setup-propose','setup-apply','setup-create-propose') else 'LOCAL_INPUT', 'reason': type(error).__name__,
                          'next_action': 'Preserve the selected project; inspect the plan identity and current revision.'}), file=sys.stderr)
        return 2
    print(canonical_json_bytes(result).decode(), end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
