"""Affected mock handoff controls; synthetic local effects, no native/provider work.

Run one case against a newly initialized owned mock workspace:
  python -I tests/test_demo_handoff.py --mode normal --workspace /owned/mock
The installed package must be available to that interpreter. Each control uses
one actual demo and discloses its narrowly injected post-validation mutation.
"""
import argparse
import copy
import json
from unittest.mock import patch
from bridge.mac_local.mock import MockWorkspace
from bridge.mac_local.runner import Runner
from bridge.mac_local.local import Rejected

MODES=('normal','missing','wrong_request','wrong_domain','wrong_identity','held',
       'projection_failure','stop_before_effect')

def run(mode, root):
    with MockWorkspace(root) as workspace:
        calls=[];ticks=[];captured=[];tick=Runner.tick
        capture=workspace.workflow.capture_handoff
        def observe(request_id):
            calls.append(request_id)
            value=capture(request_id);captured.append(copy.deepcopy(value))
            return value
        def changed(runner):
            result=tick(runner);ticks.append(copy.deepcopy(result))
            rid=workspace.current()
            if mode=='missing':result['handoffs'].pop(rid)
            elif mode=='wrong_request':result['handoffs']={'unselected':result['handoffs'][rid]}
            elif mode=='wrong_domain':result['domain']={'domain_id':'unselected','generation':0}
            elif mode=='wrong_identity':
                result['handoffs'][rid]=copy.deepcopy(result['handoffs'][rid])
                result['handoffs'][rid]['identity']['issue_id']='unselected'
            elif mode=='held':result['errors']=[{'request_id':rid,'state':'HELD'}]
            return result
        checkpoint=workspace.workflow.checkpoint
        def fail_projection(name):
            if mode=='projection_failure' and name=='handoff:store':
                raise OSError('SYNTHETIC_HANDOFF_PUBLICATION_FAILURE')
            return checkpoint(name)
        before=copy.deepcopy(workspace.transport.read()['effects'])
        if mode=='stop_before_effect':workspace.domain.stopping=True
        failure=None;result=None
        try:
            with patch.object(workspace.workflow,'capture_handoff',observe),patch.object(Runner,'tick',changed),patch.object(workspace.workflow,'checkpoint',fail_projection):
                result=workspace.demo()
        except (Rejected,OSError) as error:
            failure=str(error)
        finally:
            workspace.domain.stopping=False
        after=workspace.transport.read()['effects']
        if mode=='normal':
            rid=workspace.current();row=workspace.domain.store.request(rid)
            checks={'one_capture':calls==[rid], 'same_validated_result':result['handoff']==captured[0]==ticks[0]['handoffs'][rid]==row['handoff'],
                    'exact_effects':after=={'create':1,'assign':1,'execute':1},
                    'not_human_done':result['human_done'] is False,'no_error':failure is None}
        elif mode=='stop_before_effect':
            checks={'refused':failure is not None,'no_effects':after==before,'no_capture':calls==[]}
        elif mode=='projection_failure':
            checks={'exact_publication_failure':failure=='SYNTHETIC_HANDOFF_PUBLICATION_FAILURE','one_capture':len(calls)==1,'no_result':result is None,'retained_effects':after=={'create':1,'assign':1,'execute':1}}
        else:
            checks={'precise_refusal':failure=='Current validated mock handoff required','one_capture':len(calls)==1,
                    'no_repeat_effect':after=={'create':1,'assign':1,'execute':1},'no_result':result is None}
        return {'mode':mode,'PASS':all(checks.values()),'checks':checks,'injection':None if mode=='normal' else mode,
                'scope':'Synthetic mock; same-tick capture is real; modified result/publication fault explicitly injected'}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode',choices=MODES,required=True)
    parser.add_argument('--workspace',required=True)
    args=parser.parse_args()
    result=run(args.mode,args.workspace)
    print(json.dumps(result,sort_keys=True,separators=(',',':')))
    raise SystemExit(0 if result['PASS'] else 1)

