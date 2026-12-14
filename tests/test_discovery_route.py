"""Public integration inventory, executed by tools/run_discovery_tests.py.

This is not an alternate parser-only unittest. The ordinary runner executes
actual owners, public capture, fixed assessor and unchanged full JS gate.
"""
from discovery_support.fixtures import FAMILIES
ROUTE_CASES=FAMILIES['normal']+FAMILIES['failure']+FAMILIES['boundary']
ROUTE_FAMILIES={k:FAMILIES[k] for k in ('normal','failure','boundary')}
