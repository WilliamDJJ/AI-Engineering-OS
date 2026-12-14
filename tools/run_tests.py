"""Run explicitly selected tests inside the native installed run-script entry."""
import argparse
from pathlib import Path
import sys,unittest
p=argparse.ArgumentParser(description=__doc__)
if not sys.flags.isolated or not sys.flags.no_site or not getattr(sys,'_aieb_native_prestart',None):
    p.exit(2, 'Use the verified installed native launcher run-script with this file hash' + chr(10))
from bridge.mac_local.installation import require_entry
require_entry()
p.add_argument('--tests',type=Path,required=True);p.add_argument('--pattern',required=True);a=p.parse_args()
suite=unittest.defaultTestLoader.discover(str(a.tests),pattern=a.pattern)
r=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(not r.wasSuccessful())
