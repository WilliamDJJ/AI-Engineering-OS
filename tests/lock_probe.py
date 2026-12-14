"""Separate-process isolated writer probe through the installed source entry."""
import json,sys
from pathlib import Path
from bridge.mac_local.mock import MockWorkspace
try:
    with MockWorkspace(Path(sys.argv[1])) as w:
        print(json.dumps({'acquired':True,'requests':w.domain.store.db.execute('select count(*) from requests').fetchone()[0],'provider_calls':len(w.transport.calls)}))
except BlockingIOError:
    print(json.dumps({'acquired':False,'provider_calls':0,'writes':0}))
