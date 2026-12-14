"""Finite native wire responses; production acquisition/parser remains unchanged.

Rows are completed at fixture creation, never repaired at the read boundary.
All supplied metadata (including deliberately malformed negatives) is retained.
"""
import copy
import datetime
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode


def comment(row):
    stamp=datetime.datetime.now(datetime.timezone.utc).isoformat()
    return {'parent_id':None,'revision':1,'created_at':stamp,'updated_at':stamp,
            'source_task_id':None,'content_truncated':False,**row}


def response(args, rows):
    rows=copy.deepcopy(list(rows))
    roots=[r for r in rows if r['parent_id'] is None]
    roots.sort(key=lambda r:(r['created_at'],r['id']))
    by={r['id']:r for r in rows}
    def root_id(row):
        seen=set()
        while row['parent_id'] is not None:
            assert row['id'] not in seen and row['parent_id'] in by
            seen.add(row['id']);row=by[row['parent_id']]
        return row['id']
    groups={r['id']:[r] for r in roots}
    for r in rows:
        if r['parent_id'] is not None:groups[root_id(r)].append(r)
    for r in roots:
        group=groups[r['id']]
        r['reply_count']=len(group)-1
        r['last_activity_at']=max(x['updated_at'] for x in group)
    diagnostic=b''
    if '--roots-only' in args:
        selected=roots
    elif '--thread' in args:
        cid=args[args.index('--thread')+1]
        # The native tail0 exact-comment lookup accepts a reply ID as well.
        if cid not in by:selected=[]
        elif '--tail' in args and args[args.index('--tail')+1]=='0':selected=[by[root_id(by[cid])]]
        else:
            root=by[cid];replies=groups[cid][1:]
            replies.sort(key=lambda r:(r['created_at'],r['id']))
            if '--before-id' in args:
                bid=args[args.index('--before-id')+1];replies=replies[:next(i for i,r in enumerate(replies) if r['id']==bid)]
            count=int(args[args.index('--tail')+1])
            selected=[root,*replies[-count:]]
            if len(replies)>count:
                edge=selected[1];diagnostic=f"Next reply cursor: --before {edge['created_at']} --before-id {edge['id']}".encode()
    else:
        assert '--recent' in args,args
        if '--before-id' in args:
            bid=args[args.index('--before-id')+1];roots=roots[:next(i for i,r in enumerate(roots) if r['id']==bid)]
        count=int(args[args.index('--recent')+1]);chosen=roots[-count:]
        selected=[r for root in chosen for r in groups[root['id']]]
        if len(roots)>count:
            edge=chosen[0];diagnostic=f"Next thread cursor: --before {edge['created_at']} --before-id {edge['id']}".encode()
    return 0,encode(selected),diagnostic
