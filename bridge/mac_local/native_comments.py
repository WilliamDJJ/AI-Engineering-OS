"""Fresh bounded native-comment acquisition, shared by GUI and private readers.

Discovery is never authority. No page, row, absence or authorization is cached
between calls. Two scans are observations, not an atomic server snapshot.
"""
from __future__ import annotations
import datetime
import re
import json
from bridge.mac_local.domain import GateClosed
from bridge.mac_local.health import bounded, CURRENT
from bridge.mac_local.local import canonical_uuid, strict_json

COMMENT_BYTES = 1_048_576
COMMENT_PAGES = 100
COMMENT_ROWS = 10_000
RECENT_THREADS = 128
PLAN_BYTES = 786_432
UNKNOWN_ROW_PLAN_BYTES = 16_384
TAIL_INITIAL = 16
TAIL_MAX = 128


def _hold(reason):
    raise GateClosed('Native comments: '+reason)


def _poll():
    scope=CURRENT.get()
    if scope:scope.poll()


def _time(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)',value):
        _hold('timestamp shape')
    try:return datetime.datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError as error:raise GateClosed('Native comments: timestamp value') from error


def _row(row,issue,*,summary=False):
    if not isinstance(row,dict):_hold('row object required')
    canonical_uuid(row.get('id'))
    if row.get('author_type')=='system':
        if row.get('author_id')!='00000000-0000-0000-0000-000000000000' or row.get('type')!='progress_update':_hold('unsupported system identity')
    else:canonical_uuid(row.get('author_id'))
    if row.get('issue_id')!=issue:_hold('foreign/compact row')
    if 'parent_id' not in row:_hold('parent omitted')
    if row['parent_id'] is not None:canonical_uuid(row['parent_id'])
    if row.get('source_task_id') is not None:canonical_uuid(row['source_task_id'])
    if row.get('author_type') not in ('agent','member','system'):_hold('author type')
    if type(row.get('revision')) is not int or row['revision']<1:_hold('revision required')
    _time(row.get('created_at'));_time(row.get('updated_at'))
    if not isinstance(row.get('content'),str):_hold('content required')
    if type(row.get('content_truncated',False)) is not bool:_hold('truncation shape')
    if not summary and row.get('content_truncated'):_hold('truncated authority')
    if row.get('folded_reply_count',0) or row.get('omitted_reply_count',0):_hold('folded/omitted rows')
    return row


def _metadata(row):
    return {k:v for k,v in row.items() if k not in ('content','content_truncated','reply_count','last_activity_at')}


def _correspond(summary,full):
    if _metadata(summary)!=_metadata(full):_hold('discovery identity/revision changed')
    if not summary.get('content_truncated') and summary['content']!=full['content']:_hold('discovery content changed')


def _topology(rows):
    by={r['id']:r for r in rows}
    if len(by)!=len(rows):_hold('duplicate rows')
    groups={r['id']:[] for r in rows if r['parent_id'] is None}
    for row in rows:
        _poll();seen=set();node=row
        while node['parent_id'] is not None:
            if node['id'] in seen or node['parent_id'] not in by:_hold('orphan/cyclic ancestry')
            seen.add(node['id']);node=by[node['parent_id']]
        groups[node['id']].append(row)
    return groups


def _encoded_size(row):
    # Planning only, never a byte-limit proof. Actual transport remains bounded.
    return len(json.dumps(row,ensure_ascii=True,indent=2).encode('utf-8'))+16


def _planned_size(rows):
    return sum(_encoded_size(row)+(UNKNOWN_ROW_PLAN_BYTES if row.get('content_truncated') else 0) for row in rows)


def _ordered_groups(rows):
    groups=_topology(rows)
    owner={row['id']:root for root,items in groups.items() for row in items}
    order=[];last=None;closed=set()
    for row in rows:
        root=owner[row['id']]
        if root!=last:
            if root in closed or row['id']!=root:_hold('unsupported noncontiguous thread order')
            if last is not None:closed.add(last)
            order.append(root);last=root
    return order,groups


class CommentAcquisition:
    """Mixin using the reader's unchanged checked executable and owned child."""
    def _comment_request(self,flags,state,kind=None):
        _poll();self.check();state['pages']+=1
        if state['pages']>COMMENT_PAGES:_hold('page bound exceeded')
        args=[str(self.executable),*self.profile_args,'--workspace-id',self.deployment.binding('workspace'),'--server-url',self.deployment.value['endpoint'],'issue','comment','list',self.deployment.binding('coordination_issue'),*flags,'--output','json']
        # Exceptions (including primary output failure and cleanup notes) propagate.
        # No failed/uncertain child triggers another request or a fallback.
        rc,out,err=self._read(args,COMMENT_BYTES)
        _poll();self.check();_poll()
        if rc:_hold('transport exit')
        if not isinstance(out,bytes) or len(out)>COMMENT_BYTES:_hold('output bound exceeded')
        page=strict_json(out)
        if not isinstance(page,list) or len(page)>COMMENT_ROWS:_hold('page shape/row bound')
        summary='--summary' in flags
        for row in page:_row(row,self.deployment.binding('coordination_issue'),summary=summary)
        if len({r['id'] for r in page})!=len(page):_hold('duplicate page row')
        try:diagnostic=err.decode('utf-8').strip() if isinstance(err,bytes) else err.strip()
        except UnicodeError as error:raise GateClosed('Native comments: diagnostic encoding') from error
        cursor=None
        if diagnostic:
            if kind is None:_hold('unexpected diagnostic')
            match=re.fullmatch('Next '+kind+r' cursor: --before ([0-9TZ:+.\-]+) --before-id ([0-9a-f-]+)',diagnostic)
            if not match:_hold('unsupported cursor diagnostic')
            before,bid=match.groups();_time(before);canonical_uuid(bid)
            if bid not in {r['id'] for r in page}:_hold('cursor not in page')
            selected=next(r for r in page if r['id']==bid)
            if (kind=='thread')!=(selected['parent_id'] is None):_hold('cursor kind mismatch')
            cursor=(before,bid)
        return page,cursor

    @staticmethod
    def _cursor_args(cursor):
        return ['--before',cursor[0],'--before-id',cursor[1]] if cursor else []

    def _roots(self,state):
        rows,cursor=self._comment_request(['--roots-only','--summary'],state)
        if cursor:_hold('unsupported roots cursor')
        for r in rows:
            if r['parent_id'] is not None or type(r.get('reply_count')) is not int or not 0<=r['reply_count']<COMMENT_ROWS:_hold('root count/shape')
            _time(r.get('last_activity_at'))
        if sum(1+r['reply_count'] for r in rows)>COMMENT_ROWS:_hold('inventory row bound')
        return rows

    def _thread(self,root,state,expected=None):
        rows=[];original=None;cursor=None;cursors=set();seen=set();batch=TAIL_INITIAL;largest=0
        while True:
            page,nxt=self._comment_request(['--thread',root,'--tail',str(batch),*self._cursor_args(cursor),'--full'],state,'reply')
            roots=[r for r in page if r['parent_id'] is None]
            if len(roots)!=1 or roots[0]['id']!=root:_hold('thread root mismatch')
            if original is None:original=roots[0]
            elif original!=roots[0]:_hold('repeated root changed')
            replies=[r for r in page if r['parent_id'] is not None]
            if len(replies)>batch or (nxt and not replies):_hold('reply page shape/nonprogress')
            for r in replies:
                if r['id'] in seen:_hold('duplicate reply/nonprogress')
                seen.add(r['id']);rows.append(r)
            if len(rows)>=COMMENT_ROWS:_hold('thread row bound')
            if nxt is None:break
            if nxt in cursors or nxt==cursor:_hold('repeated reply cursor')
            cursors.add(nxt);cursor=nxt
            # Fresh full rows measured in this thread, not prior-scan metadata.
            # A later larger row can still hold at the unchanged hard ceiling;
            # there is no failed-child resize/retry.
            largest=max(largest,*(_encoded_size(r) for r in replies))
            available=max(1,PLAN_BYTES-_encoded_size(original))
            batch=max(1,min(TAIL_MAX,available//max(1,2*largest)))
        result=[original,*rows];groups=_topology(result)
        if set(groups)!={root}:_hold('moved thread ancestry')
        if expected is not None:
            if len(rows)!=expected['reply_count']:_hold('missing/inconsistent descendants')
            _correspond(expected,original)
        # Tail transport order differs from complete-thread order. Return a
        # deterministic order only after independent membership/topology proof.
        return sorted(result,key=lambda r:r['id'])

    def _group(self,count,cursor,state,root_map):
        flags=['--recent',str(count),*self._cursor_args(cursor)]
        discovery,nxt=self._comment_request([*flags,'--summary','--full'],state,'thread')
        order,groups=_ordered_groups(discovery)
        if len(order)>count:_hold('thread group bound')
        for root,rows in groups.items():
            if root not in root_map or len(rows)!=1+root_map[root]['reply_count']:_hold('discovery membership/count changed')
            _correspond(root_map[root],rows[0])
        if nxt and (not order or nxt[1]!=order[0]):_hold('ambiguous parent cursor')
        if not order:return [],nxt,set()
        # The CLI selects newest groups, renders each selected page oldest-first.
        # Consume suffixes of this observed parent order; every batch and its
        # exact server cursor must corroborate that relationship, including ties.
        plan=list(reversed(order))
        result=[];offset=0;boundary=cursor
        while offset<len(order):
            _poll();root=plan[offset];selected=[];size=0
            for candidate in plan[offset:]:
                cost=_planned_size(groups[candidate])
                if size+cost>PLAN_BYTES:break
                selected.append(candidate);size+=cost
            if not selected:
                selected=[root]
                full=self._thread(root,state,root_map[root])
                if offset+1==len(order):end=nxt
                else:
                    # A reply cursor never becomes a thread cursor. Obtain the
                    # exact server boundary and compare to the existing parent
                    # discovery instead of rediscovering recursive subgroups.
                    anchor,end=self._comment_request(['--recent','1',*self._cursor_args(boundary),'--summary','--full'],state,'thread')
                    if anchor!=groups[root]:_hold('single-thread cursor anchor changed')
            else:
                full,end=self._comment_request(['--recent',str(len(selected)),*self._cursor_args(boundary),'--full'],state,'thread')
                actual_order,_=_ordered_groups(full)
                if actual_order!=list(reversed(selected)):_hold('batch order/membership changed')
            expected=[row for root_id in reversed(selected) for row in groups[root_id]]
            by={r['id']:r for r in full}
            if len(by)!=len(full) or set(by)!={r['id'] for r in expected}:_hold('batch parent membership changed')
            if len(selected)>1 or _planned_size(groups[selected[0]])<=PLAN_BYTES:
                if [r['id'] for r in full]!=[r['id'] for r in expected]:_hold('batch full order changed')
            for row in expected:_correspond(row,by[row['id']])
            if end and end[1]!=selected[-1]:_hold('ambiguous batch cursor')
            offset+=len(selected)
            if offset<len(order) and end is None:_hold('premature subgroup exhaustion')
            if offset==len(order) and end!=nxt:
                if nxt is not None or end is None:_hold('parent boundary changed')
                # An exactly filled recent page may return its last-root cursor
                # even at exhaustion. Confirm the boundary explicitly, coupled
                # with the complete parent membership and closing root catalog.
                terminal,terminal_cursor=self._comment_request(['--recent','1',*self._cursor_args(end),'--summary','--full'],state,'thread')
                if terminal or terminal_cursor is not None:_hold('terminal boundary changed')
                end=None
            if end is not None and end==boundary:_hold('batch cursor nonprogress')
            result.extend(full);boundary=end
        if len(result)!=len(discovery):_hold('parent group incomplete')
        return result,nxt,set(order)

    def _comment_scan(self):
        state={'pages':0};roots=self._roots(state);root_map={r['id']:r for r in roots}
        rows=[];seen=set();seen_roots=set();cursors=set();cursor=None
        while True:
            page,nxt,group=self._group(RECENT_THREADS,cursor,state,root_map)
            if seen_roots&group:_hold('duplicate thread')
            seen_roots|=group
            for row in page:
                if row['id'] in seen:_hold('duplicate inventory row')
                seen.add(row['id']);rows.append(row)
            if len(rows)>COMMENT_ROWS:_hold('inventory row bound')
            if nxt is None:break
            if nxt in cursors or nxt==cursor:_hold('repeated thread cursor')
            cursors.add(nxt);cursor=nxt
        if seen_roots!=set(root_map):_hold('omitted root inventory')
        if len(rows)!=sum(1+r['reply_count'] for r in roots):_hold('inventory count changed')
        if roots!=self._roots(state):_hold('root inventory/activity changed')
        _topology(rows)
        return sorted(rows,key=lambda r:r['id']),roots

    @bounded
    def decision_inventory(self):
        first,metadata=self._comment_scan()
        second,again=self._comment_scan()
        if first!=second or metadata!=again:_hold('decision inventory changed')
        return first

    @bounded
    def comment(self,ref):
        canonical_uuid(ref['comment_id'])
        if ref['issue_id']!=self.deployment.binding('coordination_issue'):_hold('unauthorized issue')
        state={'pages':0}
        page,_=self._comment_request(['--thread',ref['comment_id'],'--tail','0','--full'],state)
        if len(page)!=1 or page[0]['parent_id'] is not None:_hold('containing root required')
        root=page[0]
        if root['id']==ref['comment_id']:return root
        roots=self._roots(state);by={r['id']:r for r in roots}
        if root['id'] not in by:_hold('containing root absent')
        _correspond(by[root['id']],root)
        rows=self._thread(root['id'],state,by[root['id']])
        if next(r for r in rows if r['id']==root['id'])!=root:_hold('lookup root changed')
        if roots!=self._roots(state):_hold('lookup discovery changed')
        found=[r for r in rows if r['id']==ref['comment_id']]
        if len(found)!=1:_hold('exact comment absent/duplicated')
        return found[0]
