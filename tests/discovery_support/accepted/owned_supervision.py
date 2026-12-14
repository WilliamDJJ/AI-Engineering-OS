"""Retained error container used by safe_errors; legacy process launcher omitted.

Actual child ownership and protected identity checks live in owner_entry.
This module imports no platform CLI, profile or private identity.
"""
import json,sys,time,math

def remaining(end):
    if type(end) not in (int,float) or not math.isfinite(end):raise ValueError('Absolute finite end required')
    left=end-time.monotonic()
    if left<=0:raise TimeoutError('Original absolute end expired')
    return left

class Errors:
    """Retain exception identities before diagnostics; finite injection contract."""
    def __init__(self):self.primary=None;self.secondary=[];self.dropped=0;self.rendered={};self.acquisition_failures=[];self.acquisition_overflow=0;self.transfers={};self.transfer_incomplete=False
    def failure(self,step,error):
        if self.primary is None:self.primary=(step,error)
        elif self.primary[1] is not error:
            if len(self.secondary)<256:self.secondary.append((step,error))
            else:self.dropped+=1
        # Recording and transfer never inspect or format an exception.
        # All connected callers ignore this return value.
        return None
    def attempt(self,step,fn):
        try:return fn()
        except BaseException as error:self.failure(step,error);return None
    def incomplete_transfer(self):
        if not self.transfer_incomplete:
            self.transfer_incomplete=True
            self.failure('owner_transfer_limit',RuntimeError('Trusted owner transfer incomplete'))
    def absorb(self,step,other):
        # Append-only trusted owners, not exception attachments. Strong owner
        # references prevent recycled integer identities. Each cursor advances
        # even when receiver capacity is exhausted; overflow is transferred as
        # a delta. The first prefix remains stable across later transfers.
        if other is self:return
        key=id(other);cursor=self.transfers.get(key)
        if cursor is None:
            if len(self.transfers)>=256:
                self.incomplete_transfer();return
            cursor=[other,step,False,0,0,0,0]
            self.transfers[key]=cursor
        prefix=cursor[1]
        if not cursor[2] and other.primary is not None:
            self.failure(prefix+':'+other.primary[0],other.primary[1]);cursor[2]=True
        # Secondary list positions identify occurrences, even when two real
        # events share one exception object. Never deduplicate by error text.
        for name,error in other.secondary[cursor[3]:]:
            if len(self.secondary)<256:self.secondary.append((prefix+':'+name,error))
            else:self.dropped+=1
            cursor[3]+=1
        self.dropped+=other.dropped-cursor[4];cursor[4]=other.dropped
        retained=([self.primary] if self.primary else [])+self.secondary
        for _,error in retained:
            value=other.rendered.get(id(error))
            if value is not None and value[0] is error:self.rendered.setdefault(id(error),value)
        for row in other.acquisition_failures[cursor[5]:]:
            if len(self.acquisition_failures)<8:self.acquisition_failures.append(row)
            else:self.acquisition_overflow+=1
            cursor[5]+=1
        self.acquisition_overflow+=other.acquisition_overflow-cursor[6]
        cursor[6]=other.acquisition_overflow
        if other.transfer_incomplete:self.incomplete_transfer()
    def failed_acquisition(self,label,channel):
        # Direct retained owner, never an exception attachment or parsed text.
        self.absorb(label,channel)
        if len(self.acquisition_failures)<8:
            self.acquisition_failures.append({'label':label,'state':channel.state})
        else:self.acquisition_overflow+=1
    def emit_failure(self,*,end):
        if self.primary is None:return
        try:
            remaining(end)
            raw='DIAGNOSTIC_FAILURE '+json.dumps(self.errors(),separators=(',',':'))+'\n'
            if len(raw.encode())>262144:raise ValueError('Diagnostic return bound')
            remaining(end)
            if sys.stderr.write(raw)!=len(raw):raise OSError('Diagnostic return short write')
            sys.stderr.flush();remaining(end)
        except BaseException as error:self.failure('diagnostic_return',error)
    def release(self,channel):
        self.attempt('channel_close',channel.close)
        self.absorb('channel',channel)
    def render_error(self,pair,limit=2048):
        step,error=pair;key=id(error)
        if key not in self.rendered:
            try:message=repr(error)[:limit]
            except BaseException as diagnostic:
                self.failure('diagnostic_repr',diagnostic);message='<representation failed>'
            # Bypass a user metaclass. Even diagnostic failure here is secondary.
            try:name=type.__getattribute__(type(error),'__name__')[:128]
            except BaseException as diagnostic:
                self.failure('diagnostic_type',diagnostic);name='<type unavailable>'
            self.rendered[key]=(error,message,name)
        _,message,name=self.rendered[key]
        return {'step':step[:128],'type':name,'error':message[:limit]}
    def errors(self):
        primary=None if self.primary is None else self.render_error(self.primary)
        secondary=[];i=0
        # Newly recorded diagnostic failures are included, up to the same cap.
        while i<len(self.secondary):
            secondary.append(self.render_error(self.secondary[i]));i+=1
        return {'primary':primary,'secondary':secondary,'secondary_overflow':self.dropped,'acquisition_failures':self.acquisition_failures,'acquisition_overflow':self.acquisition_overflow,**({'transfer_incomplete':True,'transfer_owner_limit':256} if self.transfer_incomplete else {})}
    def raise_if_failed(self):
        if self.primary is not None:
            error=self.primary[1]
            self.errors()
            # Built-in storage only: do not execute application properties.
            try:
                storage=BaseException.__dict__['__dict__'].__get__(error)
                dict.__setitem__(storage,'supervision_secondary',tuple(self.secondary))
                dict.__setitem__(storage,'supervision_secondary_overflow',self.dropped)
                dict.__setitem__(storage,'supervision_acquisition_failures',tuple(self.acquisition_failures))
            except BaseException as attachment:self.failure('diagnostic_attachment',attachment)
            raise error
