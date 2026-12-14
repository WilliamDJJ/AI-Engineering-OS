"""Occurrence storage/transfer methods from the reviewed owner, unchanged."""
class Errors:
    def __init__(self):self.primary=None;self.secondary=[];self.dropped=0;self.rendered={};self.acquisition_failures=[];self.acquisition_overflow=0;self.transfers={};self.transfer_incomplete=False
    def failure(self,step,error):
            if self.primary is None:self.primary=(step,error)
            elif self.primary[1] is not error:
                if len(self.secondary)<256:self.secondary.append((step,error))
                else:self.dropped+=1
            # Recording and transfer never inspect or format an exception.
            # All connected callers ignore this return value.
            return None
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
