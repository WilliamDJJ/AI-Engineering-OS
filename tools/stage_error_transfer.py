"""Private caller transfer of actual Errors owners; no diagnostic reconstruction.

record is a new caught occurrence. capture is outward propagation from an
already-owned operation. Existing Errors.absorb cursors retain occurrence
positions, overflow deltas and failed acquisitions, even for one reused object.
"""
from contextvars import ContextVar
CURRENT_OPERATION = ContextVar('workflow_operation', default=None)


class _Carrier:
    def __init__(self, owner):
        self.owner = owner


def storage(error):
    return BaseException.__dict__['__dict__'].__get__(error)


def record(owner, step, error):
    # Errors.failure suppresses a rethrow of its primary. At this boundary the
    # caller knows a NEW actual operation raised, including a reused primary.
    if owner.primary is not None and owner.primary[1] is error:
        if len(owner.secondary) < 256:
            owner.secondary.append((step, error))
        else:
            owner.dropped += 1
    else:
        owner.failure(step, error)


def remember(receiver, other):
    owners = receiver.__dict__.setdefault('_private_resource_owners', [])
    for obj in [other, *other.__dict__.get('_private_resource_owners', [])]:
        if obj is receiver or any(obj is item for item in owners):
            continue
        if len(owners) >= 256:
            receiver.incomplete_transfer()
            return
        owners.append(obj)


def absorb(receiver, step, other):
    if receiver is other:return
    cursor=receiver.transfers.get(id(other))
    # A distinct trusted owner's first event is an occurrence even if its
    # exception object equals our primary. Subsequent propagation uses cursor.
    pending=cursor is None or not cursor[2]
    if pending and other.primary is not None and receiver.primary is not None and other.primary[1] is receiver.primary[1]:
        record(receiver,step+':'+other.primary[0],other.primary[1])
    receiver.absorb(step, other)
    remember(receiver, other)


def attach(error, owner):
    # Only this source creates the carrier. It holds the actual owner, whose
    # append-only occurrence cursor is consumed by the receiver, never JSON.
    storage(error)['_private_owned_errors'] = _Carrier(owner)
    storage(error)['_workflow_operation'] = CURRENT_OPERATION.get()


def capture(owner, step, error):
    carrier = storage(error).get('_private_owned_errors')
    if type(carrier) is _Carrier:
        absorb(owner, step, carrier.owner)
        return
    # This API is for rethrows from already-owned operations. Independent
    # release/report faults use record, never this identity propagation check.
    if owner.primary is not None and owner.primary[1] is error:
        return
    if any(item is error for _, item in owner.secondary):
        return
    record(owner, step, error)


def raise_owned(owner):
    if owner.primary is not None:
        attach(owner.primary[1], owner)
        owner.raise_if_failed()


def resources(owner):
    values = []
    for obj in [owner, *owner.__dict__.get('_private_resource_owners', [])]:
        row = {}
        for name in ('rows', 'unlaunched', '_private_resource_state'):
            if name in obj.__dict__:
                row[name] = obj.__dict__[name]
        if row:
            values.append(row)
    return values
