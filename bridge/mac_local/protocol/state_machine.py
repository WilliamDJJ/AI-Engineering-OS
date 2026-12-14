"""Publication advances one persisted boundary at a time."""
from enum import StrEnum
from .errors import StateConflictError

class Action(StrEnum):
    PUBLISH_TO_PLANNING = 'publish_to_planning'

_STAGES = ('DISCOVERED','VALIDATED','ISSUE_CREATE_INTENT','ISSUE_CREATED','ASSIGN_INTENT',
           'ASSIGNED','BACKLOG_VERIFY_INTENT','BACKLOG_VERIFIED','LOCAL_COMMIT_INTENT','COMPLETED')
RequestState = StrEnum('RequestState',{v:v for v in _STAGES})

def assert_transition(action,source,target):
    if action != Action.PUBLISH_TO_PLANNING or (str(source),str(target)) not in tuple(zip(_STAGES,_STAGES[1:])):
        raise StateConflictError('Publication transition is not adjacent or authorized')
