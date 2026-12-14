"""Protocol rejection is a closed gate, not a provider retry instruction."""
class BridgeError(ValueError):
    pass
class InvariantBrokenError(BridgeError):
    pass
class IdentityConflictError(BridgeError):
    pass
class StateConflictError(BridgeError):
    pass
