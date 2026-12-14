"""Optional pinned PyCA Ed25519. Never reads/generates a real device key."""
import sys
from .local import Rejected


def sign(seed,message):
    from .installation import require_entry
    from .relay_dependencies import require_dependencies
    require_entry()
    require_dependencies()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as private
    if not isinstance(seed,bytes) or len(seed)!=32 or not isinstance(message,bytes):raise Rejected('Exact key/message bytes required')
    return private.from_private_bytes(seed).sign(message)


def verify(public,message,signature):
    from .relay_dependencies import require_dependencies
    require_dependencies()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as key
    from cryptography.exceptions import InvalidSignature
    try:key.from_public_bytes(public).verify(signature,message)
    except (ValueError,InvalidSignature) as e:raise Rejected('Ed25519 verification rejected') from e
    return True
