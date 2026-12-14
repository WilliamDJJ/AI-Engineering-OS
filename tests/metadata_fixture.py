"""Inert schema operands for load-only source tests, never gate admission."""
def schema_only_binding():
    identity={'pid':10,'ppid':9,'uid':1,'pgid':10,'start_sec':1,'start_usec':2}
    return {'protocol':'AIEB_METADATA_GATE_V1','channel':{'fd':9,'dev':1,'ino':2,'uid':1},'parent':identity.copy(),'owner':identity.copy(),'max_children':2048,'stream_cap':262144}
