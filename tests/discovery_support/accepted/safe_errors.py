"""Trusted occurrence capture before bounded rendering; no exception formatter calls."""
import math
from . import error_transfer as ET
from .owned_supervision import Errors
def text(value,limit=2048):
    # Exact builtins only; never str/repr a supplied object or subclass.
    if type(value) is str:return value[:limit]
    if type(value) is int:return '<integer>' if value.bit_length()>128 else str(value)
    if type(value) is float:return str(value) if math.isfinite(value) else '<nonfinite>'
    if value is None:return 'None'
    if type(value) is bool:return 'True' if value else 'False'
    return '<opaque>'
def pair(value):
    step,error=value
    name='RETAINED_EXCEPTION' # inert marker; no user metaclass lookup
    args=BaseException.args.__get__(error)
    parts=[]
    if type(args) is tuple:
        for v in args[:4]:
            rendered=text(v,256)
            parts.append(repr(rendered) if type(v) is str else rendered)
    return {'step':text(step,128),'type':name[:128],'error':name[:128]+'('+', '.join(parts)+')'}
class Owner(Errors):
    def record(self,step,error):
        ET.record(self,step,error)
    def capture(self,step,error):
        ET.capture(self,step,error)
    def errors(self):
        # These tuples retain trusted original exception objects. Wire conversion
        # never invokes their repr/str, descriptors, or arbitrary args formatting.
        return {'primary':None if self.primary is None else pair(self.primary),'secondaries':[pair(p) for p in self.secondary],'secondary_overflow':self.dropped}
    def wire(self):
        if not self.__dict__.get('_wire_failed'):
            try:return self.errors()
            except BaseException as later:
                self.record('wire_render',later)
                self.__dict__['_wire_failed']=True
        def fallback(pair):
            return {'step':text(pair[0],128),'type':'UNRENDERED','error':'RETAINED_TRUSTED_EXCEPTION'}
        return {'primary':None if self.primary is None else fallback(self.primary),'secondaries':[fallback(p) for p in self.secondary],'secondary_overflow':self.dropped,'rendering':'UNKNOWN_AFTER_FAILURE'}
    def raise_original(self):
        if self.primary is not None:
            error=self.primary[1];ET.attach(error,self)
            raise error

