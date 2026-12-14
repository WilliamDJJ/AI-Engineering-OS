"""Prepared macOS Security.framework calls. No calls at import or construction.

Only NativeBackend's future action-consent boundary may create and use this API.
Current public commands never do so. Tests use an in-memory API instead.
No item value retrieval, enumeration, subprocess, CLI or plaintext fallback.
"""
import ctypes as C
import sys
from contextlib import contextmanager


class SecurityAPI:
    def __init__(self):
        self._loaded=False
    def load(self):
        if self._loaded:return
        if sys.platform!='darwin':raise RuntimeError('NATIVE_BACKEND_UNAVAILABLE')
        self.cf=C.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
        self.sec=C.CDLL('/System/Library/Frameworks/Security.framework/Security')
        pointer=C.c_void_p;integer=C.c_long
        signatures={
            'CFStringCreateWithBytes':([pointer,pointer,integer,C.c_uint32,C.c_bool],pointer),
            'CFDataCreate':([pointer,pointer,integer],pointer),
            'CFDictionaryCreateMutable':([pointer,integer,pointer,pointer],pointer),
            'CFDictionarySetValue':([pointer,pointer,pointer],None),
            'CFRelease':([pointer],None)}
        for name,(args,result) in signatures.items():
            fn=getattr(self.cf,name);fn.argtypes=args;fn.restype=result
        for name,args in {'SecItemAdd':[pointer,pointer],'SecItemUpdate':[pointer,pointer],
                          'SecItemCopyMatching':[pointer,pointer],'SecItemDelete':[pointer]}.items():
            fn=getattr(self.sec,name);fn.argtypes=args;fn.restype=C.c_int32
        self._loaded=True
    def constant(self,name,library=None):
        return C.c_void_p.in_dll(library or self.sec,name).value
    @contextmanager
    def dictionary(self,values):
        # Use CFType callbacks: Security query keys compare as CFStrings, not
        # merely by pointer identity. The dictionary retains keys/values; our
        # creation references are separately released after the call.
        keys=C.addressof(C.c_byte.in_dll(self.cf,'kCFTypeDictionaryKeyCallBacks'))
        values_callbacks=C.addressof(C.c_byte.in_dll(self.cf,'kCFTypeDictionaryValueCallBacks'))
        dictionary=self.cf.CFDictionaryCreateMutable(None,0,keys,values_callbacks);owned=[]
        if not dictionary:raise MemoryError()
        try:
            for name,value in values.items():
                if isinstance(value,bool):ref=self.constant('kCFBooleanTrue' if value else 'kCFBooleanFalse',self.cf)
                elif name in ('kSecClass','kSecAttrAccessible','kSecUseAuthenticationUI'):ref=self.constant(value)
                elif isinstance(value,bytes):
                    buf=C.create_string_buffer(value);ref=self.cf.CFDataCreate(None,buf,len(value));owned.append(ref)
                elif isinstance(value,str):
                    raw=value.encode('utf-8');buf=C.create_string_buffer(raw)
                    ref=self.cf.CFStringCreateWithBytes(None,buf,len(raw),0x08000100,False);owned.append(ref)
                else:raise ValueError('NATIVE_QUERY_INVALID')
                if not ref:raise MemoryError()
                self.cf.CFDictionarySetValue(dictionary,self.constant(name),ref)
            yield dictionary
        finally:
            self.cf.CFRelease(dictionary)
            for ref in owned:
                if ref:self.cf.CFRelease(ref)
    def call(self,operation,query,attributes):
        self.load()
        if operation=='store':
            with self.dictionary({**query,**attributes}) as value:return self.sec.SecItemAdd(value,None)
        with self.dictionary(query) as value:
            if operation=='replace':
                with self.dictionary(attributes) as update:return self.sec.SecItemUpdate(value,update)
            if operation=='status':return self.sec.SecItemCopyMatching(value,None)
            if operation=='remove':return self.sec.SecItemDelete(value)
        raise ValueError('NATIVE_OPERATION_INVALID')
