"""Bloqueo para que la beta y su instalador/desinstalador no coincidan."""
import ctypes
import os
from core.version import MUTEX_NAME

class InstanceLock:
    def __init__(self):
        self.handle = None
        self.acquired = True
        if os.name == "nt":
            from ctypes import wintypes
            self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            self.kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
            self.kernel.CreateMutexW.restype = wintypes.HANDLE
            self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            self.kernel.CloseHandle.restype = wintypes.BOOL
            ctypes.set_last_error(0)
            self.handle = self.kernel.CreateMutexW(None, False, MUTEX_NAME)
            error = ctypes.get_last_error()
            if not self.handle:
                raise ctypes.WinError(error)
            self.acquired = error != 183
            if not self.acquired:
                self.close()

    def close(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None
