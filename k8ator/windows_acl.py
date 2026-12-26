"""Windows-native owner, group, DACL and SACL. Errors propagate without fallback."""
import ctypes
from ctypes import wintypes

security = ctypes.WinDLL("advapi32", use_last_error=True)
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
ALL = 0x0F  # Owner, group, discretionary ACL and audit ACL.
DWORD, PTR = wintypes.DWORD, ctypes.c_void_p

security.GetFileSecurityW.argtypes = [wintypes.LPCWSTR, DWORD, PTR, DWORD, ctypes.POINTER(DWORD)]
security.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, DWORD, PTR]
security.GetSecurityDescriptorControl.argtypes = [PTR, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(DWORD)]
security.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [PTR, DWORD, DWORD, ctypes.POINTER(PTR), ctypes.POINTER(DWORD)]
kernel.LocalFree.argtypes = [PTR]
kernel.LocalFree.restype = PTR


class StreamEntry(ctypes.Structure):
    _fields_ = [("size", ctypes.c_longlong), ("name", wintypes.WCHAR * 296)]


kernel.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, DWORD, ctypes.POINTER(StreamEntry), DWORD]
kernel.FindFirstStreamW.restype = wintypes.HANDLE
kernel.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.POINTER(StreamEntry)]
kernel.FindClose.argtypes = [wintypes.HANDLE]


def reject_named_streams(path):
    entry = StreamEntry()
    handle = kernel.FindFirstStreamW(str(path), 0, ctypes.byref(entry), 0)
    if handle == ctypes.c_void_p(-1).value:
        if ctypes.get_last_error() == 38:  # No streams on an empty directory.
            return
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        while True:
            if entry.name != "::$DATA":
                raise ValueError("SMB named streams require a stream-aware content mover")
            if not kernel.FindNextStreamW(handle, ctypes.byref(entry)):
                if ctypes.get_last_error() != 38:
                    raise ctypes.WinError(ctypes.get_last_error())
                return
    finally:
        kernel.FindClose(handle)


# Capture the native error immediately. Another Windows call can overwrite the thread's
# last error and hide which security operation failed.
def checked(result):
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())


def descriptor(path):
    reject_named_streams(path)
    size = DWORD()
    security.GetFileSecurityW(str(path), ALL, None, 0, ctypes.byref(size))
    if ctypes.get_last_error() != 122 or not size.value:
        raise ctypes.WinError(ctypes.get_last_error())
    data = ctypes.create_string_buffer(size.value)
    checked(security.GetFileSecurityW(str(path), ALL, data, size, ctypes.byref(size)))
    control, revision, text = wintypes.WORD(), DWORD(), PTR()
    checked(security.GetSecurityDescriptorControl(data, ctypes.byref(control), ctypes.byref(revision)))
    checked(security.ConvertSecurityDescriptorToStringSecurityDescriptorW(data, 1, ALL, ctypes.byref(text), None))
    try:
        canonical = ctypes.wstring_at(text)
    finally:
        kernel.LocalFree(text)
    return canonical, data.raw, control.value


def apply_descriptor(path, snapshot):
    _, binary, control = snapshot
    dacl_flag = 0x80000000 if control & 0x1000 else 0x20000000
    sacl_flag = 0x40000000 if control & 0x2000 else 0x10000000
    data = ctypes.create_string_buffer(binary)
    checked(security.SetFileSecurityW(str(path), ALL | dacl_flag | sacl_flag, data))
