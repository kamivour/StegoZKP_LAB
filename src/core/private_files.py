"""Create files that only the current user can open.

On POSIX the file is created with mode ``0o600``.  On Windows mode bits have no
effect, so the file is created by ``CreateFileW`` with a protected DACL that
grants full access to the current user's SID and nothing else.  The DACL is in
place when the file appears, so no other account can open it in between, and
it does not inherit entries from the directory.  Administrators can still take
ownership; that is outside what a file ACL can prevent.
"""

from __future__ import annotations

import os
from pathlib import Path


def open_new(path: str | Path, *, private: bool) -> int:
    """Create ``path`` exclusively for writing and return an OS file descriptor.

    Raises ``FileExistsError`` if the path exists.  ``private=False`` gives an
    ordinary ``0o644`` file.
    """
    if private and os.name == "nt":
        return _windows_create_private(str(path))
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if private else 0o644)


def _windows_create_private(path: str) -> int:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class TokenUser(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    kernel32.CreateFileW.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    )
    advapi32.GetTokenInformation.argtypes = (
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    advapi32.ConvertSidToStringSidW.argtypes = (
        ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR),
    )
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    )

    def fail(call: str) -> OSError:
        error = ctypes.get_last_error()
        return OSError(f"{call} failed for {path}: {ctypes.FormatError(error)} ({error})")

    token_query, token_user_class = 0x0008, 1
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), token_query, ctypes.byref(token)):
        raise fail("OpenProcessToken")
    try:
        needed = wintypes.DWORD()
        advapi32.GetTokenInformation(token, token_user_class, None, 0, ctypes.byref(needed))
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, token_user_class, buffer, needed, ctypes.byref(needed)
        ):
            raise fail("GetTokenInformation")
        sid_text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(
            TokenUser.from_buffer(buffer).Sid, ctypes.byref(sid_text)
        ):
            raise fail("ConvertSidToStringSidW")
        try:
            sid = sid_text.value
        finally:
            kernel32.LocalFree(sid_text)
    finally:
        kernel32.CloseHandle(token)

    # P: protected (no inherited entries); FA: file all access, for this SID only.
    sddl = f"D:P(A;;FA;;;{sid})"
    descriptor = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), None
    ):
        raise fail("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        generic_write, create_new, file_attribute_normal = 0x40000000, 1, 0x80
        handle = kernel32.CreateFileW(
            path, generic_write, 0, ctypes.byref(attributes), create_new,
            file_attribute_normal, None,
        )
    finally:
        kernel32.LocalFree(descriptor)
    if handle == wintypes.HANDLE(-1).value or not handle:
        error = ctypes.get_last_error()
        error_file_exists, error_already_exists = 80, 183
        if error in (error_file_exists, error_already_exists):
            raise FileExistsError(f"{path} already exists")
        raise OSError(f"CreateFileW failed for {path}: {ctypes.FormatError(error)} ({error})")
    try:
        return msvcrt.open_osfhandle(handle, os.O_WRONLY)
    except BaseException:
        kernel32.CloseHandle(handle)
        raise
