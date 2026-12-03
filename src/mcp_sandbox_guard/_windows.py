"""Assign a suspended child to a private job before its first instruction."""

import sys

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class WindowsJob:
        def __init__(self, pid: int):
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            kernel.CreateJobObjectW.restype = wintypes.HANDLE
            kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel.OpenProcess.restype = wintypes.HANDLE
            kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            self._kernel = kernel
            self._job = kernel.CreateJobObjectW(None, None)
            if not self._job:
                raise ctypes.WinError(ctypes.get_last_error())
            process = kernel.OpenProcess(0x0800 | 0x0100 | 0x0001, False, pid)
            try:
                if not process or not kernel.AssignProcessToJobObject(self._job, process):
                    raise ctypes.WinError(ctypes.get_last_error())
                resume = ctypes.WinDLL("ntdll").NtResumeProcess
                resume.argtypes = [wintypes.HANDLE]
                if resume(process) != 0:
                    raise OSError("could not resume child")
            except BaseException:
                kernel.CloseHandle(self._job)
                raise
            finally:
                if process:
                    kernel.CloseHandle(process)

        def stop(self) -> None:
            try:
                if not self._kernel.TerminateJobObject(self._job, 1):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                self._kernel.CloseHandle(self._job)
