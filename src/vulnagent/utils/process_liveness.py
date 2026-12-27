"""Local process liveness for persistent resource owners."""

import os


def process_is_alive(pid: int) -> bool:
    """Return false only when the OS confirms that a process is absent."""
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.WaitForSingleObject.argtypes = (ctypes.c_void_p, ctypes.c_uint32)
        kernel32.WaitForSingleObject.restype = ctypes.c_uint32
        kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
        kernel32.CloseHandle.restype = ctypes.c_int
        handle = kernel32.OpenProcess(
            0x00101000, 0, pid,  # PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
        )
        if handle:
            try:
                # OpenProcess may still open a process object after it has
                # exited while another process retains a handle to it.
                # Only WAIT_TIMEOUT proves the process is still running;
                # WAIT_OBJECT_0 confirms exit and every other result stays
                # fail-closed as an unknown liveness state.
                state = kernel32.WaitForSingleObject(handle, 0)
                return state != 0  # WAIT_OBJECT_0
            finally:
                kernel32.CloseHandle(handle)
        # OpenProcess reports ERROR_INVALID_PARAMETER for a PID that no
        # longer exists. Access denied and every other failure stay
        # fail-closed because they do not prove that the process is gone.
        return ctypes.get_last_error() != 87
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except (PermissionError, OSError):
        # An unknown liveness result must never authorize removal of a
        # container that could still belong to an active task.
        return True
    return True
