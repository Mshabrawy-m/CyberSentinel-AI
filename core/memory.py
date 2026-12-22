"""Best-effort release of unreachable Python objects and freed glibc pages."""

import ctypes
import gc
import platform
import sys


def release_memory() -> None:
    """Collect unreachable objects and trim freed pages on Linux with glibc."""
    gc.collect()
    if sys.platform != "linux":
        return
    try:
        if platform.libc_ver()[0] != "glibc":
            return
        libc = ctypes.CDLL("libc.so.6")
        malloc_trim = libc.malloc_trim
        malloc_trim.argtypes = [ctypes.c_size_t]
        malloc_trim.restype = ctypes.c_int
        malloc_trim(0)
    except (AttributeError, ctypes.ArgumentError, OSError):
        return
