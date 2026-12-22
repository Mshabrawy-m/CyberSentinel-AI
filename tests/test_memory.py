"""Best-effort memory release behavior across runtime platforms."""

import ctypes
from types import SimpleNamespace

import core.memory as memory


def test_release_memory_collects_and_trims_glibc_pages(monkeypatch):
    calls = []

    class FakeFunction:
        argtypes = None
        restype = None

        def __call__(self, padding):
            calls.append(("trim", padding))
            return 1

    trim = FakeFunction()
    monkeypatch.setattr(memory.gc, "collect", lambda: calls.append("collect"))
    monkeypatch.setattr(memory.sys, "platform", "linux")
    monkeypatch.setattr(memory.platform, "libc_ver", lambda: ("glibc", "2.36"))
    monkeypatch.setattr(
        memory.ctypes,
        "CDLL",
        lambda name: calls.append(name) or SimpleNamespace(malloc_trim=trim),
    )

    memory.release_memory()

    assert calls == ["collect", "libc.so.6", ("trim", 0)]
    assert trim.argtypes == [ctypes.c_size_t]
    assert trim.restype is ctypes.c_int


def test_release_memory_only_collects_on_non_linux(monkeypatch):
    calls = []

    def unexpected_cdll(_name):
        raise AssertionError("libc should not be loaded outside Linux")

    monkeypatch.setattr(memory.gc, "collect", lambda: calls.append("collect"))
    monkeypatch.setattr(memory.sys, "platform", "win32")
    monkeypatch.setattr(memory.ctypes, "CDLL", unexpected_cdll)

    memory.release_memory()

    assert calls == ["collect"]


def test_release_memory_only_collects_on_linux_without_glibc(monkeypatch):
    calls = []

    def unexpected_cdll(_name):
        raise AssertionError("libc should only be loaded with glibc")

    monkeypatch.setattr(memory.gc, "collect", lambda: calls.append("collect"))
    monkeypatch.setattr(memory.sys, "platform", "linux")
    monkeypatch.setattr(memory.platform, "libc_ver", lambda: ("musl", "1.2"))
    monkeypatch.setattr(memory.ctypes, "CDLL", unexpected_cdll)

    memory.release_memory()

    assert calls == ["collect"]


def test_release_memory_ignores_unavailable_glibc_trim(monkeypatch):
    monkeypatch.setattr(memory.gc, "collect", lambda: None)
    monkeypatch.setattr(memory.sys, "platform", "linux")
    monkeypatch.setattr(memory.platform, "libc_ver", lambda: ("glibc", "2.36"))
    monkeypatch.setattr(memory.ctypes, "CDLL", lambda _name: SimpleNamespace())

    memory.release_memory()


def test_release_memory_ignores_glibc_library_load_failure(monkeypatch):
    def unavailable_libc(_name):
        raise OSError("libc unavailable")

    monkeypatch.setattr(memory.gc, "collect", lambda: None)
    monkeypatch.setattr(memory.sys, "platform", "linux")
    monkeypatch.setattr(memory.platform, "libc_ver", lambda: ("glibc", "2.36"))
    monkeypatch.setattr(memory.ctypes, "CDLL", unavailable_libc)

    memory.release_memory()
