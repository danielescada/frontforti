"""Small Linux primitives shared with the isolated helper. Standard library only."""

from contextlib import contextmanager
import ctypes
import os
import resource
import stat


def protect_memory():
    """Limit crash reporting for this process, plus inherited core contents."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # Linux ignores RLIMIT_CORE for piped crash handlers. PR_SET_DUMPABLE
    # protects the current process, but is usually reset across exec.
    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
        raise OSError("Could not disable process dumps.")
    try:
        with open("/proc/self/coredump_filter", "w", encoding="ascii") as stream:
            stream.write("0\n")
    except OSError:
        # Optional kernel facility. The dumpable flag above is mandatory.
        pass


@contextmanager
def directory(path, *, system=False, private=False):
    """Hold a directory descriptor across checks and relative opens."""
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if info.st_uid != (0 if system else os.getuid()) or info.st_mode & (0o077 if private else 0o022):
            raise ValueError("Check directory ownership and permissions.")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def regular(path, *, parent=None, owners=None, private=False):
    """Check the exact inode before opening it for I/O, including special files."""
    ref = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        info = os.fstat(ref)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Choose a regular file, not a symbolic link.")
        if owners is not None and (info.st_uid not in owners or info.st_mode & 0o022):
            raise ValueError("Check the file owner and write permissions.")
        if private and (info.st_nlink != 1 or info.st_mode & 0o077):
            raise ValueError("Private files must be accessible only to their owner and have one link.")
        with open(f"/proc/self/fd/{ref}", "rb") as stream:
            yield stream, info
    finally:
        os.close(ref)


def read_limited(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("The selected file is too large.")
    return data
