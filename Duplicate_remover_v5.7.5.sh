#!/bin/bash
set -Eeuo pipefail

# Duplicate Remover v5.7.5
# The filesystem engine is Python 3 (standard library only).  This wrapper
# keeps the deliverable a single executable .sh file.
exec /usr/bin/python3 -I -S /dev/fd/3 "$@" 3<<'PYTHON'
from __future__ import annotations

import argparse
from itertools import islice, zip_longest
import ctypes
import fcntl
import datetime as _dt
import errno
import hashlib
import json
import os
import re
import secrets
import signal
import stat
import time
import threading
import sys
from collections import defaultdict
from contextlib import contextmanager, ExitStack
from typing import Any, Dict, Iterable, List, Optional, Tuple

VERSION = "5.6"
PROGRAM_VERSION = "5.7.5"
MANIFEST_REVISION = 5
JOURNAL_FORMATS = {3: "item-outcomes-v1", 4: "item-outcomes-v2", 5: "item-outcomes-v3"}
METADATA_POLICY = "main-stream-and-visible-xattrs"
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}")
# 4 MiB application reads align with the common SMB3 rsize request size.
# The kernel may still split requests according to the negotiated mount rsize.
CHUNK_SIZE = 4 * 1024 * 1024
QUARANTINE_DIRNAME = ".duplicate-remover-quarantine-v5"
# Contents, not ownership or timestamps, determine duplicates.
# On CIFS, Linux can change inode-numbering schemes after a collision.
# In content mode we do not interpret st_ino as a stable file identifier.
TRUST_INODES = True
SMB_TYPES = {"cifs", "smb3"}
# Basenames are case-folded because a NAS can preserve spelling but ignore case.
NONLIVE_DIRS = {".snapshot", ".snapshots", ".zfs", ".recycle", "#recycle",
                "@recycle", "$recycle.bin", ".trashes", ".trash", "#snapshot",
                "~snapshot", "@recently-snapshot"}
# Freedesktop home Trash, caches, incomplete transfers and expiring versions
# can disappear independently of a user's live backup directories.
TEMPORARY_DIRS = {"trash", ".cache", ".rsync-partial", ".stversions"}
DEFAULT_EXCLUSIONS = NONLIVE_DIRS | TEMPORARY_DIRS
EXCLUDED_DIRS = set(DEFAULT_EXCLUSIONS)

MARKER_NAME = ".duplicate-remover-managed"
MARKER_CONTENT = b"Duplicate Remover v5 managed quarantine directory\n"

# These locations are deliberately protected even if another filesystem is mounted
# over or beneath one of them.  /home, /mnt, /media, /opt and /srv remain usable.
PROTECTED_PATHS = (
    "/bin", "/sbin", "/usr", "/boot", "/etc", "/lib", "/lib64",
    "/proc", "/sys", "/dev", "/root", "/var/lib", "/var/log",
    "/var/cache", "/var/backups", "/usr/local",
)


class SafetyError(Exception):
    """An error that requires the program to stop rather than guess."""


class PathAccessDenied(Exception):
    """A skippable live-path failure before any rename has been requested."""
    def __init__(self, stage, path, cause, scope="file"):
        self.stage = stage
        self.path = path
        self.errno = cause.errno
        self.scope = scope
        super().__init__(f"{stage} {path!a}: {os.strerror(self.errno)}")


    def detached(self):
        # Exceptions stored across a long scan must not retain worker frames,
        # comparison buffers or references to entire inventories.
        return type(self)(self.stage, self.path, self, self.scope)


def file_issue_errno(stage, number, revision=MANIFEST_REVISION):
    if number in (errno.EACCES, errno.EPERM):
        return True
    if stage in ("hash read", "byte comparison"):
        return number in (errno.EIO, errno.ENOKEY)
    if stage in ("list xattrs", "read xattrs"):
        return number in (errno.E2BIG, errno.ENOKEY) or (revision >= 5 and number == errno.EIO)
    return stage in ("open", "open candidate", "open keeper") and number == errno.ENOKEY


def is_access_denied(exc):
    return isinstance(exc, OSError) and exc.errno in (errno.EACCES, errno.EPERM)


@contextmanager
def path_access(stage, path, scope="file"):
    """Translate only errors from eligible operations on known live paths."""
    try:
        yield
    except OSError as exc:
        if path is not None and file_issue_errno(stage, exc.errno):
            raise PathAccessDenied(stage, path, exc, scope) from exc
        raise


def report_issue(error):
    say(f"  excluded {error.scope} {error.path!a} "
        f"({error.stage}, errno {error.errno}: {os.strerror(error.errno)})")


def report_exclusions(phase, exclusions):
    if exclusions:
        say(f"{phase}: {len(exclusions):,} access exclusion(s). "
            "Excluded subtrees have an unknown descendant count.")


def say(message: str = "") -> None:
    print(message, flush=True)


def warn(message: str) -> None:
    print(f"WARNING: {message}", file=sys.stderr, flush=True)


def fail(message: str, code: int = 2) -> int:
    print(f"ERROR: {message}", file=sys.stderr, flush=True)
    return code


def is_within(path: str, parent: str) -> bool:
    try:
        return os.path.commonpath((path, parent)) == parent
    except ValueError:
        return False


def decode_mountinfo_field(value: str) -> str:
    # /proc/self/mountinfo encodes whitespace and backslashes as octal escapes.
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


def parse_mountinfo() -> List[Dict[str, Any]]:
    mounts: List[Dict[str, Any]] = []
    try:
        with open("/proc/self/mountinfo", "r", encoding=sys.getfilesystemencoding(), errors="surrogateescape", newline="\n") as stream:
            for line in stream:
                left_right = line.rstrip("\n").split(" - ", 1)
                if len(left_right) != 2:
                    raise SafetyError("Could not parse /proc/self/mountinfo safely.")
                # Mountinfo separates fields with ASCII spaces. Other
                # whitespace, including nonbreaking spaces, can be in a path.
                left = left_right[0].split(" ")
                right = left_right[1].split(" ")
                if len(left) < 6 or len(right) < 3:
                    raise SafetyError("Encountered an incomplete /proc/self/mountinfo record.")
                mounts.append({
                    "id": left[0],
                    "major_minor": left[2],
                    "root": decode_mountinfo_field(left[3]),
                    "target": os.path.normpath(decode_mountinfo_field(left[4])),
                    "mount_options": set(left[5].split(",")),
                    "fstype": right[0].lower(),
                    "source": decode_mountinfo_field(right[1]),
                    "super_options": set(right[2].split(",")),
                })
    except OSError as exc:
        raise SafetyError(f"Unable to read /proc/self/mountinfo: {exc}") from exc
    if not mounts:
        raise SafetyError("No mounted filesystems were found in /proc/self/mountinfo.")
    return mounts


def deepest_mount_for(path: str, mounts: List[Dict[str, Any]]) -> Dict[str, Any]:
    matches = [m for m in mounts if is_within(path, m["target"])]
    if not matches:
        raise SafetyError(f"No mounted filesystem contains: {path}")
    # Preserve the last matching record at equal depth; opened mount IDs are
    # also checked before acting so a misidentified stacked mount fails closed.
    return max(reversed(matches), key=lambda m: len(m["target"]))


def ambiguous_smb_name(name: str) -> bool:
    # These spellings may be resolved as streams, separators or trimmed names
    # depending on the client/server POSIX and character mapping options.
    return "\\" in name or ":" in name or name.endswith((".", " "))


def is_quarantine_name(name: str) -> bool:
    return name.casefold().startswith(".duplicate-remover-quarantine-")


def is_excluded_directory(name: str, excluded: set) -> bool:
    folded = name.casefold()
    return (folded in excluded or re.fullmatch(r"@gmt-[0-9]{4}(?:\.[0-9]{2}){2}-[0-9]{2}(?:\.[0-9]{2}){2}", folded) is not None
            or re.fullmatch(r"\.trash-[0-9]+", folded) is not None)


def check_live_path(path: str, excluded: Optional[set] = None) -> None:
    excluded = EXCLUDED_DIRS if excluded is None else excluded
    for component in path.split(os.sep):
        if is_quarantine_name(component) or is_excluded_directory(component, excluded):
            raise SafetyError(f"Reserved or excluded directory in live path: {path!r}")


def safe_relative(path: str) -> None:
    if (type(path) is not str or "\x00" in path or
            any(part in ("", ".", "..") for part in path.split("/"))):
        raise SafetyError(f"Unsafe relative path: {path!r}")


def local_lock_directory() -> str:
    runtime = f"/run/user/{os.geteuid()}"
    return runtime if os.path.isdir(runtime) and os.stat(runtime).st_uid == os.geteuid() else "/tmp"


def acquire_local_lock(root: str, source: str, directory: Optional[str] = None) -> int:
    """Serialize cooperating processes for the local user. A writer freeze is external."""
    if directory is None:
        directory = local_lock_directory()


    token = hashlib.sha256(os.fsencode(root) + b"\x00" + os.fsencode(source)).hexdigest()[:32]
    path = os.path.join(directory, f"duplicate-remover-v53-{os.geteuid()}-{token}.lock")
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or
                st.st_nlink != 1 or stat.S_IMODE(st.st_mode) & 0o077):
            raise SafetyError("Local lock file has unsafe type, ownership or permissions.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SafetyError("Another local Duplicate Remover instance is operating on this tree.") from exc
        return fd
    except Exception:
        os.close(fd)
        raise


def verify_mount(root: str, expected_source: str, expected_fstype: str,
                 expected_mount_id: Optional[str] = None,
                 require_writable: bool = False, require_coherent: bool = False,
                 require_server_flush: bool = False) -> Dict[str, Any]:
    mounts = parse_mountinfo()
    with held(open_dir_checked(root)) as root_fd:
        actual_id = fd_mount_id(root_fd)
    mount = next((m for m in mounts if m["id"] == actual_id and is_within(root, m["target"])), None)
    if mount is None:
        raise SafetyError("The open search root cannot be identified in the current mount table.")
    if mount["fstype"] != expected_fstype.lower():
        raise SafetyError(
            "The mounted filesystem type does not match --expected-fstype.\n"
            f"  Expected: {expected_fstype.lower()}\n"
            f"  Detected: {mount['fstype']}"
        )
    if mount["source"] != expected_source:
        raise SafetyError(
            "The mounted filesystem source does not match --expected-source.\n"
            f"  Expected: {expected_source}\n"
            f"  Detected: {mount['source']}"
        )
    if expected_mount_id is not None and mount["id"] != expected_mount_id:
        raise SafetyError("The mounted filesystem identity changed during the run; refusing to continue.")
    check_live_path(mount["root"])
    if mount["fstype"] not in SMB_TYPES and mount["root"] != "/":
        backing = os.path.normpath(os.path.join(mount["root"], os.path.relpath(root, mount["target"])))
        aliases = [backing]
        for other in mounts:
            if (other.get("major_minor") == mount.get("major_minor")
                    and is_within(backing, other["root"])):
                aliases.append(os.path.normpath(os.path.join(other["target"],
                                                             os.path.relpath(backing, other["root"]))))
        if any(is_within(p, system) or is_within(system, p) for p in aliases for system in PROTECTED_PATHS):
            raise SafetyError("The local mount backs onto a protected system location.")
    if mount["fstype"] in SMB_TYPES:
        # Only the server sees the mounted subtree and components below the
        # mountpoint. The mountpoint's local Linux spelling can contain colons.
        suffix = os.path.relpath(root, mount["target"]) if root != mount["target"] else ""
        # CIFS may include its mounted server subdirectory in the UNC source.
        # The first components are the server (possibly IPv6) and share name.
        source_subdir = "/".join(mount["source"].split("/")[4:]) if mount["source"].startswith("//") else ""
        check_live_path(source_subdir)
        for path in (mount["root"], source_subdir, suffix):
            if any(ambiguous_smb_name(part) for part in path.split("/")):
                raise SafetyError(f"Ambiguous SMB component in search root or mounted subtree: {path!a}")
    reject_nested_mounts(root, mounts)
    if require_coherent or require_writable or require_server_flush:
        check_smb_options(mount, writing=require_writable, require_server_flush=require_server_flush)
    if require_writable and ("ro" in mount["mount_options"] or "ro" in mount["super_options"]):
        raise SafetyError("The filesystem is mounted read-only; quarantine cannot proceed.")
    return mount


def check_smb_options(mount: dict, *, writing: bool, require_server_flush: bool = False) -> None:
    if mount["fstype"] in SMB_TYPES:
        options = mount["mount_options"] | mount["super_options"]
        cache_modes = {option for option in options if option.startswith("cache=")}
        if "cache=loose" in cache_modes:
            raise SafetyError("Loose SMB caching is unsuitable for apply or current-copy verification.")
        if cache_modes and cache_modes not in ({"cache=strict"}, {"cache=none"}):
            raise SafetyError(f"SMB caching mode unsuitable for apply or current-copy verification: "
                              f"{sorted(cache_modes)!a}. Use cache=strict or cache=none.")
        if (writing or require_server_flush) and "nostrictsync" in options:
            raise SafetyError("This SMB mount suppresses server flush requests (nostrictsync).")


def reject_nested_mounts(root: str, mounts: List[Dict[str, Any]]) -> None:
    nested = sorted({m["target"] for m in mounts
                     if m["target"] != root and is_within(m["target"], root)})
    if nested:
        lines = "\n".join(f"  {p}" for p in nested)
        raise SafetyError(
            "Nested mount point(s) exist inside the search tree. They are not scanned "
            "or crossed by this utility; unmount them or choose a narrower search path:\n" + lines
        )


def stat_snapshot(st: os.stat_result) -> Dict[str, int]:
    return {
        "dev": int(st.st_dev),
        "ino": int(st.st_ino),
        "mode": int(st.st_mode),
        "nlink": int(st.st_nlink),
        "uid": int(st.st_uid),
        "gid": int(st.st_gid),
        "size": int(st.st_size),
        "mtime_ns": int(st.st_mtime_ns),
        "ctime_ns": int(st.st_ctime_ns),
    }


def equivalent_snapshots(left: Dict[str, int], right: Dict[str, int]) -> bool:
    """Same file over time. Two different duplicate files may have different metadata."""
    return (all(left[k] == right[k] for k in
                ("dev", "mode", "size", "nlink", "mtime_ns", "ctime_ns", "uid", "gid"))
            and (not TRUST_INODES or left["ino"] == right["ino"]))


def same_snapshot(actual: os.stat_result, expected: Dict[str, int]) -> bool:
    return equivalent_snapshots(stat_snapshot(actual), expected)


def settle_journal_close(mount: dict) -> None:
    # SMB may defer the last writable close after fsync. Give the server a
    # chance to publish that close before pinning the journal's timestamps.
    # Bound the delay; all subsequent stability and byte checks still apply.
    if mount["fstype"] in SMB_TYPES:
        for option in mount["super_options"]:
            if option.startswith("closetimeo="):
                delay = int(option.split("=", 1)[1])
                if delay > 0:
                    time.sleep(min(delay, 2) + 0.25)
                break


def verification_snapshot(fd: int, mount: dict) -> Dict[str, int]:
    # CIFS may initially expose a client-side timestamp for our own rename
    # or journal write. Request revalidation on the pinned fd before taking
    # a verification baseline or comparing it. Keep every stability check.
    if mount["fstype"] in SMB_TYPES:
        libc = ctypes.CDLL(None, use_errno=True)
        statx = getattr(libc, "statx", None)
        if statx is None:
            raise SafetyError("The system libc lacks statx for SMB metadata revalidation.")
        statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
        statx.restype = ctypes.c_int
        # Linux UAPI: struct statx is 256 bytes. fstat below supplies the same
        # snapshot format as all other checks; no ABI fields are decoded here.
        result = (ctypes.c_uint64 * 32)()
        at_empty_path, at_statx_force_sync, statx_basic_stats = 0x1000, 0x2000, 0x7ff
        if statx(fd, b"", at_empty_path | at_statx_force_sync, statx_basic_stats, ctypes.byref(result)):
            code = ctypes.get_errno()
            raise SafetyError(f"SMB metadata revalidation failed: {os.strerror(code)} (errno {code}).")
    return stat_snapshot(os.fstat(fd))


@contextmanager
def held(fd: int):
    try:
        yield fd
    finally:
        os.close(fd)


def fd_mount_id(fd: int) -> str:
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return line.split()[1]
    raise SafetyError("Linux did not report an open descriptor's mount ID.")


def check_fd_mount(fd: int, mount_id: str) -> None:
    if fd_mount_id(fd) != mount_id:
        raise SafetyError("An open file or directory is outside the verified mount.")


def lstat_path(path: str, *, access=None) -> os.stat_result:
    parent, name = os.path.split(path)
    try:
        with path_access("stat", access):
            with held(open_dir_checked(parent or "/")) as directory:
                return os.stat(name or ".", dir_fd=directory, follow_symlinks=False)
    except OSError as exc:
        raise SafetyError(f"Cannot stat path {path!r}: {exc}") from exc


def open_regular_checked(path: str, expected: Dict[str, int], mount_id: str, *, access=None) -> int:
    parent, name = os.path.split(path)
    with ExitStack() as stack:
        with path_access("open", access):
            directory = stack.enter_context(held(open_dir_checked(parent)))
            fd = open_candidate_at(directory, name, expected)
        try:
            check_fd_mount(fd, mount_id)
            return fd
        except BaseException:
            os.close(fd)
            raise


def hash_open_fd(fd: int, expected_size: int, *, access=None) -> str:
    digest = hashlib.sha256()
    offset = 0
    while offset < expected_size:
        amount = min(CHUNK_SIZE, expected_size - offset)
        try:
            with path_access("hash read", access):
                block = os.pread(fd, amount, offset)
        except OSError as exc:
            raise SafetyError(f"Read failed while hashing an open file: {exc}") from exc
        if not block:
            raise SafetyError("Unexpected end-of-file while hashing; file may have changed.")
        digest.update(block)
        offset += len(block)
        del block
    try:
        with path_access("hash read", access):
            extra = os.pread(fd, 1, expected_size)
    except OSError as exc:
        raise SafetyError(f"Final read check failed while hashing: {exc}") from exc
    if extra:
        raise SafetyError("File grew while being hashed; refusing to trust its hash.")
    return digest.hexdigest()


def hash_file_checked(path: str, expected: Dict[str, int], mount_id: str, *, access=None) -> str:
    fd = open_regular_checked(path, expected, mount_id, access=access)
    try:
        digest = hash_open_fd(fd, expected["size"], access=access)
        if not same_snapshot(os.fstat(fd), expected):
            raise SafetyError(f"File changed while hashing: {path!r}")
        if not same_snapshot(lstat_path(path, access=access), expected):
            raise SafetyError(f"File path was replaced or changed while hashing: {path!r}")
        return digest
    finally:
        os.close(fd)


def read_exact_at(fd: int, length: int, offset: int) -> bytes:
    """Avoid allocating a list/join on ordinary complete reads; handle short reads."""
    if length == 0:
        return b""
    try:
        first = os.pread(fd, length, offset)
    except OSError as exc:
        raise SafetyError(f"Read failed during byte comparison: {exc}") from exc
    if not first or len(first) == length:
        return first
    block = bytearray(first)
    total = len(block)
    while total < length:
        try:
            part = os.pread(fd, length - total, offset + total)
        except OSError as exc:
            raise SafetyError(f"Read failed during byte comparison: {exc}") from exc
        if not part:
            break
        block.extend(part)
        total += len(part)
    return bytes(block)


def matching_xattrs(left_fd: int, right_fd: int, *, access=(None, None)) -> Optional[str]:
    """Compare every enumerated attribute name and value, returning a stable digest on equality."""
    try:
        with path_access("list xattrs", access[0]):
            left_names = sorted(os.listxattr(left_fd), key=os.fsencode)
        with path_access("list xattrs", access[1]):
            right_names = sorted(os.listxattr(right_fd), key=os.fsencode)
        if len(set(left_names)) != len(left_names) or len(set(right_names)) != len(right_names):
            raise SafetyError("The filesystem reported duplicate names while listing extended attributes.")
        if left_names != right_names:
            return None
        digest = hashlib.sha256(b"duplicate-remover:visible-xattrs:v1\0")
        for name in left_names:
            with path_access("read xattrs", access[0]):
                value = os.getxattr(left_fd, name)
            with path_access("read xattrs", access[1]):
                other = os.getxattr(right_fd, name)
            if value != other:
                return None
            # Length prefixes separate arbitrary attribute names and binary values.
            for data in (os.fsencode(name), value):
                digest.update(len(data).to_bytes(8, "big"))
                digest.update(data)
        return digest.hexdigest()
    except OSError as exc:
        raise SafetyError(f"Could not fully inspect the visible extended attributes: {exc}") from exc


def equal_data(left_fd: int, right_fd: int, size: int, expected_digest: Optional[str] = None,
               *, on_chunk=None, access=(None, None)) -> bool:
    digest = hashlib.sha256() if expected_digest is not None else None
    for offset in range(0, size, CHUNK_SIZE):
        amount = min(CHUNK_SIZE, size - offset)
        left = compare_read(left_fd, amount, offset, access[0])
        right = compare_read(right_fd, amount, offset, access[1])
        if len(left) != amount or len(right) != amount:
            raise SafetyError("A file ended unexpectedly during byte comparison.")
        if on_chunk is not None:
            on_chunk(amount)
        if left != right:
            return False
        if digest is not None:
            digest.update(left)
    if compare_read(left_fd, 1, size, access[0]) or compare_read(right_fd, 1, size, access[1]):
        raise SafetyError("A file grew during byte comparison.")
    if digest is not None and digest.hexdigest() != expected_digest:
        raise SafetyError("The files differ from the planned SHA-256.")
    return True


def compare_read(fd, amount, offset, path):
    try:
        return read_exact_at(fd, amount, offset)
    except SafetyError as exc:
        if (path is not None and isinstance(exc.__cause__, OSError)
                and file_issue_errno("byte comparison", exc.__cause__.errno)):
            raise PathAccessDenied("byte comparison", path, exc.__cause__) from exc
        raise


def compare_for_plan(a: Dict[str, Any], b: Dict[str, Any], *, on_chunk=None) -> Tuple[bool, Optional[str]]:
    """Only called for matching size/digest buckets. A move requires both exact comparisons."""
    paths = (a["rel"], b["rel"])
    with held(open_regular_checked(a["path"], a["snapshot"], a["mount_id"], access=paths[0])) as left:
        with held(open_regular_checked(b["path"], b["snapshot"], b["mount_id"], access=paths[1])) as right:
            attrs = matching_xattrs(left, right, access=paths)
            equal = attrs is not None and equal_data(left, right, a["snapshot"]["size"], on_chunk=on_chunk, access=paths)
            for record, fd in ((a, left), (b, right)):
                expected = record["snapshot"]
                if not same_snapshot(os.fstat(fd), expected) or not same_snapshot(lstat_path(record["path"], access=record["rel"]), expected):
                    raise SafetyError(f"File changed during discovery: {record['rel']!a}")
            return equal, attrs


# Directory-descriptor operations pin path components instead of trusting
# absolute strings that could be redirected after validation.
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def open_dir_checked(path: str, expected: Optional[Dict[str, int]] = None) -> int:
    if not os.path.isabs(path):
        raise SafetyError(f"An absolute directory path is required: {path!r}")
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in path.split("/"):
            if not part:
                continue
            if part in (".", ".."):
                raise SafetyError(f"Non-canonical directory path: {path!r}")
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        if expected is not None and directory_basic_signature(stat_snapshot(os.fstat(fd))) != directory_basic_signature(expected):
            raise SafetyError(f"Directory identity changed: {path!r}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def present_at(fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def has_quarantine_controls(fd: int) -> bool:
    return (present_at(fd, MARKER_NAME) or
            all(present_at(fd, name) for name in ("manifest.json", "events.jsonl", "files")))


def require_live_directory(fd: int, description: str) -> None:
    if has_quarantine_controls(fd):
        raise SafetyError(f"Quarantine controls found inside a purported live directory: {description!a}")


def check_root_ancestors(root: str, mount: Dict[str, Any]) -> None:
    path = root
    while is_within(path, mount["target"]):
        with held(open_dir_checked(path)) as directory:
            check_fd_mount(directory, mount["id"])
            require_live_directory(directory, path)
        if path == mount["target"]:
            break
        path = os.path.dirname(path)


def walk_parent(root_fd: int, relative: str, mount_id: str,
                directories: Optional[Dict[str, Dict[str, int]]] = None,
                create_private: bool = False, live: bool = False, *, access=None) -> int:
    safe_relative(relative)
    fd = os.dup(root_fd)
    traversed = []
    try:
        for component in relative.split("/")[:-1]:
            if create_private:
                try:
                    os.mkdir(component, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    os.fsync(fd)
            with path_access("open live parent", access):
                child = os.open(component, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            check_fd_mount(fd, mount_id)
            st = os.fstat(fd)
            if live:
                with path_access("inspect live parent", access):
                    require_live_directory(fd, relative)
            if create_private:
                require_control_owner(st)
            if directories is not None:
                traversed.append(component)
                expected = directories.get("/".join(traversed))
                if expected is None or directory_basic_signature(stat_snapshot(st)) != directory_basic_signature(expected):
                    raise SafetyError(f"Scanned parent directory changed: {relative!r}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_candidate_at(parent_fd: int, name: str, expected: Dict[str, int],
                      access: int = os.O_RDONLY) -> int:
    if not stat.S_ISREG(expected["mode"]) or expected["nlink"] != 1:
        raise SafetyError(f"Expected a single-link regular file: {name!a}")
    # O_PATH acquires a reference without opening a substituted device for I/O.
    # Only follow our own procfs descriptor after verifying the pinned object.
    with held(os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)) as path_fd:
        if not same_snapshot(os.fstat(path_fd), expected):
            raise SafetyError(f"File attributes or identity changed: {name!a}")
        fd = os.open(f"/proc/self/fd/{path_fd}", access | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            check_named_file(fd, parent_fd, name, expected)
            return fd
        except BaseException:
            os.close(fd)
            raise


def check_named_file(fd: int, parent: int, name: str, expected: dict) -> None:
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not same_snapshot(os.fstat(fd), expected) or not same_snapshot(current, expected):
        raise SafetyError(f"Held file or its named entry changed: {name!a}")


def verify_held_pair(candidate_fd: int, keeper_fd: int, candidate_parent: int,
                     keeper_parent: int, candidate_name: str, keeper_name: str,
                     candidate: Dict[str, Any], keeper: Dict[str, Any],
                     expected_xattrs: Optional[str] = None, *, access=(None, None)) -> str:
    """Compare bytes and their planned digest, then recheck the held and named files."""
    cs, ks = candidate["snapshot"], keeper["snapshot"]
    if cs["size"] != ks["size"] or candidate["sha256"] != keeper["sha256"]:
        raise SafetyError("The planned pair has inconsistent sizes or hashes.")
    if not equal_data(candidate_fd, keeper_fd, cs["size"], candidate["sha256"], access=access):
        raise SafetyError("The two files differ byte-for-byte.")
    attrs = matching_xattrs(candidate_fd, keeper_fd, access=access)
    if attrs is None or (expected_xattrs is not None and attrs != expected_xattrs):
        raise SafetyError("Visible extended attributes differ between files or from the reviewed plan.")

    for (fd, parent, name, snap), path in zip((
        (candidate_fd, candidate_parent, candidate_name, cs),
        (keeper_fd, keeper_parent, keeper_name, ks),
    ), access):
        with path_access("check named file", path):
            check_named_file(fd, parent, name, snap)
    return attrs


def fsync_dir_fd(fd: int, description: str) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        raise SafetyError(f"Cannot synchronize directory {description}: {exc}") from exc


def relpath(root: str, path: str) -> str:
    rel = os.path.relpath(path, root)
    return "." if rel == "." else rel


def path_sort_key(record: Dict[str, Any]) -> bytes:
    return os.fsencode(record["rel"])


def directory_basic_signature(snapshot: Dict[str, int]) -> Tuple[int, int, Optional[int]]:
    # Only directory type and filesystem are required in CIFS content mode.
    # In strict inode mode, still pin the original directory inode.
    return (snapshot["dev"], stat.S_IFMT(snapshot["mode"]),
            snapshot["ino"] if TRUST_INODES else None)


def hash_records(records, mount_id: str, workers: int, *, skip_unreadable=False):
    """Run the same checked whole-file read for each record, with bounded open handles."""
    def read(record):
        if not skip_unreadable:
            return hash_file_checked(record["path"], record["snapshot"], mount_id)
        try:
            return hash_file_checked(record["path"], record["snapshot"], mount_id, access=record["rel"])
        except PathAccessDenied as exc:
            return exc.detached()

    if workers == 1:
        for record in records:
            yield record, read(record)
        return

    from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = {pool.submit(read, record): record for record in islice(records, workers)}
        while pending:
            completed, _ = wait(pending, return_when=FIRST_COMPLETED)
            for task in completed:
                record = pending.pop(task)
                yield record, task.result()
                following = next(records, None)
                if following is not None:
                    pending[pool.submit(read, following)] = following


def scan_tree(root: str, mount: Dict[str, Any], expected_source: str,
              expected_fstype: str, exclude_tree: Optional[str],
              progress: bool = True,
              force_hash_sizes: Optional[set] = None, hash_workers: int = 1) -> Dict[str, Any]:
    """Inventory the tree, then hash only sizes that can contain duplicates.

    A byte-for-byte duplicate must have the same size. Therefore, a size that
    occurs only once among eligible (single-link) regular files does not need
    a content read or file open. Files in repeated-size groups are opened,
    identity-checked, and hashed before they can be considered for comparison.

    force_hash_sizes is used by the apply preflight and post-operation scans
    so that sizes hashed in the original scan are hashed again even after the
    duplicate candidates have been moved out of the original tree.
    """
    root_stat = lstat_path(root)
    if not stat.S_ISDIR(root_stat.st_mode):
        raise SafetyError("The resolved search path is no longer a directory.")
    root_dev = root_stat.st_dev
    result: Dict[str, Any] = {
        "files": [],
        "directories": {},
        "other_entries": {},
        "symlinks": 0,
        "special": 0,
        "hardlinked": 0,
        "hashed_files": 0,
        "hash_bytes": 0,
        "total_file_bytes": 0,
        "metadata_only_files": 0,
        "hash_sizes": [],
        "namespace_exclusions": [],
        "hash_exclusions": [],
    }
    def exclude_entry(error):
        result["namespace_exclusions"].append(error.detached())
        if progress:
            report_issue(error)

    stack = [root]
    seen_directory_ids = set()
    entries_seen = 0

    while stack:
        directory = stack.pop()
        directory_rel = relpath(root, directory)
        try:
            dir_stat = lstat_path(directory, access=directory_rel if directory != root else None)
        except PathAccessDenied as exc:
            exc.scope = "subtree"
            exclude_entry(exc)
            continue
        if not stat.S_ISDIR(dir_stat.st_mode):
            raise SafetyError(f"A directory changed type during scanning: {directory!r}")
        if dir_stat.st_dev != root_dev:
            raise SafetyError(f"A different filesystem was encountered at {directory!r}")
        if TRUST_INODES:
            identity = (dir_stat.st_dev, dir_stat.st_ino)
            if not dir_stat.st_ino or identity in seen_directory_ids:
                raise SafetyError(f"Invalid or repeated directory identity: {directory!a}")
            seen_directory_ids.add(identity)
        scope = directory_rel if directory != root else None
        with ExitStack() as opened:
            try:
                with path_access("open directory", scope, "subtree"):
                    directory_fd = opened.enter_context(held(open_dir_checked(directory, stat_snapshot(dir_stat))))
            except PathAccessDenied as exc:
                result["directories"][directory_rel] = stat_snapshot(dir_stat)
                exclude_entry(exc)
                continue
            check_fd_mount(directory_fd, mount["id"])
            try:
                with path_access("enumerate", scope, "subtree"):
                    with os.scandir(directory_fd) as iterator:
                        names = sorted((entry.name for entry in iterator), key=os.fsencode)
            except PathAccessDenied as exc:
                result["directories"][directory_rel] = stat_snapshot(dir_stat)
                exclude_entry(exc)
                continue
            folded = {name.casefold() for name in names}
            if MARKER_NAME in folded or {"manifest.json", "events.jsonl", "files"} <= folded:
                if directory_rel == ".":
                    raise SafetyError("The scan root contains recognizable quarantine controls.")
                if progress:
                    say(f"  Skipped a directory containing quarantine controls: {directory_rel!a}")
                continue
            result["directories"][directory_rel] = stat_snapshot(dir_stat)
            del folded
            seen_names = set()
            child_dirs: List[str] = []
            for name in names:
                entries_seen += 1
                if progress and entries_seen % 10000 == 0:
                    say(
                        f"  Inventoried {entries_seen:,} directory entries; "
                        f"{len(result['files']):,} regular files found so far..."
                    )
                path = os.path.join(directory, name)
                if expected_fstype in SMB_TYPES and ambiguous_smb_name(name):
                    if progress:
                        say(f"  Skipped ambiguous SMB name: {path!a}")
                    continue
                if exclude_tree is not None and os.path.normpath(path) == exclude_tree:
                    continue
                rel = relpath(root, path)
                if is_quarantine_name(name):
                    raise SafetyError(
                        f"A nested reserved quarantine directory was found at {path!r}. "
                        "Choose a narrower search root or inspect the existing quarantine first."
                    )
                key = name.casefold() if expected_fstype in SMB_TYPES else name
                if key in seen_names:
                    raise SafetyError(f"Repeated or ambiguous directory entry: {rel!r}")
                seen_names.add(key)
                try:
                    with path_access("stat entry", rel, "entry or subtree"):
                        st = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                except PathAccessDenied as exc:
                    exclude_entry(exc)
                    continue
                except OSError as exc:
                    raise SafetyError(f"Cannot inspect directory entry {path!r}: {exc}") from exc
                if st.st_dev != root_dev:
                    raise SafetyError(f"Entry belongs to a different filesystem: {path!r}")
                snapshot = stat_snapshot(st)
                if stat.S_ISDIR(st.st_mode):
                    if is_excluded_directory(name, EXCLUDED_DIRS):
                        if progress:
                            say(f"  Excluded directory {rel!r}")
                        continue
                    child_dirs.append(path)
                    continue
                if stat.S_ISLNK(st.st_mode):
                    try:
                        with path_access("read symlink", rel):
                            target = os.readlink(name, dir_fd=directory_fd)
                    except PathAccessDenied as exc:
                        exclude_entry(exc)
                        continue
                    except OSError as exc:
                        raise SafetyError(f"Cannot read symlink {path!r}: {exc}") from exc
                    result["other_entries"][rel] = {
                        "kind": "symlink", "snapshot": snapshot, "target": target,
                    }
                    result["symlinks"] += 1
                    continue
                if stat.S_ISREG(st.st_mode):
                    if TRUST_INODES and st.st_ino == 0:
                        raise SafetyError(
                            f"Filesystem reports inode number 0 for {path!r}; reliable identity checks are unavailable."
                        )
                    if st.st_nlink < 1:
                        raise SafetyError(f"Filesystem reports an invalid link count for {path!r}.")
                    if st.st_nlink > 1:
                        result["hardlinked"] += 1
                    result["files"].append({"path": path, "rel": rel, "snapshot": snapshot, "mount_id": mount["id"]})
                    continue

                # Sockets, FIFOs and device nodes are never opened or considered
                # candidates.  Their presence is recorded for post-run checking.
                result["other_entries"][rel] = {"kind": "special", "snapshot": snapshot}
                result["special"] += 1

        del names, seen_names
        # Reverse push preserves ascending traversal order with a LIFO stack.
        for child in reversed(child_dirs):
            stack.append(child)

    result["files"].sort(key=path_sort_key)

    # Determine which sizes can actually contain eligible duplicates.
    size_counts: Dict[int, int] = defaultdict(int)
    for record in result["files"]:
        snap = record["snapshot"]
        if snap["nlink"] == 1:
            size_counts[snap["size"]] += 1

    discovered_duplicate_sizes = {size for size, count in size_counts.items() if count > 1}
    forced_sizes = set(force_hash_sizes or ())
    sizes_to_hash = discovered_duplicate_sizes | forced_sizes
    result["hash_sizes"] = sorted(sizes_to_hash)

    target_count = sum(size_counts[size] for size in sizes_to_hash)
    result["metadata_only_files"] = len(result["files"]) - target_count
    total_hash_bytes = sum(size * size_counts[size] for size in sizes_to_hash)
    del size_counts, forced_sizes, discovered_duplicate_sizes, seen_directory_ids
    total_file_bytes = sum(record["snapshot"]["size"] for record in result["files"])
    result["total_file_bytes"] = total_file_bytes

    if progress:
        say(
            f"Metadata inventory complete: {len(result['files']):,} regular files; "
            f"{result['hardlinked']:,} hard-linked paths excluded from matching."
        )
        say(
            f"Content hashing: {target_count:,} files in repeated-size groups "
            f"({total_hash_bytes:,} bytes total)."
        )
        say(
            f"Full content reads avoided: {result['metadata_only_files']:,} files "
            "(their sizes are unique or they are hard-linked)."
        )

    # Only files that can participate in a duplicate group are opened and
    # read.  For files with a unique size, metadata proves they cannot match
    # any other eligible file, so opening/reading them would add SMB operations
    # without improving deletion safety. Only checked reads publish digests.
    hashed_count = 0
    hashed_bytes = 0
    eligible = (r for r in result["files"] if r["snapshot"]["nlink"] == 1
                and r["snapshot"]["size"] in sizes_to_hash)
    for record, digest in hash_records(eligible, mount["id"], hash_workers, skip_unreadable=True):
        if isinstance(digest, PathAccessDenied):
            result["hash_exclusions"].append(digest)
            if progress:
                report_issue(digest)
            continue
        record["sha256"] = digest
        hashed_count += 1
        hashed_bytes += record["snapshot"]["size"]
        if progress and hashed_count % 100 == 0:
            say(f"  Hashed {hashed_count:,}/{target_count:,} candidate-size files...")

    result["hashed_files"] = hashed_count
    result["hash_bytes"] = hashed_bytes
    result["metadata_only_files"] = len(result["files"]) - hashed_count

    # Detect directory additions/removals/renames that occurred while walking.
    for directory_rel, before in result["directories"].items():
        directory = root if directory_rel == "." else os.path.join(root, directory_rel)
        after = lstat_path(directory)
        if (not stat.S_ISDIR(after.st_mode) or
            directory_basic_signature(stat_snapshot(after)) != directory_basic_signature(before) or
            after.st_mtime_ns != before["mtime_ns"] or after.st_ctime_ns != before["ctime_ns"]):
            raise SafetyError(f"Directory identity, type or change time changed during scanning: {directory!r}")

    # Confirm the mount did not disappear or get replaced while scanning.
    verify_mount(root, expected_source, expected_fstype, expected_mount_id=mount["id"])

    # CIFS may switch from serverino to generated inodes after a collision.
    # That makes inode-based alias detection unreliable for this mount. Keep
    # the collision check where the inode policy explicitly trusts inode IDs.
    if TRUST_INODES:
        seen_ids: Dict[Tuple[int, int], str] = {}
        for record in result["files"]:
            snap = record["snapshot"]
            identity = (snap["dev"], snap["ino"])
            prior = seen_ids.get(identity)
            if prior is not None and snap["nlink"] == 1:
                raise SafetyError(
                    "The filesystem reported the same single-link inode at multiple paths: "
                    f"{prior!r} and {record['path']!r}"
                )
            seen_ids[identity] = record["path"]

    return result

def inventory_differences(before: Dict[str, Any], after: Dict[str, Any],
                          ignored_file_rels: Optional[set] = None) -> List[str]:
    ignored_file_rels = ignored_file_rels or set()
    differences: List[str] = []
    def coverage(scan):
        return {(error.path, error.scope) for error in scan.get("namespace_exclusions", ())}
    if coverage(before) != coverage(after):
        differences.append("Access coverage of directory entries changed between inventories.")
    unreadable = {error.path for error in after.get("hash_exclusions", ())}

    # Both inventories are sorted by filesystem path bytes. Compare them in
    # order, omitting exactly the confirmed moves from the original stream.
    expected = (entry for entry in before["files"] if entry["rel"] not in ignored_file_rels)
    for a, b in zip_longest(expected, after["files"]):
        if a is None or b is None or a["rel"] != b["rel"]:
            old_path = a["rel"] if a is not None else None
            new_path = b["rel"] if b is not None else None
            differences.append(f"Regular file inventory differs. Expected {old_path!a}, found {new_path!a}.")
            break
        rel = a["rel"]
        if not equivalent_snapshots(a["snapshot"], b["snapshot"]):
            differences.append(f"Regular file attributes or identity changed: {rel!r}")
            if len(differences) >= 20:
                break
        elif ("sha256" in a and b.get("sha256") != a["sha256"]
              and not ("sha256" not in b and rel in unreadable)):
            differences.append(f"Regular file content changed: {rel!r}")
            if len(differences) >= 20:
                break

    if before["directories"].keys() != after["directories"].keys():
        missing = before["directories"].keys() - after["directories"].keys()
        added = after["directories"].keys() - before["directories"].keys()
        if missing:
            differences.append(f"Directories missing: {len(missing)} (example: {min(missing, key=os.fsencode)!r})")
        if added:
            differences.append(f"Unexpected directories added: {len(added)} (example: {min(added, key=os.fsencode)!r})")
    else:
        for rel in before["directories"]:
            if directory_basic_signature(before["directories"][rel]) != directory_basic_signature(after["directories"][rel]):
                differences.append(f"Directory type, device or trusted identity changed: {rel!r}")
                if len(differences) >= 20:
                    break

    if before["other_entries"].keys() != after["other_entries"].keys():
        differences.append("Symlink/special-file path inventory changed.")
    else:
        for rel in before["other_entries"]:
            old_entry, new_entry = before["other_entries"][rel], after["other_entries"][rel]
            if (old_entry["kind"] != new_entry["kind"] or
                    old_entry.get("target") != new_entry.get("target") or
                    (TRUST_INODES and old_entry["snapshot"]["ino"] != new_entry["snapshot"]["ino"])):
                differences.append(f"Symlink or special entry changed: {rel!r}")
                if len(differences) >= 20:
                    break
    return differences


def in_keeper_directory(relative: str, keeper_dirs: Iterable[str]) -> bool:
    return any(relative.startswith(directory + "/") for directory in keeper_dirs)


def check_keeper_directories(keeper_dirs: Iterable[str]) -> None:
    for rel in keeper_dirs:
        safe_relative(rel)
        check_live_path(rel)


COMPARE_PROGRESS_SECONDS = 10.0


class ComparisonProgress:
    def __init__(self):
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.active = {}
        self.bytes_compared = 0
        self.pairs_finished = 0

    def start_pair(self, candidate, keeper):
        if self.stop.is_set():
            raise SafetyError("Discovery comparisons interrupted.")
        with self.lock:
            self.active[threading.get_ident()] = (candidate["rel"], keeper["rel"])

    def add_bytes(self, count):
        if self.stop.is_set():
            raise SafetyError("Discovery comparisons interrupted.")
        with self.lock:
            self.bytes_compared += count

    def finish_pair(self):
        with self.lock:
            del self.active[threading.get_ident()]
            self.pairs_finished += 1

    def report(self, finished, total):
        with self.lock:
            active = list(self.active.values())
            checked = self.bytes_compared
            pairs = self.pairs_finished
        say(f"Discovery progress: {finished:,}/{total:,} hash groups finished, "
            f"{pairs:,} pair checks finished, {checked:,} bytes compared (per pair, counted once).")
        for candidate, keeper in active:
            say(f"  Checking {candidate!a} against {keeper!a}")


def compare_hash_group(records, keeper_dirs, progress):
    # Group members stay in filesystem-byte order. A later member can depend
    # on which earlier members qualified as keepers, including xattr variants.
    candidates = []
    xattr_mismatches = 0
    denied = {}
    if keeper_dirs:
        representatives = [r for r in records if in_keeper_directory(r["rel"], keeper_dirs)]
        if not representatives:
            return candidates, xattr_mismatches, denied
        records = (r for r in records if not in_keeper_directory(r["rel"], keeper_dirs))
    else:
        representatives = [r for r in records if r.get("historical_keeper")]

    for record in records:
        if record.get("historical_keeper"):
            continue
        for keeper in representatives:
            if keeper["rel"] in denied:
                continue
            progress.start_pair(record, keeper)
            try:
                equal, attrs = compare_for_plan(record, keeper, on_chunk=progress.add_bytes)
            except PathAccessDenied as exc:
                denied[exc.path] = exc.detached()
                if exc.path == record["rel"]:
                    break
                continue
            finally:
                progress.finish_pair()
            if attrs is None:
                xattr_mismatches += 1
            if equal:
                candidates.append({"candidate": record, "keeper": keeper, "xattrs_sha256": attrs})
                break
        else:
            if not keeper_dirs:
                representatives.append(record)
    return [p for p in candidates if p["keeper"]["rel"] not in denied], xattr_mismatches, denied


def identify_duplicates(scan: Dict[str, Any], keeper_dirs: Tuple[str, ...] = (), *,
                        compare_workers: int = 1) -> List[Dict[str, Any]]:
    from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

    for directory in keeper_dirs:
        if directory not in scan["directories"]:
            raise SafetyError(f"Keeper directory is missing, excluded, or spelled differently: {directory!a}")
    say("Grouping files by size and SHA-256 for byte comparison...")
    # Most repeated-size files can still have unique hashes. Only allocate a
    # group list once a second eligible record has the same size and digest.
    buckets = {}
    groups = []
    for record in scan["files"]:
        if record["snapshot"]["nlink"] != 1 or "sha256" not in record:
            continue
        key = (record["snapshot"]["size"], record["sha256"])
        previous = buckets.get(key)
        if previous is None:
            buckets[key] = record
        elif isinstance(previous, list):
            previous.append(record)
        else:
            group = [previous, record]
            buckets[key] = group
            groups.append(group)
    del buckets
    total = len(groups)
    say(f"Byte comparison for duplicate discovery: {total:,} matching hash groups, "
        f"{sum(map(len, groups)):,} files; up to {min(compare_workers, total)} comparison worker(s).")
    candidates = []
    mismatches = 0
    exclusions = []
    progress = ComparisonProgress()
    finished = 0
    if total:
        group_iter = iter(groups)
        next_report = time.monotonic() + COMPARE_PROGRESS_SECONDS
        with ThreadPoolExecutor(max_workers=min(compare_workers, total)) as pool:
            pending = set()
            try:
                def submit(group):
                    return pool.submit(compare_hash_group, group, keeper_dirs, progress)

                pending.update(submit(group) for group in islice(group_iter, compare_workers))
                while pending:
                    timeout = max(0.0, next_report - time.monotonic())
                    done, pending = wait(pending, timeout=timeout, return_when=FIRST_COMPLETED)
                    for task in done:
                        matches, excluded, denied = task.result()
                        candidates.extend(matches)
                        mismatches += excluded
                        for issue in denied.values():
                            report_issue(issue)
                            exclusions.append(issue)
                        finished += 1
                        group = next(group_iter, None)
                        if group is not None:
                            pending.add(submit(group))
                    if time.monotonic() >= next_report:
                        progress.report(finished, total)
                        next_report = time.monotonic() + COMPARE_PROGRESS_SECONDS
            finally:
                progress.stop.set()
                for task in pending:
                    task.cancel()
    progress.report(finished, total)
    scan["xattr_mismatches"] = mismatches
    scan["comparison_exclusions"] = exclusions
    originals = {p["candidate"]["rel"] for p in candidates}
    keepers = {p["keeper"]["rel"] for p in candidates}
    if len(originals) != len(candidates) or originals & keepers:
        raise SafetyError("Untrustworthy plan: a candidate is repeated or is also a keeper.")
    candidates.sort(key=lambda pair: path_sort_key(pair["candidate"]))
    return candidates


def metadata_differs(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    fields = ("mode", "uid", "gid", "mtime_ns")
    return any(a["snapshot"][field] != b["snapshot"][field] for field in fields)


def quote_path(path: str) -> str:
    return ascii(path)


def require_control_owner(st: os.stat_result) -> None:
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022:
        raise SafetyError("Quarantine controls must be owned by the running user and deny group/other writes.")


def control_dir(parent: int, name: str, mount_id: str) -> int:
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        check_fd_mount(fd, mount_id)
        require_control_owner(os.fstat(fd))
        return fd
    except BaseException:
        os.close(fd)
        raise


def control_file(parent: int, name: str, mount_id: str, flags: int = os.O_RDONLY) -> int:
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require_control_owner(named)
    if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1:
        raise SafetyError(f"Unexpected control file type or link count: {name!r}")
    fd = open_candidate_at(parent, name, stat_snapshot(named), flags)
    try:
        check_fd_mount(fd, mount_id)
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise SafetyError("A manifest or journal write did not make progress.")
        view = view[written:]


def create_control(parent: int, name: str, contents: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with held(os.open(name, flags, 0o600, dir_fd=parent)) as fd:
        require_control_owner(os.fstat(fd))
        write_all(fd, contents)
        os.fsync(fd)
    os.fsync(parent)


def check_marker(parent: int, mid: str, startup: bool) -> None:
    name = MARKER_NAME
    def named():
        return stat_snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False))

    # Pin without opening a device or following a symlink. Keep this same
    # object pinned for every observation, including across a startup retry.
    with ExitStack() as stack:
        keep = lambda fd: stack.enter_context(held(fd))
        anchor = keep(os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent))
        check_fd_mount(anchor, mid)
        st = os.fstat(anchor)
        require_control_owner(st)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != len(MARKER_CONTENT):
            raise SafetyError(f"Invalid quarantine marker: mode={st.st_mode:o}, links={st.st_nlink}, size={st.st_size}, expected size={len(MARKER_CONTENT)}")
        initial = stat_snapshot(st)
        fd = keep(os.open(f"/proc/self/fd/{anchor}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK))
        check_fd_mount(fd, mid)
        fields = [key for key in initial if key != "ino" or TRUST_INODES]
        times = {"ctime_ns", "mtime_ns"}
        for attempt in range(4):
            before = stat_snapshot(os.fstat(fd))
            path_before = named()
            if read_exact_at(fd, len(MARKER_CONTENT), 0) != MARKER_CONTENT or os.pread(fd, 1, len(MARKER_CONTENT)):
                raise SafetyError("Unrecognized quarantine marker contents.")
            after = stat_snapshot(os.fstat(fd))
            path_after = named()
            differences = {}
            for key in fields:
                values = (initial[key], before[key], path_before[key], after[key], path_after[key])
                # On a retry only the original timestamp baseline may advance.
                observed = values[1:] if attempt and key in times else values
                if len(set(observed)) != 1:
                    differences[key] = values
            if not differences:
                return
            detail = f"{name!a} changed (pinned, held-before, path-before, held-after, path-after): {differences}"
            if not startup or attempt == 3 or differences.keys() - times:
                raise SafetyError(detail)
            if not any(m["id"] == mid and m["fstype"] in SMB_TYPES for m in parse_mountinfo()):
                raise SafetyError(detail)
            warn(detail + "; rechecking the pinned marker.")
            time.sleep((0.25, 0.75, 2.0)[attempt])


def open_base(root_fd: int, mount_id: str, create: bool = False, *, startup: bool = False) -> int:
    created = False
    if create:
        try:
            os.mkdir(QUARANTINE_DIRNAME, 0o700, dir_fd=root_fd)
            created = True
        except FileExistsError:
            pass
    qfd = control_dir(root_fd, QUARANTINE_DIRNAME, mount_id)
    try:
        if created:
            create_control(qfd, MARKER_NAME, MARKER_CONTENT)
            os.fsync(root_fd)
        check_marker(qfd, mount_id, startup or create)
        return qfd
    except BaseException:
        os.close(qfd)
        raise


def check_base_if_present(root: str, mount_id: str) -> bool:
    with held(open_dir_checked(root)) as root_fd:
        check_fd_mount(root_fd, mount_id)
        try:
            os.stat(QUARANTINE_DIRNAME, dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        with held(open_base(root_fd, mount_id, startup=True)):
            return True


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def append_event(fd: int, event: Dict[str, Any]) -> None:
    payload = (json.dumps(event, ensure_ascii=True, sort_keys=True) + "\n").encode("utf-8")
    write_all(fd, payload)
    os.fsync(fd)


def make_run_directory(qfd: int, mount_id: str) -> Tuple[str, int]:
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for _ in range(10):
        run_id = f"run-{stamp}-{secrets.token_hex(6)}"
        try:
            os.mkdir(run_id, 0o700, dir_fd=qfd)
        except FileExistsError:
            continue
        os.fsync(qfd)
        return run_id, control_dir(qfd, run_id, mount_id)
    raise SafetyError("Could not allocate an unused run directory.")


def require_absent(parent: int, name: str) -> None:
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise SafetyError(f"Expected a vacant pathname: {name!r}")


def verify_quarantined_pair(files_fd: int, root_fd: int, mount_id: str,
                            rel: str, krel: str, size: int, digest: str,
                            original_candidate: Optional[Dict[str, int]] = None,
                            original_keeper: Optional[Dict[str, int]] = None,
                            move_parents: Optional[Tuple[int, int, int]] = None, *,
                            expected_xattrs: Optional[str] = None, flush_keeper: bool = False) -> tuple:
    with ExitStack() as stack:
        keep = lambda fd: stack.enter_context(held(fd))
        if move_parents is None:
            source = keep(walk_parent(root_fd, rel, mount_id, live=True))
            live = keep(walk_parent(root_fd, krel, mount_id, live=True))
            dest = keep(walk_parent(files_fd, rel, mount_id))
        else:
            source, live, dest = move_parents
        name = os.path.basename(rel)
        kname = os.path.basename(krel)
        require_absent(source, name)
        qs = stat_snapshot(os.stat(name, dir_fd=dest, follow_symlinks=False))
        ks = stat_snapshot(os.stat(kname, dir_fd=live, follow_symlinks=False))
        if qs["size"] != size or ks["size"] != size:
            raise SafetyError("The planned size differs from a quarantined file or keeper.")
        if qs["dev"] != ks["dev"] or qs["dev"] != os.fstat(root_fd).st_dev:
            raise SafetyError("A file changed filesystem.")
        if TRUST_INODES and qs["ino"] == ks["ino"]:
            raise SafetyError("Keeper and quarantined file identify the same inode.")
        if original_candidate is not None:
            # A rename may advance ctime. Compare the surviving pre-rename
            # fields, then require full stability during the new comparison.
            keys = ["dev", "mode", "nlink", "uid", "gid", "size", "mtime_ns"]
            if TRUST_INODES:
                keys.append("ino")
            if any(qs[k] != original_candidate[k] for k in keys):
                raise SafetyError("Quarantined file differs from the verified source.")
        if original_keeper is not None and not equivalent_snapshots(ks, original_keeper):
            raise SafetyError("Verified keeper changed during the move.")
        qfd = keep(open_candidate_at(dest, name, qs))
        kfd = keep(open_candidate_at(live, kname, ks))
        check_fd_mount(qfd, mount_id)
        check_fd_mount(kfd, mount_id)
        if flush_keeper:
            os.fsync(kfd)
            fsync_dir_fd(live, "historical keeper parent")
        attrs = verify_held_pair(qfd, kfd, dest, live, name, kname,
                                 {"snapshot": qs, "sha256": digest}, {"snapshot": ks, "sha256": digest},
                                 expected_xattrs)
        require_absent(source, name)
        return qs, ks, attrs


def unique_json_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise SafetyError(f"Repeated JSON key: {key!r}")
        obj[key] = value
    return obj


def verified_files_inventory(files_fd: int, rels: set, mount_id: str, empty_parents_of=()) -> None:
    expected: Dict[str, set] = defaultdict(set)
    for rel in rels:
        parts = rel.split("/")
        for n, part in enumerate(parts):
            expected["/".join(parts[:n])].add(part)
    for rel in empty_parents_of:
        parts = rel.split("/")
        for n, part in enumerate(parts[:-1]):
            expected["/".join(parts[:n])].add(part)
    pending = [""]
    while pending:
        prefix = pending.pop()
        probe = prefix + "/_" if prefix else "_"
        with held(walk_parent(files_fd, probe, mount_id)) as directory:
            require_control_owner(os.fstat(directory))
            names = os.listdir(directory)
            if len(set(names)) != len(names) or set(names) != expected[prefix]:
                raise SafetyError(f"Unexpected or missing quarantine entries under files/{prefix!a}.")
            for name in names:
                rel = f"{prefix}/{name}" if prefix else name
                st = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if rel in rels:
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                        raise SafetyError(f"Unexpected type or link count: {rel!a}")
                elif stat.S_ISDIR(st.st_mode):
                    pending.append(rel)
                else:
                    raise SafetyError(f"Unexpected directory type: {rel!a}")


@contextmanager
def named_run(root: str, run_id: str, mid: str, *, allow_missing_files=False):
    if not re.fullmatch(r"run-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}", run_id):
        raise SafetyError("Use the run directory basename printed by this program.")
    with ExitStack() as stack:
        root_fd = stack.enter_context(held(open_dir_checked(root)))
        check_fd_mount(root_fd, mid)
        require_live_directory(root_fd, root)
        base_fd = stack.enter_context(held(open_base(root_fd, mid)))
        run_fd = stack.enter_context(held(control_dir(base_fd, run_id, mid)))
        try:
            files_fd = stack.enter_context(held(control_dir(run_fd, "files", mid)))
        except FileNotFoundError:
            if not allow_missing_files:
                raise
            files_fd = None
        yield root_fd, base_fd, run_fd, files_fd


def check_same_directory(held_fd: int, named_fd: int, label: str) -> None:
    if not same_snapshot(os.fstat(named_fd), stat_snapshot(os.fstat(held_fd))):
        raise SafetyError(f"Pinned directory and current pathname disagree: {label!a}")


def check_manifest(m: dict, root: str, run_id: str, mount: dict, keeper_dirs: tuple) -> bool:
    if (not isinstance(m, dict) or m.get("format") != "duplicate-remover-v5-manifest"
            or m.get("version") not in ("5.4", "5.5", VERSION)
            or m.get("search_root") != root or m.get("mount_source") != mount["source"]
            or m.get("mount_target") != mount["target"]
            or m.get("operation") != "quarantine_only_no_permanent_deletion"):
        raise SafetyError("Manifest format, version, root, mount or operation does not match.")
    bound = "manifest_revision" in m
    if bound:
        if (type(m["manifest_revision"]) is not int or m["manifest_revision"] not in (2, *JOURNAL_FORMATS)
                or m["version"] not in ("5.5", VERSION) or m.get("metadata_policy") != METADATA_POLICY):
            raise SafetyError("Unsupported manifest revision or metadata policy.")
        if m["manifest_revision"] in JOURNAL_FORMATS and (
                m.get("version") != VERSION or m.get("journal_format") != JOURNAL_FORMATS[m["manifest_revision"]]):
            raise SafetyError("Unsupported outcome journal format.")
        if m["manifest_revision"] == 2 and "journal_format" in m:
            raise SafetyError("Unexpected outcome journal format for revision 2.")
    elif m["version"] == VERSION or m.get("metadata_policy") != "content-only":
        raise SafetyError("Unrecognized legacy metadata policy.")
    if m["version"] in ("5.5", VERSION) and (m.get("run_id") != run_id or m.get("mount_fstype") != mount["fstype"]
                                    or m.get("mount_root") != mount["root"]):
        raise SafetyError("Manifest run ID, mount type or mounted subtree differs.")
    items = m.get("items")
    if (not isinstance(items, list) or not items or type(m.get("planned_candidate_count")) is not int
            or len(items) != m["planned_candidate_count"]):
        raise SafetyError("The planned item count is invalid.")
    recorded_dirs = m.get("keeper_directories", [])
    excluded = set(NONLIVE_DIRS)
    if bound:
        extra = m.get("excluded_directories")
        if not isinstance(extra, list) or any(type(n) is not str or not n or "/" in n or n in (".", "..") or "\0" in n for n in extra):
            raise SafetyError("Invalid excluded directory list.")
        excluded.update(name.casefold() for name in extra)
    if not isinstance(recorded_dirs, list):
        raise SafetyError("Invalid keeper directory list.")
    for rel in recorded_dirs:
        safe_relative(rel)
        check_live_path(rel, excluded)
    originals, keepers = set(), set()
    smb = mount["fstype"] in SMB_TYPES
    key = str.casefold if smb else str
    policy = tuple(key(d) for d in recorded_dirs)
    for i, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise SafetyError(f"Malformed manifest item {i}.")
        rel, krel = item.get("original_relative_path"), item.get("keeper_relative_path")
        for path in (rel, krel):
            safe_relative(path)
            check_live_path(os.path.dirname(path), excluded)
            if is_quarantine_name(os.path.basename(path)) or (smb and any(ambiguous_smb_name(n) for n in path.split("/"))):
                raise SafetyError(f"Reserved or ambiguous file path: {path!a}")
        if (type(item.get("index")) is not int or item["index"] != i or key(rel) in originals
                or item.get("quarantine_relative_path") != "files/" + rel
                or type(item.get("size")) is not int or item["size"] < 0
                or not valid_digest(item.get("sha256")) or (bound and not valid_digest(item.get("xattrs_sha256")))):
            raise SafetyError(f"Invalid or repeated manifest item {i}.")
        if policy and (not in_keeper_directory(key(krel), policy) or in_keeper_directory(key(rel), policy)):
            raise SafetyError(f"Item {i} violates the recorded keeper directory policy.")
        originals.add(key(rel))
        keepers.add(key(krel))
    if originals & keepers:
        raise SafetyError("A planned keeper is also a quarantine candidate.")
    return bound


def valid_digest(value: Any) -> bool:
    return isinstance(value, str) and DIGEST_PATTERN.fullmatch(value) is not None


def check_journal(fd: int, manifest: dict, digest: str, bound: bool, finish: bool, *, prefix=None) -> tuple:
    items = manifest["items"]
    outcomes = manifest.get("manifest_revision") in JOURNAL_FORMATS
    moved, skipped_after_intent = [], set()
    with os.fdopen(os.dup(fd), encoding="utf-8") as stream:
        def read_event():
            line = stream.readline()
            if not line.endswith("\n"):
                raise SafetyError("Incomplete journal (missing event or newline).")
            event = json.loads(line, object_pairs_hook=unique_json_keys)
            if not isinstance(event, dict):
                raise SafetyError("Malformed journal entry.")
            return event

        def validate(event, kind, **fields):
            if event.get("event") != kind:
                raise SafetyError(f"Interrupted or unexpected journal entry. Expected {kind!a}.")
            for name, value in fields.items():
                actual = event.get(name)
                if type(actual) is not type(value) or actual != value:
                    raise SafetyError(f"Journal field {name!a} differs from the manifest in {kind!a}.")
            return event

        binding = {"manifest_sha256": digest} if bound else {}
        first = validate(read_event(), "run_started", planned_candidate_count=len(items), **binding)
        if not bound and "manifest_sha256" in first:
            raise SafetyError("Journal identifies a newer manifest revision.")
        for item in items:
            rel = item["original_relative_path"]
            fields = {k: item[k] for k in ("index", "original_relative_path", "quarantine_relative_path")}
            if bound:
                fields.update(keeper_relative_path=item["keeper_relative_path"], size=item["size"],
                              xattrs_sha256=item["xattrs_sha256"])
            step = binding | fields if outcomes else fields
            event = read_event()
            had_intent = not (outcomes and event.get("event") == "skipped_before_intent")
            if had_intent:
                validate(event, "move_intent", **step)
                if prefix is not None:
                    prefix[rel] = "intent without a resolved outcome"
                event = read_event()
            kind = event.get("event")
            if outcomes and kind in ("skipped_before_intent", "skipped_confirmed_non_move"):
                # Validate the transition as well as its immutable plan binding.
                # The first record may only skip before intent, the second only after it.
                expected_skip = "skipped_confirmed_non_move" if had_intent else "skipped_before_intent"
                validate(event, expected_skip, **step)
                if (type(event.get("errno")) is not int
                        or type(event.get("stage")) is not str or not event["stage"]
                        or event.get("blocked_path") not in (rel, item["keeper_relative_path"])):
                    raise SafetyError("Invalid access denial record.")
                if (had_intent or manifest["manifest_revision"] == 3):
                    valid_reason = event["errno"] in (errno.EACCES, errno.EPERM)
                else:
                    valid_reason = file_issue_errno(event["stage"], event["errno"], manifest["manifest_revision"])
                if not valid_reason:
                    raise SafetyError("Invalid errno for the recorded skip stage.")
                if had_intent:
                    if event["stage"] != "rename" or event["blocked_path"] != rel:
                        raise SafetyError("Invalid confirmed non-move record.")
                    skipped_after_intent.add(rel)
            else:
                validate(event, "moved_and_verified", sha256=item["sha256"], **step)
                moved.append(item)
            if prefix is not None:
                prefix[rel] = kind
        counts = {"moved_count": len(moved)}
        if outcomes:
            counts["skipped_count"] = len(items) - len(moved)
        validate(read_event(), "all_planned_moves_completed", **counts, **binding)
        if manifest["version"] in ("5.5", VERSION) and not finish:
            validate(read_event(), "run_verified", **counts, **binding)
        if stream.read(1):
            raise SafetyError("Unexpected trailing journal activity.")
        return moved, skipped_after_intent, counts


def recheck_pair(root_fd: int, files_fd: int, mid: str, item: dict, observations: tuple) -> None:
    rel, krel = item["original_relative_path"], item["keeper_relative_path"]
    qs, ks, attrs = observations
    name, kname = os.path.basename(rel), os.path.basename(krel)
    with ExitStack() as stack:
        source = stack.enter_context(held(walk_parent(root_fd, rel, mid, live=True)))
        keeper = stack.enter_context(held(walk_parent(root_fd, krel, mid, live=True)))
        dest = stack.enter_context(held(walk_parent(files_fd, rel, mid)))
        require_absent(source, name)
        qfd = stack.enter_context(held(open_candidate_at(dest, name, qs)))
        kfd = stack.enter_context(held(open_candidate_at(keeper, kname, ks)))
        check_fd_mount(qfd, mid)
        check_fd_mount(kfd, mid)
        if matching_xattrs(qfd, kfd) != attrs:
            raise SafetyError(f"Extended attributes changed during final verification of {rel!a}.")
        check_named_file(qfd, dest, name, qs)
        check_named_file(kfd, keeper, kname, ks)


def read_plan(run_fd: int, mid: str, root: str, run_id: str, mount: dict, keeper_dirs: tuple,
              expected_manifest: Optional[str]) -> tuple:
    with held(control_file(run_fd, "manifest.json", mid)) as fd:
        ms = verification_snapshot(fd, mount)
        with os.fdopen(os.dup(fd), "rb") as stream:
            payload = stream.read()
        digest = hashlib.sha256(payload).hexdigest()
        if expected_manifest is not None and digest != expected_manifest:
            raise SafetyError("Manifest SHA-256 differs from the independently supplied or reviewed digest.")
        if len(payload) != ms["size"] or not same_snapshot(os.fstat(fd), ms):
            raise SafetyError("Manifest changed during the read.")
        manifest = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_json_keys)
        del payload
    bound = check_manifest(manifest, root, run_id, mount, keeper_dirs)
    return manifest, ms, digest, bound


def recovery_copy_status(parent_root: int, rel: str, mid: str, item: dict, bound: bool, *, live: bool) -> str:
    try:
        try:
            parent = walk_parent(parent_root, rel, mid, live=live)
        except FileNotFoundError:
            return "absent"
        with held(parent):
            name = os.path.basename(rel)
            try:
                st = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return "absent"
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return "unexpected file type or link count"
            if st.st_size != item["size"]:
                return "different size"
            snap = stat_snapshot(st)
            with held(open_candidate_at(parent, name, snap)) as fd:
                check_fd_mount(fd, mid)
                if hash_open_fd(fd, item["size"]) != item["sha256"]:
                    return "different SHA-256"
                if bound and matching_xattrs(fd, fd) != item["xattrs_sha256"]:
                    return "different visible attributes"
                check_named_file(fd, parent, name, snap)
            return "matches recorded digests"
    except (OSError, SafetyError) as exc:
        return f"unreadable or changed ({exc})"


def list_payload_for_inspection(files_fd, mid):
    """Record actual names without interpreting unrecognized entries as safe payload."""
    actual = set()
    pending = [""]
    while pending:
        prefix = pending.pop()
        with held(walk_parent(files_fd, prefix + "/_" if prefix else "_", mid)) as parent:
            require_control_owner(os.fstat(parent))
            for name in sorted(os.listdir(parent), key=os.fsencode):
                rel = f"{prefix}/{name}" if prefix else name
                st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                actual.add(rel)
                say(f"  files/{rel!a} ({stat.filemode(st.st_mode)})")
                if stat.S_ISDIR(st.st_mode):
                    pending.append(rel)
    return actual


def inspect_run(root: str, run_id: str, mount: dict, keeper_dirs: tuple,
                expected_manifest: Optional[str], *, payload_only=False) -> int:
    """Read-only reconciliation of physical payload with any available evidence."""
    mid = mount["id"]
    verify_mount(root, mount["source"], mount["fstype"], expected_mount_id=mid, require_coherent=True)
    with named_run(root, run_id, mid, allow_missing_files=True) as (root_fd, _, run_fd, files_fd):
        issue = False
        say(f"Read-only recovery report for {run_id}.")
        controls = set(os.listdir(run_fd))
        if controls != {"manifest.json", "events.jsonl", "files"}:
            issue = True
            say(f"Run controls present: {sorted(controls, key=os.fsencode)!a}. Missing or unexpected controls.")
        actual = set()
        if files_fd is not None:
            try:
                say("Physical quarantine entries:")
                actual = list_payload_for_inspection(files_fd, mid)
            except (OSError, SafetyError) as exc:
                issue = True
                say(f"Could not enumerate all physical payload: {str(exc)!a}")
        try:
            manifest, _, digest, bound = read_plan(run_fd, mid, root, run_id, mount, keeper_dirs, expected_manifest)
        except (OSError, ValueError, SafetyError) as exc:
            say(f"Manifest unavailable or invalid: {str(exc)!a}. KEEP QUARANTINE.")
            return 4
        say(f"Manifest SHA-256 {digest}")
        prefix = {}
        moved_paths = set()
        empty_parents = set()
        try:
            with held(control_file(run_fd, "events.jsonl", mid)) as fd:
                moved, empty_parents, _ = check_journal(fd, manifest, digest, bound, finish=False, prefix=prefix)
            moved_paths = {item["original_relative_path"] for item in moved}
        except (OSError, ValueError, SafetyError) as exc:
            say(f"Journal incomplete or inconsistent: {str(exc)!a}")
            issue = True
        if files_fd is not None:
            try:
                verified_files_inventory(files_fd, moved_paths, mid, empty_parents)
            except (OSError, SafetyError) as exc:
                issue = True
                say(f"Physical inventory is not accounted for by a closed journal: {str(exc)!a}")
        for item in manifest["items"]:
            rel, krel = item["original_relative_path"], item["keeper_relative_path"]
            state = prefix.get(rel, "no recorded intent or outcome")
            if payload_only and rel not in actual and state in (
                    "no recorded intent or outcome", "skipped_before_intent", "skipped_confirmed_non_move"):
                continue
            say(f"  journal {rel!a}: {state}")
            original = recovery_copy_status(root_fd, rel, mid, item, bound, live=True)
            quarantined = ("files/ unavailable" if files_fd is None else
                           recovery_copy_status(files_fd, rel, mid, item, bound, live=False))
            keeper = recovery_copy_status(root_fd, krel, mid, item, bound, live=True)
            say(f"  original {rel!a}: {original}")
            say(f"  quarantine {item['quarantine_relative_path']!a}: {quarantined}")
            say(f"  keeper {krel!a}: {keeper}")
            if state == "moved_and_verified" or quarantined == "matches recorded digests":
                try:
                    if files_fd is None:
                        raise SafetyError("files/ unavailable")
                    verify_quarantined_pair(files_fd, root_fd, mid, rel, krel, item["size"], item["sha256"],
                                            expected_xattrs=item.get("xattrs_sha256") if bound else None)
                    say("  present-day pair comparison passed")
                except (OSError, SafetyError) as exc:
                    say(f"  present-day pair unverified: {str(exc)!a}")
                    issue = True
            elif state not in ("skipped_before_intent", "skipped_confirmed_non_move") or quarantined != "absent":
                issue = True
        verify_mount(root, mount["source"], mount["fstype"], expected_mount_id=mid, require_coherent=True)
        say("Recovery inspection only. KEEP QUARANTINE until whole-folder verification succeeds.")
        return 4 if issue else 0


def check_keeper_location(path: str) -> None:
    # Older plans could have chosen a copy in Trash or a cache. Keep their
    # payloads available for inspection and never clear such a dependency.
    if any(part.casefold() in TEMPORARY_DIRS for part in path.split("/")[:-1]):
        raise SafetyError(f"KEEP QUARANTINE. Keeper {path!a} is in an excluded temporary "
                          "or trash directory. Preserve the quarantined copy and inspect the run.")


def verify_run(root: str, run_id: str, mount: Dict[str, Any], source: str, fstype: str,
               *, finish: bool = False, keeper_dirs: Tuple[str, ...] = (),
               expected_manifest: Optional[str] = None, rechecks=None) -> int:
    if finish and expected_manifest is None:
        raise SafetyError("The reviewed in-memory manifest digest is required to finalize a run.")
    mid = mount["id"]
    verify_mount(root, source, fstype, expected_mount_id=mid, require_writable=finish, require_server_flush=True)
    controls = {"manifest.json", "events.jsonl", "files"}
    with named_run(root, run_id, mid) as starting:
        root_fd, _, run_fd, files_fd = starting
        initial_dirs = [verification_snapshot(fd, mount) for fd in starting]
        if set(os.listdir(run_fd)) != controls:
            raise SafetyError("Run directory contains missing or unexpected entries.")
        manifest, ms, digest, bound = read_plan(run_fd, mid, root, run_id, mount, keeper_dirs, expected_manifest)
        if (finish or rechecks is not None) and not bound:
            raise SafetyError("This run lacks a journal-bound manifest. Retain the quarantine folder.")
        if not bound:
            say("Legacy manifest: its journal has no manifest digest. Visible attributes will be compared as they exist now.")
            if manifest["version"] == "5.4":
                say("The v5.4 journal does not record whether its historical final inventory passed.")
        with held(control_file(run_fd, "events.jsonl", mid)) as fd:
            es = verification_snapshot(fd, mount)
            items, empty_parents, counts = check_journal(fd, manifest, digest, bound, finish)
            if not same_snapshot(os.fstat(fd), es):
                raise SafetyError("Journal changed during the read.")
        rels = {item["original_relative_path"] for item in items}
        verified_files_inventory(files_fd, rels, mid, empty_parents)
        observations = []
        flushed_keepers = set()
        for item in items:
            rel, krel = item["original_relative_path"], item["keeper_relative_path"]
            check_keeper_location(krel)
            try:
                # A keeper from an earlier run can have been restored since
                # its last flush. Surface writeback errors before clearance.
                flush = rechecks is not None and not finish and krel not in flushed_keepers
                obs = verify_quarantined_pair(files_fd, root_fd, mid, rel, krel, item["size"],
                                              item["sha256"], expected_xattrs=item.get("xattrs_sha256") if bound else None,
                                              flush_keeper=flush)
                if flush:
                    flushed_keepers.add(krel)
                observations.append(obs)
            except (OSError, SafetyError) as exc:
                raise SafetyError(f"Could not verify {rel!a} against {krel!a}: {exc}") from exc

        def recheck(finish=False):
            nonlocal es
            # Reopen the named tree after the potentially long full byte pass.
            # Each earlier keeper must still exist and each comparison must still
            # refer to the same observed versions. A writer freeze is still needed.
            verify_mount(root, source, fstype, expected_mount_id=mid, require_writable=finish, require_server_flush=True)
            check_root_ancestors(root, mount)
            with named_run(root, run_id, mid) as current:
                current_root, _, current_run, current_files = current
                for fd, snap, label in zip(current, initial_dirs, (root, QUARANTINE_DIRNAME, run_id, "files")):
                    if not equivalent_snapshots(verification_snapshot(fd, mount), snap):
                        raise SafetyError(f"A directory on the path to the named run changed during verification: {label!a}.")
                for item, obs in zip(items, observations):
                    try:
                        recheck_pair(current_root, current_files, mid, item, obs)
                    except (OSError, SafetyError) as exc:
                        raise SafetyError(f"A previously compared pair changed: {item['original_relative_path']!a}, "
                                          f"keeper {item['keeper_relative_path']!a}: {exc}") from exc
                verified_files_inventory(current_files, rels, mid, empty_parents)
                if set(os.listdir(current_run)) != controls:
                    raise SafetyError("Run directory changed during verification.")
                for name, snap in (("manifest.json", ms), ("events.jsonl", es)):
                    if not same_snapshot(os.stat(name, dir_fd=current_run, follow_symlinks=False), snap):
                        raise SafetyError(f"Control file {name!a} changed during verification.")
                # Check reachability again at the commit boundary, even if a long
                # verification sweep was performed entirely through pinned handles.
                with named_run(root, run_id, mid) as final:
                    for fd, snap in zip(final, initial_dirs):
                        if not equivalent_snapshots(verification_snapshot(fd, mount), snap):
                            raise SafetyError("Named run changed at the end of verification.")
                    with held(control_file(final[2], "manifest.json", mid)) as manifest_fd:
                        if not same_snapshot(os.fstat(manifest_fd), ms) or hash_open_fd(manifest_fd, ms["size"]) != digest:
                            raise SafetyError("Named manifest changed at the end of verification.")
                    with held(control_file(final[2], "events.jsonl", mid)) as journal_fd:
                        if not same_snapshot(os.fstat(journal_fd), es):
                            raise SafetyError("Named journal changed at the end of verification.")
                        check_journal(journal_fd, manifest, digest, bound, finish)
                    if finish:
                        with held(control_file(final[2], "events.jsonl", mid, os.O_WRONLY | os.O_APPEND)) as writer:
                            if not same_snapshot(os.fstat(writer), es):
                                raise SafetyError("Journal changed before final verification record.")
                            append_event(writer, {"event": "run_verified", **counts,
                                                  "manifest_sha256": digest, "utc": utc_now()})
                        settle_journal_close(mount)
                        with held(control_file(final[2], "events.jsonl", mid)) as reader:
                            written = verification_snapshot(reader, mount)
                            check_journal(reader, manifest, digest, bound, finish=False)
                            check_named_file(reader, final[2], "events.jsonl", written)
                            es = written

        recheck(finish)
        if rechecks is not None:
            rechecks.append(recheck)
        return len(items)


def reviewed_history(root, mount, keeper_dirs):
    """Read the historical plan identities before choosing any new move."""
    mid = mount["id"]
    if not check_base_if_present(root, mid):
        return None, set()
    digests = {}
    keepers = set()
    try:
        with held(open_dir_checked(root)) as root_fd:
            check_fd_mount(root_fd, mid)
            with held(open_base(root_fd, mid)) as base:
                entries = os.listdir(base)
                if MARKER_NAME not in entries or len(entries) != len(set(entries)):
                    raise SafetyError("Missing or ambiguous quarantine controls.")
                for run in entries:
                    if run == MARKER_NAME:
                        continue
                    with named_run(root, run, mid) as opened:
                        manifest, _, digest, bound = read_plan(opened[2], mid, root, run, mount, keeper_dirs, None)
                        if not bound:
                            raise SafetyError("Earlier run lacks a journal-bound manifest.")
                        digests[run] = digest
                        with held(control_file(opened[2], "events.jsonl", mid)) as fd:
                            items, _, _ = check_journal(fd, manifest, digest, bound, finish=False)
                        for item in items:
                            path = item["keeper_relative_path"]
                            check_keeper_location(path)
                            keepers.add(keeper_key(path, mount))
        return digests, keepers
    except (OSError, ValueError, SafetyError) as exc:
        raise SafetyError(f"KEEP QUARANTINE. Cannot read historical plans: {exc}") from exc


def reject_enclosing_quarantine(root, mount):
    # A run rooted above this tree can depend on keeper paths inside it.
    views = [(root, mount)]
    if mount["fstype"] not in SMB_TYPES and mount["root"] != "/":
        backing = os.path.normpath(os.path.join(mount["root"], os.path.relpath(root, mount["target"])))
        for other in parse_mountinfo():
            if (other["id"] != mount["id"] and other["major_minor"] == mount["major_minor"]
                    and is_within(backing, other["root"])):
                alternate = os.path.normpath(os.path.join(other["target"], os.path.relpath(backing, other["root"])))
                views.append((alternate, other))
    for ancestor, view in views:
        while ancestor != view["target"]:
            ancestor = os.path.dirname(ancestor)
            with held(open_dir_checked(ancestor)) as fd:
                # An unrelated mount can cover an alternate backing path.
                # Refuse this non-canonical view if it cannot be checked safely.
                actual_id = fd_mount_id(fd)
                if view is not mount and actual_id == mount["id"]:
                    continue
                if actual_id != view["id"]:
                    raise SafetyError("Cannot safely check an alternate view for an enclosing quarantine.")
                if present_at(fd, QUARANTINE_DIRNAME):
                    raise SafetyError(f"Enclosing search root {ancestor!a} has a quarantine folder. Use that search root to preserve its keepers.")


def verify_folder(root, mount, keeper_dirs, *, newest=None, digest=None, expected_runs=None,
                  on_newest_verified=None):
    """Reconcile every entry directly under the base and every run's file inventory."""
    mid = mount["id"]
    def base_state():
        verify_mount(root, mount["source"], mount["fstype"], mid, require_server_flush=True)
        check_root_ancestors(root, mount)
        with held(open_dir_checked(root)) as root_fd:
            check_fd_mount(root_fd, mid)
            with held(open_base(root_fd, mid)) as base:
                before = verification_snapshot(base, mount)
                entries = sorted(os.listdir(base))
                if not equivalent_snapshots(verification_snapshot(base, mount), before) or len(entries) != len(set(entries)):
                    raise SafetyError("Quarantine folder changed during enumeration.")
                return before, entries

    try:
        before, entries = base_state()
        runs = [name for name in entries if name != MARKER_NAME]
        count = 0
        rechecks = []
        if newest is not None:
            if newest not in runs or not valid_digest(digest) or (expected_runs is not None and newest in expected_runs):
                raise SafetyError("The new run or its original manifest digest is missing or conflicts with history.")
            count = verify_run(root, newest, mount, mount["source"], mount["fstype"],
                               keeper_dirs=keeper_dirs, finish=True, expected_manifest=digest,
                               rechecks=rechecks)
            if on_newest_verified is not None:
                on_newest_verified(count)
        if expected_runs is not None:
            planned_runs = set(expected_runs)
            if newest is not None:
                planned_runs.add(newest)
            if planned_runs != set(runs):
                raise SafetyError("Quarantine run membership differs from the reviewed plans.")
        if MARKER_NAME not in entries or any(not re.fullmatch(r"run-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}", n) for n in runs):
            raise SafetyError("Unexpected or missing top-level quarantine entry.")
        for run in runs:
            if run != newest:
                count += verify_run(root, run, mount, mount["source"], mount["fstype"],
                                    keeper_dirs=keeper_dirs, rechecks=rechecks,
                                    expected_manifest=None if expected_runs is None else expected_runs[run])
        if len(runs) > 1:
            # Revisit earlier names, attributes, inventories and control records
            # after the full byte comparisons across the entire folder.
            for check in rechecks:
                check()
        after, current_entries = base_state()
        if current_entries != entries or not equivalent_snapshots(before, after):
            raise SafetyError("Quarantine folder changed before completion.")
        return len(runs), count
    except (OSError, ValueError, SafetyError) as exc:
        raise SafetyError(f"KEEP QUARANTINE. Whole-folder verification failed: {exc}") from exc


def keeper_key(path, mount):
    return path.casefold() if mount["fstype"] in SMB_TYPES else path


def keeper_read_failed(keepers, mount, *issue_lists):
    # A later successful comparison can finish the journal, but the only
    # remaining copy should not be trusted after an intermittent I/O error.
    for issues in issue_lists:
        for issue in issues:
            if issue.errno == errno.EIO and keeper_key(issue.path, mount) in keepers:
                warn(f"KEEP QUARANTINE. Keeper {issue.path!a} reported an I/O error. "
                     "Investigate the storage issue before rerunning --verify-folder.")
                return True
    return False


def report_folder(root, totals, mount):
    runs, pairs = totals
    say(f"WHOLE QUARANTINE VERIFIED: {runs} run(s), {pairs} current quarantine/keeper pair(s).")
    say(f"Folder: {os.path.join(root, QUARANTINE_DIRNAME)!a}")
    say("You may remove this folder now if writers were frozen throughout verification and remain frozen through removal, and you accept the reviewed metadata and path differences. Remove only the displayed folder using the verified filesystem view.")
    if mount["fstype"] in SMB_TYPES:
        say("Server-hidden files, streams and ACLs require server-side review before removal.")


def rename_noreplace_at(source_fd: int, source_name: str,
                        dest_fd: int, dest_name: str) -> None:
    """Linux atomic no-overwrite rename, with pinned source and destination directories."""
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        raise SafetyError("renameat2 is unavailable; no unsafe fallback is permitted.")
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    result = renameat2(source_fd, os.fsencode(source_name),
                       dest_fd, os.fsencode(dest_name), 1)
    if result:
        code = ctypes.get_errno()
        if code in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTSUP):
            raise SafetyError("Filesystem does not support renameat2(RENAME_NOREPLACE).")
        raise OSError(code, os.strerror(code), source_name)

def manifest_bytes(manifest: dict):
    """Stream one compact JSON object per item. Bound encoding memory by the largest item."""
    header = {key: value for key, value in manifest.items() if key != "items"}
    encoder = json.JSONEncoder(ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    yield encoder.encode(header)[:-1].encode("ascii")
    yield b',\n"items":[\n' if header else b'"items":[\n'
    for index, item in enumerate(manifest["items"]):
        if index:
            yield b",\n"
        yield encoder.encode(item).encode("ascii")
    yield b"\n]}\n"


def publish_plan(run_fd: int, files_fd: int, mid: str, manifest: dict) -> str:
    """Exercise occupied and vacant cross-directory renames using new control files only."""
    staging = ".manifest-staging"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    digest = hashlib.sha256()
    with os.fdopen(os.open(staging, flags, 0o600, dir_fd=files_fd), "wb") as stream:
        require_control_owner(os.fstat(stream.fileno()))
        for data in manifest_bytes(manifest):
            stream.write(data)
            digest.update(data)
        stream.flush()
        length = stream.tell()
        os.fsync(stream.fileno())
    os.fsync(files_fd)
    create_control(run_fd, "events.jsonl", b"")
    try:
        rename_noreplace_at(files_fd, staging, run_fd, "events.jsonl")
    except FileExistsError:
        pass
    else:
        raise SafetyError("Occupied-destination test failed. Preserve the new control directory. No backup file was moved.")
    require_absent(run_fd, "manifest.json")
    rename_noreplace_at(files_fd, staging, run_fd, "manifest.json")
    os.fsync(run_fd)
    os.fsync(files_fd)
    require_absent(files_fd, staging)
    with held(control_file(run_fd, "manifest.json", mid)) as fd:
        if os.fstat(fd).st_size != length or hash_open_fd(fd, length) != digest.hexdigest():
            raise SafetyError("Published manifest differs from the in-memory plan.")
    with held(control_file(run_fd, "events.jsonl", mid)) as fd:
        if os.fstat(fd).st_size != 0 or os.pread(fd, 1, 0):
            raise SafetyError("Occupied-destination test changed the new journal.")
    return digest.hexdigest()


def check_move_paths(root: str, run_id: str, mount: dict, pinned: tuple, rel: str,
                     original_parent: int, destination_parent: int,
                     keeper_path: Optional[str] = None, keeper_parent: Optional[int] = None) -> None:
    mid = mount["id"]
    check_root_ancestors(root, mount)
    with named_run(root, run_id, mid) as current:
        for old, new, label in zip(pinned, current, (root, QUARANTINE_DIRNAME, run_id, "files")):
            check_same_directory(old, new, label)
        with held(walk_parent(current[0], rel, mid, live=True)) as parent:
            check_same_directory(original_parent, parent, rel)
        with held(walk_parent(current[3], rel, mid)) as parent:
            check_same_directory(destination_parent, parent, rel)
        if keeper_path is not None:
            with held(walk_parent(current[0], keeper_path, mid, live=True)) as parent:
                check_same_directory(keeper_parent, parent, keeper_path)


def verify_against_held_source(parent: int, name: str, source_fd: int, mid: str, item: dict) -> None:
    actual = stat_snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False))
    held_state = stat_snapshot(os.fstat(source_fd))
    original = item["candidate_snapshot"]
    fields = ["dev", "mode", "size", "uid", "gid", "mtime_ns", "nlink"]
    if TRUST_INODES:
        fields.append("ino")
    if any(actual[k] != original[k] for k in fields) or not equivalent_snapshots(actual, held_state):
        raise SafetyError("The original entry differs from the held source.")
    with held(open_candidate_at(parent, name, actual)) as named:
        check_fd_mount(named, mid)
        verify_held_pair(named, source_fd, parent, parent, name, name,
                         {"snapshot": actual, "sha256": item["sha256"]},
                         {"snapshot": held_state, "sha256": item["sha256"]}, item["xattrs_sha256"])


def perform_quarantine(root: str, qbase: str, mount: Dict[str, Any],
                       expected_source: str, expected_fstype: str, directories: Dict[str, Dict[str, int]],
                       candidates: List[Dict[str, Any]], keeper_dirs: Tuple[str, ...] = (),
                       unavailable=None) -> tuple:
    mid = mount["id"]
    with ExitStack() as stack:
        keep = lambda fd: stack.enter_context(held(fd))
        root_fd = keep(open_dir_checked(root, directories["."]))
        check_fd_mount(root_fd, mid)
        if mount["fstype"] in SMB_TYPES:
            verification_snapshot(root_fd, mount)
        base_fd = keep(open_base(root_fd, mid, create=True))
        run_id, new_fd = make_run_directory(base_fd, mid)
        run_fd = keep(new_fd)
        run_dir = os.path.join(qbase, run_id)
        say(f"Quarantine run directory created: {run_dir!r}")
        os.mkdir("files", 0o700, dir_fd=run_fd)
        files_fd = keep(control_dir(run_fd, "files", mid))
        os.fsync(run_fd)
        os.fsync(files_fd)
        pinned = (root_fd, base_fd, run_fd, files_fd)
        items = []
        for i, pair in enumerate(candidates, 1):
            candidate, keeper = pair["candidate"], pair["keeper"]
            items.append({
                "index": i, "original_relative_path": candidate["rel"],
                "quarantine_relative_path": "files/" + candidate["rel"],
                "keeper_relative_path": keeper["rel"], "size": candidate["snapshot"]["size"],
                "sha256": candidate["sha256"], "xattrs_sha256": pair["xattrs_sha256"],
                "candidate_snapshot": candidate["snapshot"],
                "keeper_snapshot": keeper["snapshot"],
            })
        manifest = {
            "format": "duplicate-remover-v5-manifest", "version": VERSION, "program_version": PROGRAM_VERSION, "run_id": run_id,
            "manifest_revision": MANIFEST_REVISION, "journal_format": JOURNAL_FORMATS[MANIFEST_REVISION],
            "created_utc": utc_now(),
            "search_root": root, "mount_source": mount["source"], "mount_fstype": expected_fstype,
            "mount_root": mount["root"], "mount_target": mount["target"], "mount_id_at_start": mid,
            "operation": "quarantine_only_no_permanent_deletion", "metadata_policy": METADATA_POLICY,
            "excluded_directories": sorted(EXCLUDED_DIRS),
            "inode_policy": "trusted" if TRUST_INODES else "content-verified-cifs-compatible",
            "planned_candidate_count": len(items), "keeper_directories": list(keeper_dirs), "items": items,
        }
        manifest_digest = publish_plan(run_fd, files_fd, mid, manifest)
        say(f"Save this run's manifest SHA-256 outside the share: {manifest_digest}")
        event_fd = keep(control_file(run_fd, "events.jsonl", mid, os.O_WRONLY | os.O_APPEND))
        def event(kind, **fields):
            append_event(event_fd, {"event": kind, "utc": utc_now(), **fields})
        moved, skipped = set(), set()
        synced_parents = set()
        if unavailable is None:
            unavailable = {}
        event("run_started", planned_candidate_count=len(items), manifest_sha256=manifest_digest)
        for pair, item in zip(candidates, items):
            candidate, keeper = pair["candidate"], pair["keeper"]
            rel, krel = candidate["rel"], keeper["rel"]
            name, kname = os.path.basename(rel), os.path.basename(krel)
            fields = {k: item[k] for k in ("index", "original_relative_path", "quarantine_relative_path",
                                            "keeper_relative_path", "size", "xattrs_sha256")}
            fields["manifest_sha256"] = manifest_digest
            state = "preparing"
            with ExitStack() as current:
                opened = lambda fd: current.enter_context(held(fd))

                def record_skip(kind, exc):
                    event(kind, stage=exc.stage, blocked_path=exc.path, errno=exc.errno, **fields)
                    skipped.add(rel)
                    say(f"  Skipped candidate {rel!a}: {exc}")

                try:
                    verify_mount(root, expected_source, expected_fstype, expected_mount_id=mid, require_writable=True)
                    try:
                        for path in (rel, krel):
                            if path in unavailable:
                                raise unavailable[path].detached()
                        candidate_parent = opened(walk_parent(root_fd, rel, mid, directories, live=True, access=rel))
                        keeper_parent = opened(walk_parent(root_fd, krel, mid, directories, live=True, access=krel))
                        with path_access("open candidate", rel):
                            candidate_fd = opened(open_candidate_at(candidate_parent, name, candidate["snapshot"]))
                        with path_access("open keeper", krel):
                            keeper_fd = opened(open_candidate_at(keeper_parent, kname, keeper["snapshot"]))
                        check_fd_mount(candidate_fd, mid)
                        check_fd_mount(keeper_fd, mid)
                        # Sync failures must never be mistaken for a skippable access denial.
                        for path, parent_fd in ((rel, candidate_parent), (krel, keeper_parent)):
                            parent_path = os.path.dirname(path)
                            if parent_path not in synced_parents:
                                fsync_dir_fd(parent_fd, repr(parent_path))
                                synced_parents.add(parent_path)
                        os.fsync(candidate_fd)
                        os.fsync(keeper_fd)
                        verify_held_pair(candidate_fd, keeper_fd, candidate_parent, keeper_parent,
                                         name, kname, candidate, keeper, item["xattrs_sha256"], access=(rel, krel))
                    except PathAccessDenied as exc:
                        # Avoid repeatedly trying a failed keeper for every dependent file.
                        unavailable.setdefault(exc.path, exc.detached())
                        state = "recording_skip"
                        record_skip("skipped_before_intent", exc)
                        continue

                    destination_parent = opened(walk_parent(files_fd, rel, mid, create_private=True))
                    check_move_paths(root, run_id, mount, pinned, rel, candidate_parent, destination_parent, krel, keeper_parent)
                    check_named_file(candidate_fd, candidate_parent, name, candidate["snapshot"])
                    check_named_file(keeper_fd, keeper_parent, kname, keeper["snapshot"])
                    require_absent(destination_parent, name)
                    event("move_intent", **fields)
                    # Rename acts on names. The external writer freeze is required.
                    state = "rename_requested"
                    try:
                        rename_noreplace_at(candidate_parent, name, destination_parent, name)
                    except OSError as exc:
                        if not is_access_denied(exc):
                            raise
                        verify_mount(root, expected_source, expected_fstype, mid, require_writable=True)
                        check_move_paths(root, run_id, mount, pinned, rel, candidate_parent, destination_parent)
                        check_named_file(candidate_fd, candidate_parent, name, candidate["snapshot"])
                        verify_against_held_source(candidate_parent, name, candidate_fd, mid, item)
                        require_absent(destination_parent, name)
                        check_move_paths(root, run_id, mount, pinned, rel, candidate_parent, destination_parent)
                        record_skip("skipped_confirmed_non_move", PathAccessDenied("rename", rel, exc))
                        continue
                    state = "renamed"
                    fsync_dir_fd(destination_parent, "quarantine")
                    fsync_dir_fd(candidate_parent, "source")
                    verify_quarantined_pair(files_fd, root_fd, mid, rel, krel, item["size"],
                                            item["sha256"], candidate["snapshot"], keeper["snapshot"],
                                            (candidate_parent, keeper_parent, destination_parent),
                                            expected_xattrs=item["xattrs_sha256"])
                    check_move_paths(root, run_id, mount, pinned, rel, candidate_parent, destination_parent, krel, keeper_parent)
                    event("moved_and_verified", sha256=item["sha256"], **fields)
                    moved.add(rel)
                    say(f"  Quarantined {len(moved)}/{len(items)}: {rel!r}")
                except (Exception, KeyboardInterrupt) as exc:
                    uncertain = state in ("renamed", "rename_requested")
                    kind = {"renamed": "post_move_failure", "rename_requested": "rename_outcome_unknown"}.get(
                        state, "operation_stopped_on_error")
                    try:
                        event(kind, error=str(exc), **fields)
                    except (Exception, KeyboardInterrupt):
                        warn("The stop could not be recorded durably.")
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    warn(f"Stopped at {rel!a}: {str(exc)!a}. Preserve both names for inspection.")
                    return run_dir, moved, False, manifest_digest, skipped, rel if uncertain else None, item["index"]
        event("all_planned_moves_completed", moved_count=len(moved), skipped_count=len(skipped),
              manifest_sha256=manifest_digest)
        return run_dir, moved, True, manifest_digest, skipped, None, len(items)


def confirm_apply(root: str, count: int) -> bool:
    say("\nAPPLY MODE: files will be MOVED into quarantine, not permanently deleted.")
    say(f"Search root: {root!a}")
    say(f"Candidate files: {count}")
    say("REQUIRED: ensure there are NO other writers, including remote SMB clients.")
    say("This tool cannot enforce that condition; an external verified snapshot/backup is required.")
    if not sys.stdin.isatty():
        raise SafetyError("--apply requires an interactive terminal; non-interactive execution is refused.")
    first = input("Type the exact search path to continue: ")
    if first not in (root, ascii(root)):
        say("Confirmation did not match. No files were moved.")
        return False
    ack = input("Type 'NO OTHER WRITERS' after enforcing exclusive write access: ")
    if ack != "NO OTHER WRITERS":
        say("Exclusive-access acknowledgment did not match. No files were moved.")
        return False
    second = input(f"Type 'QUARANTINE {count}' to move these files: ")
    if second != f"QUARANTINE {count}":
        say("Final confirmation did not match. No files were moved.")
        return False
    return True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        prog=f"Duplicate_remover_v{PROGRAM_VERSION}.sh",
        description=(
            "Find byte-for-byte duplicate regular files on an explicitly verified mounted filesystem. "
            "Default mode is read-only; --apply moves candidates to a recoverable quarantine."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            f"  ./Duplicate_remover_v{PROGRAM_VERSION}.sh --expected-source //truenas/media /mnt/truenas/media\n"
            f"  ./Duplicate_remover_v{PROGRAM_VERSION}.sh --apply --acknowledge-smb-metadata --expected-source //truenas/media /mnt/truenas/media\n"
            f"  ./Duplicate_remover_v{PROGRAM_VERSION}.sh --expected-fstype ext4 --expected-source /dev/sdb1 /mnt/usb-drive\n\n"
            "The default expected filesystem type is cifs. No permanent deletion is performed.\n"
            "Trash, .cache, .rsync-partial and .stversions directories are excluded at every depth.\n"
            "Exit 5 indicates access exclusions or skipped moves. Read the separate quarantine result."
        ),
    )
    parser.add_argument("--expected-source", required=True,
                        help="Exact source shown by findmnt --nofsroot, e.g. //truenas/media or /dev/sdb1")
    parser.add_argument("--expected-fstype", default="cifs",
                        help="Exact filesystem type shown by findmnt (default: cifs; e.g. ext4, xfs, btrfs, ntfs3)")
    parser.add_argument("--hash-workers", type=int, choices=range(1, 5), default=1,
                        help="Concurrent readers for inventory SHA-256 only (1 to 4, default 1)")
    parser.add_argument("--compare-workers", type=int, choices=range(1, 5), default=1,
                        help="Concurrent hash groups for read-only discovery comparisons (1 to 4, default 1)")
    parser.add_argument("--inode-policy", choices=("auto", "strict", "content"), default="auto",
                        help="auto (default): content-based on CIFS, trusted inode on local filesystems; strict: require inode; content: ignore inode for testing")
    parser.add_argument("--acknowledge-smb-metadata", action="store_true",
                        help="Required for CIFS apply: acknowledge invisible server ACL/alternate streams")
    parser.add_argument("--keep-under", action="append", default=[], metavar="RELATIVE_DIRECTORY",
                        help="Protect every file under this directory and require keepers from the selected directories; repeat if needed")
    parser.add_argument("--exclude-dir", action="append", default=[], metavar="BASENAME",
                        help="Exclude this directory name, case-insensitively, at every depth; repeat if needed")
    parser.add_argument("--expected-manifest-sha256", metavar="HEX",
                        help="For --verify-run or --inspect-run, require the independently saved SHA-256 printed at apply time")
    parser.add_argument("--inspect-run", metavar="RUN_BASENAME",
                        help="Read-only report of available controls, actual quarantine paths and live files")
    parser.add_argument("--verify-run", metavar="RUN_BASENAME",
                        help="Read-only pre-purge check for one compatible v5 run under the specified search root")
    parser.add_argument("--verify-folder", action="store_true",
                        help="Read-only check of every quarantine run and quarantined file, without scanning live duplicates")
    parser.add_argument("--apply", action="store_true",
                        help="After three interactive confirmations, move verified duplicates to quarantine")
    parser.add_argument("--dry-run", action="store_true",
                        help="Explicitly select read-only mode (this is already the default)")
    parser.add_argument("search_path", help="Directory to scan (must be on the expected mounted filesystem)")
    return parser


def _signal_as_interrupt(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt(f"signal {signum}")


def main() -> int:
    try:
        signal.signal(signal.SIGTERM, _signal_as_interrupt)
        signal.signal(signal.SIGHUP, _signal_as_interrupt)
    except (AttributeError, ValueError):
        pass
    args = build_parser().parse_args()
    if sum((args.apply, args.dry_run, args.verify_folder, args.verify_run is not None, args.inspect_run is not None)) > 1:
        return fail("Choose one of --apply, --dry-run, --verify-folder, --verify-run or --inspect-run.")
    reading_run = args.verify_folder or args.verify_run is not None or args.inspect_run is not None
    expected_manifest = args.expected_manifest_sha256
    if expected_manifest is not None:
        expected_manifest = expected_manifest.lower()
        if args.verify_folder or not reading_run or not valid_digest(expected_manifest):
            return fail("--expected-manifest-sha256 requires a run to check and a full 64-digit hex digest.")
    if sys.version_info < (3, 9):
        return fail("Python 3.9 or newer is required.")
    if not args.expected_source.strip():
        return fail("--expected-source cannot be empty.")
    expected_source = args.expected_source
    expected_fstype = args.expected_fstype.strip().lower()
    if not expected_fstype:
        return fail("--expected-fstype cannot be empty.")

    try:
        root = os.path.realpath(args.search_path, strict=True)
    except TypeError:
        # Compatibility fallback for Python builds without realpath(strict=...).
        root = os.path.realpath(args.search_path)
        if not os.path.exists(root):
            return fail(f"Search path does not exist: {args.search_path!r}")
    except OSError as exc:
        return fail(f"Cannot resolve search path {args.search_path!r}: {exc}")

    if not os.path.isdir(root):
        return fail(f"Search path is not an accessible directory: {root!r}")
    if root == os.path.sep:
        return fail("Scanning the filesystem root is prohibited.")
    for protected in PROTECTED_PATHS:
        protected = os.path.normpath(protected)
        if is_within(root, protected) or is_within(protected, root):
            return fail(f"Search path overlaps a protected system location: {protected}")

    locks = []
    try:
        global TRUST_INODES, EXCLUDED_DIRS
        for extra in args.exclude_dir:
            safe_relative(extra)
            if "/" in extra:
                raise SafetyError("--exclude-dir takes a single directory basename.")
        EXCLUDED_DIRS = DEFAULT_EXCLUSIONS | (set() if reading_run else {name.casefold() for name in args.exclude_dir})
        check_live_path(root)
        keeper_dirs = () if reading_run else tuple(args.keep_under)
        check_keeper_directories(keeper_dirs)
        mount = verify_mount(root, expected_source, expected_fstype, require_writable=args.apply,
                             require_coherent=reading_run,
                             require_server_flush=args.verify_folder or args.verify_run is not None)
        check_root_ancestors(root, mount)
        TRUST_INODES = (args.inode_policy == "strict" or
                        (args.inode_policy == "auto" and mount["fstype"] not in SMB_TYPES))
        # Retain the old exact-tree lock and serialize new runs on the same
        # mount source on this client and UID, including overlapping roots.
        lock_dir = local_lock_directory()
        if is_within(os.path.realpath(lock_dir), root):
            raise SafetyError("Search root includes the process lock directory.")
        for scope in ("", root):
            locks.append(acquire_local_lock(scope, expected_source, lock_dir))
        # Keep quarantine inside the selected tree, on the same filesystem.
        # It is excluded from all scans and does not require write access to
        # the mount-point root when the selected directory is a subdirectory.
        qbase = os.path.join(root, QUARANTINE_DIRNAME)
        if reading_run:
            check_base_if_present(root, mount["id"])
        if args.inspect_run is not None:
            return inspect_run(root, args.inspect_run, mount, keeper_dirs, expected_manifest)
        if args.verify_run is not None:
            checked = verify_run(root, args.verify_run, mount, expected_source, expected_fstype,
                                 keeper_dirs=keeper_dirs, expected_manifest=expected_manifest)
            say(f"Verified {checked} current quarantine/keeper pairs and the complete run inventory.")
            say("This result covers one run. Use whole-folder verification for quarantine folder clearance.")
            return 0
        if args.verify_folder:
            if mount["fstype"] in SMB_TYPES and not args.acknowledge_smb_metadata:
                raise SafetyError("Review server streams and ACLs and supply --acknowledge-smb-metadata.")
            report_folder(root, verify_folder(root, mount, keeper_dirs), mount)
            return 0
        reject_enclosing_quarantine(root, mount)
        history, keepers = reviewed_history(root, mount, keeper_dirs)
        if history:
            say(f"Protecting {len(keepers):,} keeper paths referenced by {len(history):,} earlier run(s).")
        exclude_tree = qbase

        say(f"Duplicate Remover v{PROGRAM_VERSION}")
        say(f"Mode: {'APPLY (quarantine only)' if args.apply else 'DRY RUN (read-only)'}")
        say(f"Search root: {root!a}")
        say(f"Verified filesystem: {mount['fstype']!a}  Source: {mount['source']!a}")
        say(f"Mount point: {mount['target']!a}  Mount ID: {mount['id']}")
        say("Symlinks, special files and reported hard-linked files are never candidates.")
        say(f"Inode policy: {'trusted inode checks' if TRUST_INODES else 'content verification; inode numbers not trusted'}")
        if not TRUST_INODES:
            say("WARNING: this mode cannot prove source pathname identity under concurrent writes; hard-link reporting on CIFS may be incomplete.")
        if keeper_dirs:
            say(f"Protected keeper directories: {keeper_dirs!a}")
        say("Eligible duplicates must match in size, SHA-256, all main-stream bytes and all visible extended attributes.")
        say("Optimization: files with unique sizes are inventoried but never opened or read for content hashing.")
        say("\nScanning filesystem metadata and grouping files by size...")
        initial = scan_tree(root, mount, expected_source, expected_fstype, exclude_tree, hash_workers=args.hash_workers)
        say(f"Scanned regular files: {len(initial['files']):,}")
        say(f"Files fully hashed with SHA-256: {initial['hashed_files']:,}")
        say(f"Total regular-file data inventoried: {initial['total_file_bytes']:,} bytes")
        say(f"Total file data read for hashing: {initial['hash_bytes']:,} bytes")
        say(f"Data not read for hashing: {initial['total_file_bytes'] - initial['hash_bytes']:,} bytes")
        say(f"Files not fully hashed: {initial['metadata_only_files']:,}")
        say(f"Symlinks skipped: {initial['symlinks']:,}")
        say(f"Special files skipped: {initial['special']:,}")
        if keepers:
            unseen = keepers.copy()
            for record in initial["files"]:
                path = record["rel"]
                key = keeper_key(path, mount)
                if key in keepers:
                    record["historical_keeper"] = True
                    unseen.discard(key)
            if unseen:
                unexplained = {path for path in unseen
                               if not any(is_excluded_directory(part, EXCLUDED_DIRS)
                                          for part in path.split("/")[:-1])}
                if unexplained:
                    raise SafetyError(f"KEEP QUARANTINE. A historical keeper is absent from the "
                                      f"regular-file inventory: {min(unexplained, key=os.fsencode)!a}.")
                say(f"{len(unseen):,} historical keeper path(s) are outside the visible regular-file inventory. "
                    "Existing quarantine must still pass verification before any moves.")
            del unseen
        candidates = identify_duplicates(initial, keeper_dirs, compare_workers=args.compare_workers)
        initial_exclusions = initial["namespace_exclusions"] + initial["hash_exclusions"] + initial["comparison_exclusions"]
        report_exclusions("Discovery", initial_exclusions)
        say(f"Hard-linked regular files excluded from duplicate matching: {initial['hardlinked']:,}")
        say(f"Hash-matched comparisons excluded for differing extended attributes: {initial['xattr_mismatches']:,}")
        say(f"Byte-verified duplicate candidates: {len(candidates):,}")

        if candidates:
            say("\nDuplicate review (keeper is retained; candidate is quarantined):")
            for index, pair in enumerate(candidates, start=1):
                candidate, keeper = pair["candidate"], pair["keeper"]
                note = " [METADATA DIFFERS]" if metadata_differs(candidate, keeper) else ""
                say(f"  {index:>6}. KEEP {quote_path(keeper['rel'])}")
                say(f"         MOVE {quote_path(candidate['rel'])}  ({candidate['snapshot']['size']:,} bytes){note}")
        else:
            say("\nNo eligible duplicate moves were found.")
            if args.apply:
                with held(open_dir_checked(root)) as root_fd:
                    check_fd_mount(root_fd, mount["id"])
                    existing = present_at(root_fd, QUARANTINE_DIRNAME)
                if existing != (history is not None):
                    raise SafetyError("KEEP QUARANTINE. Quarantine folder presence changed after review.")
                if existing:
                    if expected_fstype in SMB_TYPES and not args.acknowledge_smb_metadata:
                        raise SafetyError("Review server streams and ACLs and supply --acknowledge-smb-metadata.")
                    say("Checking existing quarantine. Keep writers frozen through manual removal.")
                    totals = verify_folder(root, mount, keeper_dirs, expected_runs=history)
                    if keeper_read_failed(keepers, mount, initial_exclusions):
                        return 1
                    report_folder(root, totals, mount)
            return 5 if initial_exclusions else 0

        say("\nA match covers the main stream and every extended attribute enumerated by this client. Review ordinary permission, owner and timestamp differences separately.")
        if expected_fstype in SMB_TYPES:
            say("SMB can hide alternate streams, resource forks and ACLs. Verify those on the server before manual deletion.")
        say(f"Quarantine location (same mounted filesystem): {qbase!a}")
        if not args.apply:
            say("\nDRY RUN COMPLETE. No dataset entries were moved or created.")
            say("Review the proposed keeper/candidate pairs. Re-running with --apply performs a fresh scan before acting.")
            return 5 if initial_exclusions else 0

        if args.apply and expected_fstype in SMB_TYPES and not args.acknowledge_smb_metadata:
            raise SafetyError(
                "CIFS may hide server ACLs and alternate data streams. "
                "--apply requires --acknowledge-smb-metadata after a server-side review."
            )
        if not confirm_apply(root, len(candidates)):
            return 3

        # A complete second scan after the user's review catches additions,
        # removals, replacements or metadata changes before any move begins.
        say("\nRe-scanning the entire tree before the first move...")
        verify_mount(root, expected_source, expected_fstype, expected_mount_id=mount["id"], require_writable=True)
        fresh = scan_tree(
            root, mount, expected_source, expected_fstype, exclude_tree,
            progress=True, force_hash_sizes=set(initial["hash_sizes"]), hash_workers=args.hash_workers,
        )
        fresh_exclusions = fresh["namespace_exclusions"] + fresh["hash_exclusions"]
        report_exclusions("Pre-move inventory", fresh_exclusions)
        differences = inventory_differences(initial, fresh)
        if differences:
            raise SafetyError(
                "The filesystem changed after the review scan. No candidates were moved.\n  "
                + "\n  ".join(differences[:20])
            )
        say("Pre-move inventory matches the reviewed scan over checked entries.")

        directories = fresh["directories"]
        unavailable = {error.path: error for error in fresh["hash_exclusions"]}
        del fresh
        reject_enclosing_quarantine(root, mount)
        if history is None:
            with held(open_dir_checked(root)) as root_fd:
                check_fd_mount(root_fd, mount["id"])
                require_absent(root_fd, QUARANTINE_DIRNAME)
        else:
            say("Checking historical keepers and the complete existing quarantine before any new move...")
            verify_folder(root, mount, keeper_dirs, expected_runs=history)
        planned_count = len(candidates)
        run_dir, moved_rels, move_complete, manifest_digest, skipped, uncertain, last_index = perform_quarantine(
            root, qbase, mount, expected_source, expected_fstype, directories, candidates, keeper_dirs, unavailable,
        )
        run_id = os.path.basename(run_dir)
        for pair in candidates:
            if pair["candidate"]["rel"] in moved_rels:
                keepers.add(keeper_key(pair["keeper"]["rel"], mount))
        del directories, candidates
        say(f"\nQuarantine run directory: {run_dir!a}")
        say(f"Files with verified moves: {len(moved_rels):,} / {planned_count:,}")

        # Verify the remaining tree against the original inventory, excluding
        # only paths actually moved.  Quarantine itself is excluded by design.
        say("\nPerforming post-quarantine filesystem verification...")
        verification_ok = False
        post_exclusions = []
        try:
            verify_mount(root, expected_source, expected_fstype, expected_mount_id=mount["id"])
            post = scan_tree(
                root, mount, expected_source, expected_fstype, qbase,
                progress=True, force_hash_sizes=set(initial["hash_sizes"]), hash_workers=args.hash_workers,
            )
            post_exclusions = post["namespace_exclusions"] + post["hash_exclusions"]
            report_exclusions("Remaining-tree inventory", post_exclusions)
            differences = inventory_differences(initial, post, ignored_file_rels=moved_rels)
            del post
            if differences:
                say("POST-QUARANTINE VERIFICATION FAILED:")
                for difference in differences[:30]:
                    say(f"  - {difference}")
            else:
                verification_ok = True
                if initial_exclusions or fresh_exclusions or post_exclusions or skipped:
                    say("Remaining-tree inventory is partial. Checked observations are consistent.")
                else:
                    say(
                        "Remaining-tree inventory passed. Non-quarantined paths, types and sizes "
                        "are consistent; SHA-256 rechecked for the original repeated-size groups."
                    )
        except Exception as exc:
            say(f"POST-QUARANTINE VERIFICATION COULD NOT COMPLETE: {exc}")

        del initial
        totals = None
        current_verified = []
        if move_complete and verification_ok:
            try:
                settle_journal_close(mount)
                totals = verify_folder(root, mount, keeper_dirs, newest=run_id, digest=manifest_digest,
                                       expected_runs=history or {}, on_newest_verified=current_verified.append)
            except (SafetyError, OSError, ValueError) as exc:
                say(str(exc))
        if totals is None and not current_verified:
            try:
                inspect_run(root, run_id, mount, keeper_dirs, manifest_digest, payload_only=True)
            except (SafetyError, OSError, ValueError) as exc:
                say(f"Read-only recovery inspection could not complete: {str(exc)!a}")
        partial = bool(initial_exclusions or fresh_exclusions or post_exclusions or skipped)
        say(f"\n=== v{PROGRAM_VERSION} Summary ===")
        say(f"Planned duplicate candidates: {planned_count:,}")
        say(f"Moves verified during this run: {len(moved_rels):,}")
        say(f"Skipped moves: {len(skipped):,}")
        say(f"Unattempted moves: {planned_count - last_index:,}")
        say(f"Stopped before requesting rename: {int(not move_complete and uncertain is None)}")
        say(f"Unresolved move intents after a rename request: {int(uncertain is not None)}")
        if uncertain is not None:
            say(f"Unresolved candidate: {uncertain!a}")
        coverage = ("PARTIAL" if partial else "PASSED") if verification_ok else "FAILED / INCOMPLETE"
        say(f"Remaining-tree inventory: {coverage}")
        if current_verified:
            say(f"Current run final verification: PASSED ({current_verified[0]:,} payload/keeper pairs)")
        else:
            say("Current run final verification: INCOMPLETE")
        say(f"Recovery manifest: {os.path.join(run_dir, 'manifest.json')!a}")
        say(f"Operation log: {os.path.join(run_dir, 'events.jsonl')!a}")
        say("No files were permanently deleted.")

        if totals is not None:
            if keeper_read_failed(keepers, mount, initial_exclusions, unavailable.values(), post_exclusions):
                return 1
            report_folder(root, totals, mount)
            return 5 if partial else 0
        say("KEEP QUARANTINE. Inspect the manifest, operation log and both locations.")
        return 1

    except SafetyError as exc:
        return fail(str(exc), 1 if args.apply else 2)
    except KeyboardInterrupt:
        warn("Interrupted. KEEP QUARANTINE. A move may be incomplete. Inspect the run and both file locations.")
        return 130
    except Exception as exc:
        # Unexpected errors must never be interpreted as a successful operation.
        warn(f"Unexpected failure ({type(exc).__name__}): {exc}")
        warn("The operation is not considered successful. Inspect the share and any quarantine run directory before proceeding.")
        return 1
    finally:
        for fd in reversed(locks):
            os.close(fd)


if __name__ == "__main__":
    raise SystemExit(main())
PYTHON
