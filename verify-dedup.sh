#!/usr/bin/env bash
# Ubuntu/Linux. Run with both directory trees idle.

if ! command -v python3 >/dev/null 2>&1; then
    printf 'INCOMPLETE  Python 3 is required. Keep the source.\n' >&2
    exit 2
fi

exec python3 -IB - "$@" <<'PY'
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from threading import Event
from time import monotonic

CHUNK = 1024 * 1024

# Directory names that cannot provide permanent keeper copies.
# Matching is case-insensitive and applies at every depth.
SKIP = {
    'trash',
    '.trash',
    '$recycle.bin',
    '.trashes',
    'cache',
    '.cache',
    'tmp',
    '.tmp',
    'temp',
    '.temp',
    '.rsync-partial',
    '.stversions',
}

# Known temporary storage locations.
TEMP_ROOTS = {'/run', '/dev/shm'}

for key in (
    'TMPDIR',
    'TMP',
    'TEMP',
    'XDG_CACHE_HOME',
    'XDG_RUNTIME_DIR'
):
    value = os.environ.get(key)

    if value and os.path.isabs(value):
        TEMP_ROOTS.update((
            os.path.normpath(value),
            os.path.realpath(value)
        ))


def excluded(directory):
    path = Path(directory)

    for part in path.parts:
        name = part.casefold()

        if name in SKIP or name.startswith('.trash-'):
            return True

    return any(
        under(str(path), root)
        for root in TEMP_ROOTS
    )


def fingerprint(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns
    )


def under(path, root):
    return os.path.commonpath((path, root)) == root


def mount_layout(roots):
    # st_dev cannot distinguish a bind mount on the same filesystem.
    ancestors = []

    with open('/proc/self/mountinfo', 'rb') as table:
        for line in table:
            # Only literal spaces delimit fields in Linux mountinfo.
            fields = line.split(b' ', 5)
            point = mount_path(fields[4])

            if any(
                point != root and under(point, root)
                for root in roots
            ):
                raise ValueError(
                    f'mounted entry inside an input tree: {point!r}'
                )

            # Reject a keep root backed by excluded storage,
            # including bind-mounted Trash directories.
            if under(roots[1], point):
                backing = os.path.join(
                    mount_path(fields[3]),
                    os.path.relpath(roots[1], point)
                )

                if excluded(backing):
                    raise ValueError(
                        f'keep mount points into excluded storage: '
                        f'{backing!r}'
                    )

            if any(under(root, point) for root in roots):
                ancestors.append(line)

    return sorted(ancestors)


def mount_path(raw):
    return os.fsdecode(
        re.sub(
            rb'\\([0-7]{3})',
            lambda m: bytes([int(m[1], 8)]),
            raw
        )
    )


def scan(root, source):
    files, dirs = {}, {}
    skipped = 0
    pending = [root]
    next_update = monotonic() + 5
    side = 'Quarantine' if source else 'Keep'

    while pending:
        path = pending.pop()
        before = os.lstat(path)

        if not stat.S_ISDIR(before.st_mode):
            raise ValueError(
                f'expected a directory: {path!r}'
            )

        dirs[path] = fingerprint(before)

        with os.scandir(path) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)

                if stat.S_ISDIR(info.st_mode):

                    # Always inspect the complete quarantine.
                    # Exclude disposable directories only from keep.
                    if source or not excluded(entry.path):
                        pending.append(entry.path)
                    else:
                        skipped += 1

                elif stat.S_ISREG(info.st_mode):
                    files[entry.path] = fingerprint(info)

                elif source:
                    raise ValueError(
                        f'source contains a symlink or special file: '
                        f'{entry.path!r}'
                    )

                if monotonic() >= next_update:
                    print(
                        f'  {side}: {len(files):,} files, '
                        f'{len(dirs):,} directories scanned',
                        flush=True
                    )
                    next_update = monotonic() + 5

        if fingerprint(os.lstat(path)) != dirs[path]:
            raise ValueError(
                f'directory changed while scanning: {path!r}'
            )

    if skipped:
        print(
            f'  Skipped {skipped:,} excluded keep subtrees.',
            flush=True
        )

    return files, dirs


@contextmanager
def checked_open(path, expected):
    # Prevent following a replaced symlink or blocking on a FIFO.
    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, 'rb') as handle:
        if fingerprint(os.fstat(fd)) != expected:
            raise ValueError(
                f'file changed before reading: {path!r}'
            )

        yield handle

        if (
            fingerprint(os.fstat(fd)) != expected
            or fingerprint(os.lstat(path)) != expected
        ):
            raise ValueError(
                f'file changed while reading: {path!r}'
            )


def write_record(handle, **record):
    handle.write(
        json.dumps(record, ensure_ascii=True) + '\n'
    )


def inventory(files, report, side, stop):
    index = defaultdict(list)
    total = len(files)
    bytes_read = 0
    next_update = monotonic() + 5

    with report.open('x', encoding='utf-8') as log:
        for completed, (path, fp) in enumerate(
            sorted(files.items())
        ):
            digest = hashlib.sha256()

            with checked_open(path, fp) as handle:
                while True:
                    if stop.is_set():
                        raise InterruptedError(
                            'hashing cancelled'
                        )

                    block = handle.read(CHUNK)
                    bytes_read += len(block)

                    now = monotonic()

                    if now >= next_update:
                        print(
                            f'  {side}: {completed:,}/{total:,} '
                            f'files hashed, '
                            f'{bytes_read / (1024 * 1024):,.1f} '
                            f'MiB read',
                            flush=True
                        )
                        next_update = now + 5

                    if not block:
                        break

                    digest.update(block)

            sha256 = digest.hexdigest()

            write_record(
                log,
                path=path,
                size=fp[3],
                sha256=sha256
            )

            index[fp[3], sha256].append(path)

    print(
        f'  {side}: {total:,}/{total:,} files hashed',
        flush=True
    )

    return index


def identical(a, a_fp, b, b_fp, progress):
    with checked_open(a, a_fp) as left, \
            checked_open(b, b_fp) as right:

        while True:
            a_block = left.read(CHUNK)
            b_block = right.read(CHUNK)

            progress(len(a_block))

            if a_block != b_block:
                return False

            if not a_block:
                if (
                    left.tell() != a_fp[3]
                    or right.tell() != b_fp[3]
                ):
                    raise OSError(
                        f'unexpected read length comparing '
                        f'{a!r} and {b!r}'
                    )

                return True


def unique_fields(pairs):
    # Reject ambiguous JSON records containing duplicate keys.
    record = {}

    for key, value in pairs:
        if key in record:
            raise ValueError(
                f'duplicate field {key!r}'
            )

        record[key] = value

    return record


def check_manifests(files, supplied, target):
    # Check explicitly supplied manifests and recognizable
    # historical manifests found inside the quarantine.
    paths = {
        str(Path.cwd() / name)
        for name in supplied
    }

    for path in files:
        name = os.path.basename(path).casefold()

        if name == 'verified.jsonl' or re.fullmatch(
            r'\.?(quarantine[-_])?manifest([-_.].+)?\.jsonl',
            name
        ):
            paths.add(path)

    snapshots = {}

    for path in sorted(paths):
        info = os.lstat(path)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError(
                f'expected a regular manifest file: {path!r}'
            )

        snapshots[path] = fingerprint(info)

        print(
            f'Checking keeper manifest: {path!r}',
            flush=True
        )

        count = 0

        with checked_open(path, snapshots[path]) as handle:
            for number, line in enumerate(handle, 1):
                if not line.strip():
                    continue

                where = f'{path!r}, line {number}'

                try:
                    record = json.loads(
                        line,
                        object_pairs_hook=unique_fields
                    )

                except ValueError as exc:
                    raise ValueError(
                        f'invalid manifest at {where}: {exc}'
                    ) from exc

                keys = (
                    'target',
                    'keeper',
                    'keeper_path',
                    'keep',
                    'keep_path'
                )

                if (
                    not isinstance(record, dict)
                    or not any(k in record for k in keys)
                ):
                    raise ValueError(
                        f'unrecognized keeper record at {where}'
                    )

                for key in keys:
                    if key not in record:
                        continue

                    keeper = record[key]

                    if (
                        not isinstance(keeper, str)
                        or not keeper.strip()
                        or '\0' in keeper
                    ):
                        raise ValueError(
                            f'invalid keeper path at {where}'
                        )

                    # Relative manifest paths are interpreted
                    # relative to the current keep directory.
                    raw = Path(target) / keeper

                    # Check both the original and resolved paths.
                    if (
                        excluded(raw.parent)
                        or excluded(raw.resolve().parent)
                    ):
                        raise ValueError(
                            f'excluded keeper {keeper!r} '
                            f'at {where}'
                        )

                count += 1

        if not count:
            raise ValueError(
                f'empty keeper manifest: {path!r}'
            )

    print(
        f'Keeper manifests checked: {len(snapshots):,}',
        flush=True
    )

    return snapshots


def verify(args):
    input_names = (args.source, args.target)

    if not all(input_names) or not args.report_parent:
        raise ValueError(
            'quarantine, keep and report paths must be nonempty'
        )

    roots = tuple(
        str(Path(name).resolve(strict=True))
        for name in input_names
    )

    source, target = roots

    print(f'Quarantine: {source!r}', flush=True)
    print(f'Keep:       {target!r}', flush=True)

    # Reject keep roots that are themselves inside
    # disposable directories.
    if excluded(target) or excluded(Path.cwd() / args.target):
        raise ValueError(
            'keep directory is in an excluded location'
        )

    parent = Path(args.report_parent).resolve(strict=True)

    if under(source, target) or under(target, source):
        raise ValueError(
            'source and target must be separate, '
            'non-overlapping directories'
        )

    if any(under(parent, root) for root in roots):
        raise ValueError(
            'report parent must be outside both input trees'
        )

    mounts = mount_layout(roots)

    print('Scanning both directory trees...', flush=True)

    # Scan every quarantine entry.
    sf, sd = scan(source, source=True)

    if not sf:
        raise ValueError(
            'no regular files in quarantine. '
            'Check the path and mount'
        )

    # Historical manifests can block clearance.
    # They never substitute for live content verification.
    manifests = check_manifests(
        sf,
        getattr(args, 'manifest', ()),
        target
    )

    # Scan eligible keep directories.
    tf, td = scan(target, source=False)

    # Reject shared directory identities.
    sd_ids = {fp[:2] for fp in sd.values()}
    td_ids = {fp[:2] for fp in td.values()}

    if sd_ids & td_ids:
        raise ValueError(
            'source and target share a directory '
            'via different paths'
        )

    input_dir_ids = sd_ids | td_ids

    for path in (parent, *parent.parents):
        if fingerprint(path.stat())[:2] in input_dir_ids:
            raise ValueError(
                'report parent aliases a directory '
                'inside an input tree'
            )

    # Create reports outside both input trees.
    report = Path(
        tempfile.mkdtemp(
            prefix='dedup-verification-',
            dir=parent
        )
    )

    print(f'Reports in {str(report)!r}', flush=True)

    print(
        f'Hashing in parallel: {len(sf):,} source and '
        f'{len(tf):,} target files...',
        flush=True
    )

    # One hashing worker per directory tree.
    stop = Event()

    with ThreadPoolExecutor(max_workers=2) as workers:
        try:
            source_job = workers.submit(
                inventory,
                sf,
                report / 'source-inventory.jsonl',
                'Source',
                stop
            )

            target_job = workers.submit(
                inventory,
                tf,
                report / 'target-inventory.jsonl',
                'Target',
                stop
            )

            for job in as_completed((source_job, target_job)):
                job.result()

        finally:
            stop.set()

    source_index = source_job.result()
    target_index = target_job.result()

    # Every match requires a full byte-for-byte comparison.
    print(
        'Comparing matching candidates byte for byte...',
        flush=True
    )

    missing = []
    checked = 0
    compared = 0
    next_update = monotonic() + 5

    def progress(amount):
        nonlocal compared, next_update

        compared += amount

        if monotonic() >= next_update:
            print(
                f'  Checked {checked:,}/{len(sf):,} source files, '
                f'{compared / (1024 * 1024):,.1f} MiB compared',
                flush=True
            )
            next_update = monotonic() + 5

    with (report / 'verified.jsonl').open('x', encoding='utf-8') as verified, \
            (report / 'missing.jsonl').open('x', encoding='utf-8') as absent:

        for (size, digest), paths in source_index.items():
            for path in paths:
                record = dict(
                    source=path,
                    size=size,
                    sha256=digest
                )

                for candidate in target_index.get(
                    (size, digest), ()
                ):
                    if identical(
                        path,
                        sf[path],
                        candidate,
                        tf[candidate],
                        progress
                    ):
                        write_record(
                            verified,
                            **record,
                            target=candidate
                        )
                        break

                else:
                    write_record(absent, **record)
                    missing.append(path)

                checked += 1
                progress(0)

    if checked != len(sf):
        raise ValueError(
            'source file count mismatch'
        )

    print(
        'Checking for changes during verification...',
        flush=True
    )

    if mount_layout(roots) != mounts:
        raise ValueError(
            'an input mount changed during verification'
        )

    # Rescan both trees using the same exclusion policy.
    for root, is_source, old_files, old_dirs in (
        (source, True, sf, sd),
        (target, False, tf, td)
    ):
        new_files, new_dirs = scan(
            root,
            source=is_source
        )

        for before, after in (
            (old_files, new_files),
            (old_dirs, new_dirs)
        ):
            if before != after:
                changed = min(
                    path
                    for path in before.keys() | after.keys()
                    if before.get(path) != after.get(path)
                )

                raise ValueError(
                    f'entry changed during verification: '
                    f'{changed!r}'
                )

    # Catch late directory changes and modified manifests.
    for entries in (manifests, td, sd):
        for path, expected in entries.items():
            if fingerprint(os.lstat(path)) != expected:
                raise ValueError(
                    f'manifest or directory changed '
                    f'during verification: {path!r}'
                )

    # Confirm original paths and mount layout.
    if (
        mount_layout(roots) != mounts
        or tuple(
            str(Path(name).resolve(strict=True))
            for name in input_names
        ) != roots
    ):
        raise ValueError(
            'an input directory or its mount changed '
            'during verification'
        )

    # Print every unmatched quarantine file.
    for path in sorted(missing):
        print(f'NO MATCH  {ascii(path)}')

    if missing:
        print(
            f'FAIL  {len(missing):,} source file(s) have '
            f'no eligible byte-identical target copy.'
        )
        return 1

    print(
        f'PASS  All {len(sf):,} regular source file(s) '
        f'have eligible byte-identical target copies.'
    )
    return 0


parser = argparse.ArgumentParser(
    prog='verify-dedup.sh',
    description='Verify regular file contents in a dedup quarantine.'
)

parser.add_argument(
    'source',
    help='quarantine directory'
)

parser.add_argument(
    'target',
    help='directory that will be kept'
)

parser.add_argument(
    '--report-parent',
    default='/tmp',
    help='existing directory outside both trees for reports (default /tmp)'
)

parser.add_argument(
    '--manifest',
    action='append',
    default=[],
    metavar='FILE',
    help='additional older keeper JSONL file (repeatable)'
)

parser.add_argument(
    '--exclude-dir',
    action='append',
    default=[],
    metavar='NAME',
    help='additional directory name to exclude at any depth (repeatable)'
)

try:
    args = parser.parse_args()

    for name in args.exclude_dir:
        if not name or '/' in name or name in ('.', '..'):
            parser.error(
                '--exclude-dir requires one directory name'
            )

        SKIP.add(name.casefold())

    sys.exit(verify(args))

except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exc:
    detail = str(exc) or 'interrupted'

    print(
        f'INCOMPLETE  {detail}. '
        f'Keep the source. Reports may be partial.',
        file=sys.stderr
    )

    sys.exit(2)
PY
