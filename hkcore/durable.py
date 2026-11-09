"""Writes that survive a hard reset. On XFS (and any filesystem without ext4's auto_da_alloc) write-temp-then-rename
is not enough: after a crash the renamed file or folder can come back empty, because the rename reached the disk
before the data did. The data is fsynced first, then the rename, then the folder that holds the new name."""
import os
import sys


def sync(path, tree=True):
    """fsync `path`: a file, or a folder and, with `tree`, every file and folder under it (a symlink is only its
    folder entry, which its folder's fsync covers). Whatever `path` is, its data and its names are on disk after."""
    if tree and os.path.isdir(path) and not os.path.islink(path):
        for base, dirs, names in os.walk(path):
            for name in names:
                _sync_one(os.path.join(base, name))
            _sync_one(base)
    else:
        _sync_one(path)


def rename(src, dst, flush=True):
    """os.rename, durably: `src` (a file or a whole folder) is fsynced first, unless `flush` is False because it
    is already on disk (a folder moved aside), then the folders holding the old and the new name are fsynced.
    An exception means the rename didn't happen. Once os.rename has returned it did, so a folder fsync that fails
    after it is a stderr line, not an exception: a caller that read one as "not renamed" would undo a rename that took
    effect (an approve answered EEXIST with the new version live). A failing disk shows in every other write."""
    if flush:
        sync(src)
    os.rename(src, dst)
    folders = [os.path.dirname(os.path.abspath(dst))]
    if os.path.dirname(os.path.abspath(src)) != folders[0]:
        folders.append(os.path.dirname(os.path.abspath(src)))
    for folder in folders:
        try:
            sync(folder, tree=False)
        except OSError as e:
            sys.stderr.write("housekeepd: renamed %s to %s, but fsync of %s failed: %s\n"
                             % (src, dst, folder, e.strerror or e))


def _sync_one(path):
    if os.path.islink(path):
        return
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
