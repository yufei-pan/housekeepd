"""hkcore.durable and the write-then-rename sites that use it: data fsynced, then the rename, then the folder that
holds the new name. A crash can't be staged here, so the tests check the order of the calls."""
import importlib.machinery
import importlib.util
import os

from hk_testlib import HK, record_syncs, tree_paths
from hkcore import durable


def test_a_renamed_folder_is_synced_whole_before_the_rename_and_its_parent_after(tmp_path, monkeypatch):
    src = tmp_path / "a" / "new"
    (src / "lib").mkdir(parents=True)
    (src / "run").write_text("x")
    (src / "lib" / "h").write_text("y")
    (tmp_path / "b").mkdir()
    (src / "link").symlink_to("run")    # a symlink has no data to sync, and must not be followed
    wanted = [p for p in tree_paths(src) if not p.endswith("/link")]
    events = record_syncs(monkeypatch)
    durable.rename(src, tmp_path / "b" / "live")
    at = events.index(("rename", str(src), str(tmp_path / "b" / "live")))
    assert sorted(e[1] for e in events[:at]) == sorted(wanted)
    assert events[at + 1:] == [("fsync", str(tmp_path / "b")), ("fsync", str(tmp_path / "a"))]


def test_a_rename_in_one_folder_syncs_that_folder_once(tmp_path, monkeypatch):
    (tmp_path / "f.new").write_text("x")
    events = record_syncs(monkeypatch)
    durable.rename(tmp_path / "f.new", tmp_path / "f")
    assert events == [("fsync", str(tmp_path / "f.new")), ("rename", str(tmp_path / "f.new"), str(tmp_path / "f")),
                      ("fsync", str(tmp_path))]


def test_flush_false_syncs_only_the_folder_after(tmp_path, monkeypatch):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_text("x")
    events = record_syncs(monkeypatch)
    durable.rename(tmp_path / "d", tmp_path / "e", flush=False)
    assert events == [("rename", str(tmp_path / "d"), str(tmp_path / "e")), ("fsync", str(tmp_path))]


def test_sync_without_tree_is_the_folder_alone(tmp_path, monkeypatch):
    (tmp_path / "f").write_text("x")
    events = record_syncs(monkeypatch)
    durable.sync(tmp_path, tree=False)
    assert events == [("fsync", str(tmp_path))]


def test_the_cli_token_replaces_the_old_one_whole_and_is_not_synced(tmp_path, monkeypatch):
    """/run is tmpfs and the token is written fresh at every start, so no restart relies on it: no fsync (N43). It
    still replaces the old token by a rename, so a running hk never reads an empty file."""
    loader = importlib.machinery.SourceFileLoader("housekeepd_bin", str(HK / "bin" / "housekeepd"))
    spec = importlib.util.spec_from_loader("housekeepd_bin", loader)
    daemon = importlib.util.module_from_spec(spec)
    loader.exec_module(daemon)
    path = tmp_path / "run" / "cli.token"
    daemon.write_token(path)
    events = record_syncs(monkeypatch)
    daemon.write_token(path)
    tmp = str(tmp_path / "run" / "cli.token.new")
    assert events == [("rename", tmp, str(path))]
    assert oct(path.stat().st_mode & 0o777) == "0o600" and len(path.read_text()) == 43


def test_a_folder_fsync_that_fails_after_the_rename_is_a_line_not_an_exception(tmp_path, monkeypatch, capsys):
    """Once os.rename has returned, the rename took effect: a caller that read an exception as "not renamed" would undo
    it (N42). A folder fsync that fails after it is logged, and rename returns."""
    import errno
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "f.new").write_text("x")
    (tmp_path / "b").mkdir()
    real = os.fsync

    def fsync(fd):
        if os.path.isdir("/proc/self/fd/%d" % fd):
            raise OSError(errno.EIO, "Input/output error")
        return real(fd)
    monkeypatch.setattr(os, "fsync", fsync)
    durable.rename(tmp_path / "a" / "f.new", tmp_path / "b" / "f")
    assert (tmp_path / "b" / "f").read_text() == "x" and not (tmp_path / "a" / "f.new").exists()
    err = capsys.readouterr().err.splitlines()
    assert len(err) == 2 and all("Input/output error" in line for line in err), err    # both folders, each once
    (tmp_path / "c.new").write_text("y")
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "Input/output error")))
    try:    # before the rename, a failure is still the exception: nothing was renamed
        durable.rename(tmp_path / "c.new", tmp_path / "c")
    except OSError:
        pass
    else:
        raise AssertionError("a failed fsync of the source must stop the rename")
    assert (tmp_path / "c.new").exists() and not (tmp_path / "c").exists()

