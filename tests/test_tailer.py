from ssh_brute_force_detector.tailer import LogTailer


def test_reads_only_new_lines(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("line1\nline2\n")
    tailer = LogTailer(path)

    assert tailer.read_new_lines() == ["line1", "line2"]
    assert tailer.read_new_lines() == []

    with path.open("a") as f:
        f.write("line3\n")
    assert tailer.read_new_lines() == ["line3"]


def test_holds_back_incomplete_trailing_line(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("line1\npartial")
    tailer = LogTailer(path)

    assert tailer.read_new_lines() == ["line1"]

    with path.open("a") as f:
        f.write(" rest\n")
    assert tailer.read_new_lines() == ["partial rest"]


def test_detects_rotation_and_restarts(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("old1\nold2\n")
    tailer = LogTailer(path)
    assert tailer.read_new_lines() == ["old1", "old2"]

    # Simulate logrotate: old file moved aside, a new empty one created
    # in its place (different inode on POSIX; on this filesystem a
    # fresh write_text is enough to produce a new inode).
    path.unlink()
    path.write_text("new1\n")
    assert tailer.read_new_lines() == ["new1"]


def test_missing_file_returns_no_lines(tmp_path):
    tailer = LogTailer(tmp_path / "does-not-exist.log")
    assert tailer.read_new_lines() == []


def test_start_at_end_skips_lines_already_in_the_file(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("old1\nold2\n")
    tailer = LogTailer(path, start_at_end=True)

    assert tailer.read_new_lines() == []

    with path.open("a") as f:
        f.write("new1\n")
    assert tailer.read_new_lines() == ["new1"]
