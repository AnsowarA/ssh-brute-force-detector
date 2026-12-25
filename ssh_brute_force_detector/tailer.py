"""
ssh_brute_force_detector/tailer.py

Follow a growing log file without re-reading lines already processed,
and notice when the file has been rotated out from under us.

State is just (inode, byte offset). On each poll: if the file's inode
changed, or its size shrank below our offset, it was rotated or
truncated, so start over from byte 0 of the (now different) file.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class LogTailer:
    """Tracks read position in one log file across rotation.

    start_at_end=True skips whatever is already in the file on the first
    read, so restarting a long-running watch doesn't re-process (and
    re-alert on) old log lines. The default, False, reads everything
    from byte 0, which is what a one-shot `--once` run wants.
    """

    path: Path
    start_at_end: bool = False
    _inode: int | None = None
    _offset: int = 0

    def read_new_lines(self) -> list[str]:
        """Return any complete lines added since the last call."""
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return []

        if self._inode is None and self.start_at_end:
            self._inode = stat.st_ino
            self._offset = stat.st_size
            return []

        if self._inode is not None and (stat.st_ino != self._inode or stat.st_size < self._offset):
            # Rotated (new inode) or truncated (shrank): the file we were
            # reading is gone. Start the new one from the beginning.
            self._offset = 0

        self._inode = stat.st_ino

        with self.path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(self._offset)
            data = handle.read()
            self._offset = handle.tell()

        if not data:
            return []

        # Keep a trailing partial line (no newline yet) for next time,
        # instead of returning a half-written line as if it were complete.
        if data.endswith("\n"):
            return data.splitlines()

        lines = data.splitlines()
        if lines:
            self._offset -= len(lines[-1].encode("utf-8"))
            lines.pop()
        return lines
