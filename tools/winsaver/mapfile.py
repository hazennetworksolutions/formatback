"""GNU ddrescue compatible mapfile (so `ddrescuelog` / ddrescueview can read it later).

Status characters:  ? non-tried   * non-trimmed   / non-scraped   - bad sector   + finished
"""
from __future__ import annotations

import os
import time

NON_TRIED, NON_TRIMMED, NON_SCRAPED, BAD, FINISHED = "?", "*", "/", "-", "+"
STATUSES = NON_TRIED + NON_TRIMMED + NON_SCRAPED + BAD + FINISHED


class Mapfile:
    """Sorted, non-overlapping, contiguous list of [pos, size, status] covering [0, size)."""

    def __init__(self, path: str, size: int):
        self.path = path
        self.size = size
        self.blocks: list[list] = [[0, size, NON_TRIED]]
        self.current_pos = 0
        self.current_status = "?"
        self.current_pass = 1
        self._last_save = 0.0

    # ------------------------------------------------------------------ io
    @classmethod
    def load(cls, path: str, size: int) -> "Mapfile":
        m = cls(path, size)
        blocks = []
        status_line_seen = False
        with open(path, encoding="ascii") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if not status_line_seen:
                    m.current_pos = int(parts[0], 0)
                    m.current_status = parts[1]
                    if len(parts) > 2:
                        m.current_pass = int(parts[2])
                    status_line_seen = True
                    continue
                pos, sz, st = int(parts[0], 0), int(parts[1], 0), parts[2]
                if st not in STATUSES:
                    raise ValueError(f"mapfile: unknown status '{st}'")
                blocks.append([pos, sz, st])
        exp = 0
        for b in blocks:
            if b[0] != exp or b[1] <= 0:
                raise ValueError(f"mapfile damaged: {b[0]:#x}, expected {exp:#x}")
            exp = b[0] + b[1]
        if exp != size:
            raise ValueError(f"mapfile size ({exp}) does not match the disk size ({size})")
        m.blocks = blocks
        return m

    def save(self, force: bool = True) -> None:
        now = time.time()
        if not force and now - self._last_save < 5:
            return
        self._last_save = now
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="ascii", newline="\n") as f:
            f.write("# Mapfile. Created by FormatBack (Windows imager), ddrescue compatible\n")
            f.write(f"# current_pos  current_status  current_pass\n")
            f.write(f"0x{self.current_pos:08X}     {self.current_status}               {self.current_pass}\n")
            f.write("#      pos        size  status\n")
            for p, s, st in self.blocks:
                f.write(f"0x{p:08X}  0x{s:08X}  {st}\n")
            f.flush()
            os.fsync(f.fileno())
        for _ in range(20):
            try:
                os.replace(tmp, self.path)
                return
            except PermissionError:      # Windows: a reader has it open for a moment
                time.sleep(0.25)
        os.replace(tmp, self.path)

    # ------------------------------------------------------------------ edits
    def set(self, pos: int, size: int, status: str) -> None:
        """Mark [pos, pos+size) with status, merging neighbours."""
        if size <= 0:
            return
        end = pos + size
        assert 0 <= pos and end <= self.size, (pos, size, self.size)
        out = []
        for p, s, st in self.blocks:
            e = p + s
            if e <= pos or p >= end:
                out.append([p, s, st])
                continue
            if p < pos:
                out.append([p, pos - p, st])
            if e > end:
                out.append([end, e - end, st])
        out.append([pos, size, status])
        out.sort(key=lambda b: b[0])
        merged: list[list] = []
        for b in out:
            if merged and merged[-1][2] == b[2] and merged[-1][0] + merged[-1][1] == b[0]:
                merged[-1][1] += b[1]
            else:
                merged.append(b)
        self.blocks = merged

    # ------------------------------------------------------------------ queries
    def regions(self, statuses: str, start: int = 0) -> list[tuple[int, int]]:
        return [(p, s) for p, s, st in self.blocks if st in statuses and p + s > start]

    def total(self, statuses: str) -> int:
        return sum(s for _, s, st in self.blocks if st in statuses)

    def summary(self) -> dict:
        return {
            "rescued": self.total(FINISHED),
            "non_tried": self.total(NON_TRIED),
            "non_trimmed": self.total(NON_TRIMMED),
            "non_scraped": self.total(NON_SCRAPED),
            "bad": self.total(BAD),
            "bad_areas": sum(1 for b in self.blocks if b[2] == BAD),
            "size": self.size,
        }

    def done(self) -> bool:
        return self.total(NON_TRIED + NON_TRIMMED + NON_SCRAPED) == 0
