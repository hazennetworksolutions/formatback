# ntfsrecon: design

A tool that rebuilds the OLD NTFS file system tree (names, folders, timestamps, contents) of a quick-formatted disk from a raw image.
It is pure Python 3.11+ and uses only the standard library. The engine runs on Windows, Linux and macOS; the app around it (`winsaver`) is Windows only.
**It only reads the image.** All output goes to a separate directory.

## Pipeline

```
scan     image -> case.sqlite   one sequential pass: FILE records, INDX blocks, NTFS boot sectors, MBR/GPT
analyze  case.sqlite            partitions, current (new) volume, generations, old-volume geometry (volume start + cluster size)
tree     case.sqlite            tree + statistics; lost parent dirs named from INDX entries
extract  case.sqlite -> OUT/    writes files + manifest.csv (all timestamps, hashes, overwrite status)
```

## Key ideas

1. **Records are found by scanning, not by following the boot sector.** Every 512-byte-aligned `FILE` signature with a valid header and fixup is stored with its byte offset. Record number comes from header 0x2C (NTFS 3.1).
2. **MFT fragments.** Consecutive records share `key = offset - recno*record_size`. Each key is one physical MFT fragment.
3. **Generations.** The current (new) volume is found from the partition table and its boot sector. The table is read with 512- and 4096-byte logical sectors; the reading whose partitions start with NTFS boot sectors wins (USB bridges with 4K emulation).
   A record is NEW only if it sits exactly where the new `$MFT` (runlist merged across its `$ATTRIBUTE_LIST` extensions) keeps its record number, inside the initialized size, or in the first 4 slots of the new `$MFTMirr`. Old records in the allocated-but-uninitialized tail of the new `$MFT`, or at a position that does not match their record number, stay OLD.
   Everything else is OLD; there may be several old volumes, grouped by fragment and geometry.
4. **Old volume geometry** (volume start byte offset `S` and cluster size `C`) is found by voting over equations of the form `byte_offset = S + LCN*C`:
   - old `$MFT` record 0's `$DATA` runlist vs. the observed fragment offsets (when record 0 survives);
   - a directory's `$INDEX_ALLOCATION` runlist vs. INDX blocks found on disk whose entries point back to that directory (via the parent reference in each entry's `$FILE_NAME`) and whose header VCN matches;
   - INDX blocks lying in space the new system wrote (now or earlier) do not vote.
   - Fragments without evidence are attached to the nearest preceding old volume (`range`, or `sole` when there is one old volume). Their records get the note `geometry_unconfirmed`.
   - When two fragments hold the same record number, the one with better evidence wins (`mft0`/`boot+mft0` < `boot` < `indx` < `indx-weak` < `range`/`sole`), then the larger one. Losers are listed in `VOLn_*.duplicates.csv`.
   - Without a surviving old boot sector, the old volume runs to the end of the image. It is never bounded by the NEW partition table.
5. **Overwrite status.** Two range sets are built from the new volume:
   - `allocated_ranges.json`: the new `$Bitmap` + new `$MFT` extents + boot sectors (clusters in use now). Overlap -> `PARTIAL` / `OVERWRITTEN`.
   - `suspect_ranges.json`: every cluster any new-generation record ever pointed to (in use or deleted, base or extension, `$LogFile`, `$UsnJrnl`), minus the allocated set. Windows setup writes and deletes gigabytes; an old file there is `SUSPECT` (note `new_deleted`).
   - If the new `$MFT` or `$Bitmap` cannot be read (or an NTFS partition has no readable boot sector), `analysis.json` says `overwrite_map: unverified`, a loud warning is printed and old non-resident files get `UNVERIFIED` unless an overlap already proves damage.
   - Known file types are checked by magic bytes (jpg, png, gif, pdf, zip/docx/xlsx/pptx, doc/xls/ppt, mp3, mp4/mov/m4a/3gp, avi, rar, 7z). A mismatch is `BAD_SIGNATURE`. Empty and tiny (<16 B) files are exempt.
6. **Tree.** A child links to its parent `(recno, seq)` from `$FILE_NAME`. The parent must be a directory and the sequence must match (a deleted parent may be one ahead: Windows bumps the sequence on delete), or the parent is treated as missing.
   - Missing parents become placeholder dirs keyed by `(recno, seq)`: two lost directories that used the same record number never merge.
   - Placeholders are named from INDX entries with exactly that `(recno, seq)`. Blocks in new-system space are ignored. Live entries beat slack entries, long names beat DOS names, then the name seen in most blocks wins. The same is done recursively for their own parents.
   - All `$FILE_NAME`s of the base record and of its listed extension records are merged before the name is chosen. Other hard links go to the manifest column `links`.
   - Unreachable nodes go to `$ORPHANS/`.
   - Records whose in-use flag is clear (deleted before the format) go to `$DELETED/`, only if `--include-deleted` is given.
7. **Data.**
   - resident data
   - non-resident runlists, merged across exactly the extension records the base record's `$ATTRIBUTE_LIST` names (record number AND sequence), sorted by starting VCN. Without an attribute list, extension records are stale leftovers and are ignored. If the list itself is unreadable, a heuristic is used and the file is `SUSPECT` (`attrlist_unreadable`).
   - records whose update sequence (fixup) check fails are used but flagged `SUSPECT` (`fixup_failed`)
   - sanity checks before writing: allocated clusters > volume size, size > 16 TiB, size > volume size for a non-sparse file, or a compression unit other than 16 clusters -> nothing is written, `INCOMPLETE`. Runs beyond the image are written as holes (`runs_out_of_range`).
   - LZNT1 chunks must carry the signature bits `0b011` (MS-XCA 2.5); a bad chunk gives `lznt1_error` -> `PARTIAL`
   - WOF / dedup reparse points (`reparse_wof`, `reparse_dedup`): the real data is elsewhere -> `INCOMPLETE`
   - sparse runs become holes
   - data past the initialized size is zero-filled
   - LZNT1-compressed streams
   - EFS-encrypted streams are copied raw and flagged
   - ADS are listed in the manifest
8. **Names.** Prefer the Win32 or POSIX name over the DOS 8.3 name. Make names safe for ext4: a 255-**byte** limit (Turkish characters take 2 bytes in UTF-8), no `/` and no NUL. Unpaired UTF-16 surrogates become `%uDCxx`; the original name is kept as UTF-16LE hex in the manifest column `orig_name`. Duplicates get a `~N` suffix. Every rename is recorded in the manifest.
   - Paths longer than 3800 bytes go to `$LONGPATH/<recno>_<name>`; the real path is in `orig_path`.
9. **Timestamps.** `mtime` and `atime` are applied from `$STANDARD_INFORMATION`, only when plausible (1980-2040). A missing atime borrows mtime; with no plausible time nothing is set (never 1970). All 8 timestamps (SI and FN: created, modified, MFT-modified, accessed) go into the manifest and a bodyfile.
10. **Robustness.** Every node is processed in its own `try`: an exception gives an `ERROR` row and the run continues. `extract --resume` skips rows already in the manifest and appends. `--only` matches whole path components.

## Status vocabulary (manifest column `status`)

| Status | Meaning |
|---|---|
| `OK` | Data read in full; no overlap with anything the new system wrote; type signature fine. |
| `SUSPECT` | Content may be wrong: clusters written then freed by the new system (`new_deleted`), torn record (`fixup_failed`) or unreadable attribute list. |
| `PARTIAL` | Some data clusters are in use by the new file system, or an LZNT1 unit is corrupt. |
| `OVERWRITTEN` | (Almost) every data cluster is in use by the new file system. |
| `ZEROED` | Every byte read from the image for this file is zero: the area was wiped (TRIM on SSD/thin storage, full format, wipe). Partly zero (whole zero clusters) gives `SUSPECT` with note `zero_clusters:N/M`. |
| `INCOMPLETE` | Metadata is missing or impossible: lost extent/extension record, runs outside the image, bogus size, WOF/dedup. |
| `BAD_SIGNATURE` | Known file type whose first bytes do not match its format. |
| `ENCRYPTED` | EFS stream copied raw (ciphertext). |
| `UNVERIFIED` | The new system's allocation map could not be read; overwrite not checked. |
| `ERROR` | Exception while writing this entry (see `notes`). |
| `DIR` / `PLACEHOLDER` | Directory from its own record / lost directory re-created (named from INDX, or `$DIR_<recno>`). |
| `NO_DATA_ATTR` | File record without an unnamed `$DATA` attribute. |

Precedence when several apply: `ERROR` > `OVERWRITTEN`/`PARTIAL` > `ZEROED` > `INCOMPLETE` > `BAD_SIGNATURE` > `SUSPECT` > `UNVERIFIED` > `ENCRYPTED` > `OK`.
Informational notes (no status change): `geometry_unconfirmed`, `long_path`, `name_escaped`, `reparse:0x...`, `efs_encrypted_raw`, `time_out_of_range`, `utime_failed`.

## Layout

```
tools/
  ntfsrecon/        package (python3 -m ntfsrecon ...)
    ntfs.py         record/attribute/runlist/INDX/boot parsing (pure functions on bytes)
    lznt1.py        decompressor
    scan.py         sequential scanner -> sqlite
    analyze.py      partitions, generations, geometry voting, new-volume bitmap
    tree.py         tree building
    extract.py      writing files + manifest
    __main__.py     CLI
  tests/
    build_synthetic.py   independent NTFS image builder + ground truth JSON
    test_*.py            unittest
```

## Ground-truth JSON (written by `tests/build_synthetic.py`)

```json
{
  "scenario": "quickformat_same_offset",
  "image_size": 0,
  "volumes": [{"role": "old|new", "start": 0, "cluster_size": 4096, "record_size": 1024, "mft_lcn": 0}],
  "files": [
    {"path": "Belgeler/rapor.docx", "is_dir": false, "recno": 300, "size": 12345, "sha256": "...",
     "si_mtime": "2013-05-01T10:00:00Z", "si_atime": "...", "si_ctime": "...",
     "layout": "resident|contiguous|fragmented|sparse|attrlist",
     "expect": "recovered|recovered_orphan|record_lost|overwritten|partial"}
  ]
}
```

## Updating without anybody at the PC (`/api/restart`, v1.34)

The app runs elevated; starting it again from a normal shell needs a UAC click. `POST /api/restart` (refused while a
step runs or a question is open, and in demo mode) makes the running server start `windows/formatback_server.pyw`
as its own child, which inherits administrator rights, with `FORMATBACK_PORT`/`FORMATBACK_TOKEN`/`FORMATBACK_STATE_DIR`,
and exits 0.5 s later. The successor waits for the port, keeps the same token (an open window keeps working) and
writes `app.json` with its own pid. So an update is: copy files → `/api/restart`. Files under `ntfsrecon/` need not
even that (every recovery run is a new process).

## Secure erase before selling (`winsaver/eraser.py`, v1.34)

Background: NIST SP 800-88 Rev. 2 (2025) and IEEE 2883-2022. v1 runs inside a normal Windows 11 session, so it can only
overwrite: Windows blocks ATA Security Erase / SANITIZE outside WinPE, and NVMe Sanitize (`IOCTL_STORAGE_REINITIALIZE_MEDIA`)
is left for a later version that is first tried on a junk NVMe.

- **Method.** One pass of zeros over every addressable sector (4 MiB, `FILE_FLAG_NO_BUFFERING|WRITE_THROUGH`), then the
  whole disk is read back and every byte must be zero (NIST SP 800-88 Rev. 2: more passes add nothing; NCSC asks for
  the full read-back). Before writing, 1024 sectors spread over the disk are hashed (not stored) so the report can say
  how many held data. Progress is saved every 3 s in `windows/state/erase/<serial>_<size>.json`; the same step resumes.
- **Statuses** (`CLEARED` only when every sector was written and read back as zero): `PARTIAL` unwritable, non-zero or
  unreadable sectors (do not sell, destroy); `FAILED` more than 1 % non-zero (the disk ignored the writes);
  `INCOMPLETE` stopped. A sector that cannot be written stops the run and asks CONTINUE; over 20 000 such sectors stops
  it for good ("the disk is dying").
- **Level in the report.** HDD: "Clear (NIST SP 800-88 Rev. 2)". SSD/NVMe: "Clear (partial for flash)": the spare area
  is out of reach of writes. USB sticks and cards: "best possible for this media". Every report lists what no
  overwrite reaches: retired sectors, a hidden HPA/DCO (Windows cannot check it), flash spare areas.
- **Guardrails.** Only `eraser.py` opens a disk for writing. Offered disks must be offline (protection on), not the
  system disk (IsBoot/IsSystem/C:, plus the disks that hold `%SystemRoot%`, the program, `windows/state` and the target
  folder), not the target or a pool member, and not a source whose image is unfinished. Since v1.38 one of "your"
  disks (recorded when protection was turned on, or given back) is offered too, marked as yours with its letters and
  how much is on it; only after its word is it switched off (`windisk.switch_off_checked`: serial + size checked in the
  same script, never IsBoot/IsSystem), removed from "your" disks, and then handled like any other disk to erase. An
  erased disk can be picked as the target afterwards.
  The typed word is `ERASE-` + the last 4 letters/digits of THAT disk's serial (no serial: refused). Right before the
  first write the disk is found again by serial+size and every check runs again. The read-only attribute is cleared
  only for the run and set back afterwards (the disk stays offline the whole time). An agent never types this word.
- **Report** (`erase_report.py`): `ERASE_REPORTS/ERASE_<serial>_<time>.html` + `.json` (+ `_listing.html` with the serial
  masked, for a sales listing) in the target folder, else in `windows/state`. Fields follow NIST SP 800-88 Rev. 2 §4.6.
  It is called a report, not a certificate. Before the first write a snapshot of the disk (model, bus, sectors) and
  its health is saved next to the state (`<serial>_<size>.meta.json`), so the report can be written again at any time
  from the window's list of erases (`erasereport`); erases from before v1.37 have no snapshot and say so in the report. A disk erased again keeps its
  earlier erase: the finished state is renamed with its finish time (`<serial>_<size>_<time>.json`) before the new run,
  and each list row is matched to the report written when it finished (report names carry seconds since v1.41).
- **Test on the real Windows write path** (`erasetest`, "More tools"): FormatBack writes a 64 MiB fixed VHD itself
  (random data + the footer from the VHD spec), attaches it with `Mount-DiskImage`, erases it with the same code as a
  real disk, detaches it and checks that the VHD file's data is all zeros and its footer unchanged. No ERASE word: the
  disk is a fresh file of our own (bus "File Backed Virtual", exact size checked).

## NVMe Sanitize (`winsaver/nvme.py`, v1.37, experimental)

Overwriting cannot reach an SSD's spare area; only the drive's own Sanitize command does (NIST SP 800-88 Rev. 2:
Purge). For an NVMe disk the erase step asks the drive through `IOCTL_STORAGE_QUERY_PROPERTY` (protocol-specific
Identify Controller) which Sanitize actions it supports (SANICAP), and offers Crypto Erase (or Block Erase) next to
overwriting. Sanitize is sent with `IOCTL_STORAGE_REINITIALIZE_MEDIA`, which returns when the drive is done; it cannot
be stopped. Since v1.40 the check does not depend on what the disk held: right after the typed word, 1024 sample
sectors get a mark unique to this run (read back before Sanitize is sent; a mark that does not stick stops the run),
and afterwards every mark must be gone and every sample readable. The drive's Sanitize Status log (81h) is read when
Windows passes it through; while it says "in progress" FormatBack waits, and a failed status makes the result
`FAILED`. The result is `PURGED` only when no mark survived, none is unreadable and the log (if available) says
completed. The first real run (v1.39, an NVMe SSD, Block Erase, a few seconds) had only a couple of the 1024 samples with data before,
which is why the marks were added. For NVMe disks whose health Windows does not report, the SMART / Health log (02h)
is read directly (power-on hours, media errors, wear, spare, critical warning). Same guardrails and typed word as overwriting;
the confirmation says it is experimental. The structures are tested byte by byte (`tests/test_nvme.py`) and the flow
in the demo; it has not yet run on a real drive, so the first real run belongs on a drive nobody needs.

## Selection and confirmation (v1.39)

Every step that changes a disk has two kinds of screens. A selection screen (tagged "Selection · no changes yet")
only picks; the confirmation screen (tagged "Confirmation · makes changes") shows a review table of the facts to
check (disk, serial, size, letters, data on it, method, result) and asks for the typed word; its button names the
action. Words: TARGET, SPLIT, ERASE-xxxx, RELEASE (new in v1.39 for giving a disk back), plus the existing ones.
The NVMe method question has no default. The target step shows what the target is made of and a Split button; the
erase and release questions say when a disk is missing because it is part of the target. Splitting records the
returned disks as the person's own again, so protection leaves them online.

## Closing the window quits (v1.35)

Before v1.35 a closed window left the elevated server running for 15 minutes after the last request of any kind, and
an agent polling the API kept it alive for good: protection kept switching off disks the person had just formatted.
Now the window says goodbye on `pagehide` (`POST /api/bye`, keepalive) and marks its own requests with
`X-DS-Window`. The server quits 5 s after a goodbye unless a window request came after it (a reload), and after 5
minutes without any window request (a hidden window still asks about once a minute). A running step or an open
question keeps it alive; it quits when the step ends. A server that never saw a window keeps the old 15-minute rule.
Rules: `app.should_quit`.

## Giving a disk back to Windows (`release`, v1.35)

Protection switches every unknown disk off, and SAN policy `OfflineAll` keeps it off, so an erased disk could not be
used on this PC without admin PowerShell. `cmd_release` offers only disks whose data is either gone (a finished
erase in `windows/state/erase/`) or safe in a finished image; never the system disk, the target, the disks holding the
program, or a disk with an unfinished or no image. The person picks the drive letter (first free one preselected) and,
for an erased disk, the name. `windisk.give_back` checks serial + size again inside its PowerShell script, switches
the disk online and writable, and formats it (GPT, one NTFS partition) only when it has no partition table at all;
otherwise it only gives its data partitions letters. The disk key goes to `released` in the state: `ours()` is true,
so protection leaves it alone, and the disk watcher switches it on again when it is plugged back in. Picking it as
the disk to recover in "Protection" takes it out of `released`. "Turn protection off" ends by listing disks that are
still switched off and offers to give the eligible ones back.

## Quick look before imaging (`ntfsrecon/preview.py`, v1.37)

Imaging takes hours, and some disks turn out to hold nothing. "Recover a new disk" therefore offers a quick look
first (and "More tools" has it on its own). Through the same `GENERIC_READ` reader it reads the partition table,
each NTFS boot sector, a 64 MiB window at each volume's `$MFT`, and evenly spread 1 MiB samples, at most 768 MiB in
all. It counts the NTFS file records it meets (with their names, types and `$STANDARD_INFORMATION` years), signs of
an installed Windows, and all-zero samples, and says "worth imaging", "looks empty" or "unclear"; the person decides.
Unreadable pieces are skipped and counted (never retried); after 32 it stops reading. It is not offered when SMART
says the disk is weak, nor for a disk that already has a case. The result is kept in `windows/state/previews/`.

## Space, drop-offs and notifications (v1.37)

Before imaging, one line says what the image needs (the disk's size) and what the recovered files can need (about as
much again) against the free space; only a missing image fits stops it. A disk on USB gets a note that enclosures drop
the connection and hide SMART; every drop-off during imaging is written to `connection_drops.log` in the case and
shown on its card; from the third one on, the window suggests a direct SATA connection. The window asks once for
permission to show notifications and then shows one when a step ends or asks something while it is in the background.

## Lessons from real disks

- **Carving only free space, in parallel parts (v1.25).** PhotoRec is run on 16 GiB parts of the image. Each part is a sparse copy that holds only the areas the current file system does not use, so the live files are not carved again; they are already recovered by name. A part's copy runs 2 GiB past its end so files starting near the end are carved whole. All-zero carved files are dropped. Since v1.33 PhotoRec's `dovecot` (mail index) signature is switched off: in PhotoRec 7.2 it matches plain zero bytes, and on a disk with large zeroed areas it made hundreds of thousands of empty files per part (tens of GB of temporary files).
  - PhotoRec uses one CPU core, so up to 6 parts run at once (half the logical CPUs), each in its own folder. A part starts only if its copy fits on the output disk.
  - **Stuck PhotoRec.** On a real disk one area crawled at well under 1 MB/s (an area dense with small files), which would have taken days. A part counts as stuck when, for 10 minutes, PhotoRec keeps making files but moves less than 128 MiB (or the part runs over 4 h). It is restarted where it stopped; if it gets stuck again right away, 1 GiB there (doubling, at most 8 GiB) is set aside and the rest goes on. Set-aside areas get one last try of 1 h each at the end; what is still left is listed in `CARVED.summary.json` (`not_carved`) and in a warning.
  - Progress is kept in `CARVED.state.json` (`todo`, `slow`, `not_carved`). The old format (whole 64 GiB windows done) is carried over. A part that was stopped restarts from its start; offsets already handled are not written twice.
- **Fake transport streams.** In one 64 GiB window PhotoRec reported hundreds of thousands of ".ts" files of a few KB of random data. A carved `.ts`/`.m2ts`/`.mts` is kept only if it is at least 64 KiB and has the 0x47 sync byte at every 188-byte packet (or at byte 4 of every 192-byte packet). Fakes kept by older versions are removed when carving resumes (`prune_junk`).
- **Spliced MP3s (v1.25).** A file cut at a cluster boundary and continued by another song resyncs within one frame, so `check_mp3` used to call it OK. Now any sync loss inside the stream, a change of sample rate or MPEG version, or more frames than a Xing/Info/VBRI header announces is `corrupt`; fewer frames than announced is `truncated`.
- **Empty DHT (v1.26).** Progressive JPEG exports (seen in iPhone DCIM copies) put a DHT segment of length 2 with no tables before the next SOS. That is legal (T.81), and the checker had called around 150 good photos corrupt. When a checker's rules change, its number in `validate.CHECKER_REV` goes up, and the next run checks its earlier rows again (`validation.revs.json`).
- **Videos without an index (`videofix.py`, v1.26).** iPhone and most encoders write `mdat` first and `moov` at the end; on a fragmented or partly overwritten disk PhotoRec carves `ftyp`+`mdat` only (around 200 such clips on one real disk). The step lists every `moov` in the free space (cached in `VIDEO_REPAIR/moov_census.json`) and pairs it with a moov-less file when its samples add up to exactly the `mdat` size. Every H.264/HEVC sample must be an exact chain of length-prefixed NAL units, and all samples must tile the `mdat`. Output = the file's own bytes + the found `moov` (offsets shifted if needed) in `VIDEO_REPAIR/`, with the recording date in the name and as mtime. Statuses VERIFIED / PARTIAL (cut short) / SUSPECT (frames failed or two indexes fit); never OK. Runs at the end of stage 5.
  - **Pieces (v1.27).** On a real disk all ~340 paired phone clips (Live Photos) matched their index for the first ~0.8-1 MB and then failed: NTFS had stored them in pieces and PhotoRec took the first piece plus whatever followed it. Since every frame size is known, the next piece is looked for within 64 MB of the break, on the carved file's cluster grid. It is accepted when the frame across the break and the next 3 frames are exact NAL chains, at exactly one place (break points that only shift picture bytes count as one place). Result status REASSEMBLED, built from the image. In 30 random splits of a synthetic clip: 29 rebuilt byte for byte, 1 left SUSPECT, 0 wrong.
  - **v1.28.** On a real disk a few clips were rebuilt and decode cleanly start to end, but a piece found by hand about 30 MB away was missed: the break lay before the previous frame's start, off the assumed grid. Now the failing frame is searched whole (4 KiB grid, then 512 B), and the break point is chosen so that every video frame stays exact; when bytes between possible breaks (sound, metadata) differ, the note says they may be off. Copies saved on the disk by an earlier PhotoRec run (`recup_dir.N/f<sector>.mov`) find their place from the sector in the name, accepted only if their first 4 KiB are there. Stress test: 50 splits on 4 KiB borders, all byte for byte; with 512 B borders no unflagged wrong file. A wide search on a real disk found that sampled Live Photo clips already had intact copies in the live volume (DCIM folders), so first every moov-less file is compared with complete videos (same mdat size and first 16 KiB of data, copy's own frames all exact): such files are DUPLICATE and nothing is written. Pieces not within 64 MB are looked for within 512 MB (real pieces were roughly 30-300 MB away).
- **Personal files in one place (`secim.py`, v1.29).** The output of a real 1 TB disk was close to 900k files, mostly Windows, programs, game assets and damaged copies; what people want back is "only what matters". At the end of stage 5, photos/videos/sound/documents that passed the check, outside system/program/cache folders and above a minimum size, are hard-linked once each (same SHA-256 = one file; a live named copy wins over an old one, an earlier PhotoRec run's recup_dir copy and a carved one) into `SELECTED/<kind>/<year>/`, year from EXIF or the file date. No extra space; nothing is deleted or moved; rebuilt on every run. `videofix` also removes its own results of the previous run first. Since v1.30 photos and videos are split into `Camera` (a camera folder in the path, EXIF Make/Model, or phone tags in the video's moov / 3GP brand) and `Other` (downloads, album covers, game music videos), because a real disk's selection mixed those in. Since v1.32 files that are cut short (truncated), or JPEGs whose damage starts at least 64 KiB and 20 % into the file, go to `<kind>/Partial/<year>`: they show or play up to the damage (one old phone photo was almost fully visible). A damaged copy of a shot that already has an intact copy (same EXIF date + camera) is left out; videos without an index are left to videofix. In a group of identical files, an unusable best copy gives way to the next.
- **Geometry from carved files (`regeom.py`).** Old MFT fragments whose volume start was only guessed (`range`/`sole`) get it from PhotoRec. A carved file and an old record of the same type and size give `start = offset - LCN*C`. At least 8 agreeing pairs, and 4× the runner-up, are written to `CASE/geometry_overrides.json`. `analyze` then uses source `carved`, and the old volumes are written again. This runs before and after carving.
- **Trust rules (`restatus.py`, also applied to earlier outputs):**
  - `geometry_unconfirmed` is never OK.
  - Zero clusters mean "wiped" only for old files.
  - A live file that is more than 50 % zeros is SUSPECT (`mostly_empty`).
