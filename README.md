<p align="center"><img src="assets/formatback-banner.png" alt="FormatBack: get your files back from a quick-formatted disk, with their names, folders and dates. By Hazen Network Solutions." width="100%"></p>

# FormatBack

Get your files back from an NTFS disk that was quick-formatted, even if Windows was installed on it afterwards.
FormatBack rebuilds the old folder tree with the original file names and dates.

**[Website and step-by-step guide](https://hazennetworksolutions.github.io/formatback/)** ·
**[Download](../../releases/latest)** · [Türkçe](README.tr.md)

<p align="center"><img src="docs/img/app-done.png" alt="The FormatBack window after a finished recovery (demo disks)" width="100%"></p>

---

A quick format does not erase your files. It writes a new, empty file system at the start of the disk. The old
file records, folder indexes and file contents stay where they were until something writes over them.

Most recovery tools carve the disk: they look for the first bytes of known file types and save what they find
as `f12345.jpg`. FormatBack reads the old file system itself, so you get

```
Users/Alex/Pictures/2014 Holiday/IMG_0412.JPG     taken 2014-07-19, modified 2014-07-19
```

instead of a pile of numbered files. It also tells you, file by file, whether the content is intact.

**Status:** Windows only. Used on Windows 11; Windows 10 should work but has not been tested. Tested on a real
1 TB hard disk (repartitioned and partly overwritten) and by a test suite of synthetic NTFS disks with known
contents, including quick-formatted ones. NVMe Sanitize in secure erase is experimental.

## What you get

For a disk to recover, FormatBack writes:

- **the old file system**: files from before the format, with their names, folders and timestamps;
- **files deleted before the format**, when their records are still there;
- **the files that are on the disk now**, if any;
- **carved files**: files whose records are gone, found by their content and without names, through
  [PhotoRec](https://www.cgsecurity.org/wiki/PhotoRec) (optional);
- **your personal files in one place**: photos, videos, music and documents that passed the integrity check,
  without system files and duplicates, sorted by year;
- **a report** (`REPORT.html`) that says what was found, what is intact and what to do next, and a results view
  in the window: counts by kind, photos and videos by year, and a sample of the photos.

Before hours of imaging, a **quick look** reads about 1 % of the disk (read-only, well under a minute) and tells you
how many old files, photos and documents it sees and from which years, so you can skip a disk that holds nothing.

## How it keeps your disk safe

The disk to recover is only ever **read**, and only once.

1. **Protection.** Before you plug the disk in, FormatBack tells Windows not to open new disks (SAN policy
   `OfflineAll`, automount off). Any new disk that still comes online is switched off and set read-only within
   seconds. Windows has no chance to "repair" it or write to it.
2. **One image.** The disk is copied sector by sector into an image file on another drive. The disk is opened
   read-only (`GENERIC_READ`). Readable areas go first; difficult areas are retried later, and only after you
   agree. Imaging can be stopped and resumed. When it is complete, the image is hashed and locked.
3. **All work on the image.** Everything after that reads the image, never the disk. You can unplug the disk
   once the image is locked.
4. **Typed confirmations.** Picking a disk changes nothing. Every step that changes a disk or takes hours first
   shows a review of what will happen (disk, serial number, size, drive letters, method) and then asks you to
   type a word, such as `IMAGE`, `TARGET` or `ERASE-1A2B`.

The system disk (C:) is never offered for anything.

## How the recovery works

```
scan      read the image once: every NTFS file record, folder index block and boot sector
analyze   tell the new file system from the old one(s); find where the old volume started
tree      rebuild the folder tree; lost folders are named from their index blocks
extract   write the files, with all timestamps, and check them against what the new system overwrote
carve     run PhotoRec on the free space only, for files whose records are gone
validate  check the inner structure of every file (JPEG, PNG, PDF, Office, ZIP, MP3, MP4/MOV, ...)
report    one HTML page
```

A few things make the results trustworthy:

- **Overwrite map.** The new file system's allocation map shows which areas Windows has written since the
  format. A file in such an area is marked `PARTIAL` or `OVERWRITTEN`, never `OK`.
- **Integrity checks.** About 20 file formats are parsed to the end: CRCs, segment chains, frame headers,
  archive directories. A JPEG that ends early or has foreign bytes in its structure is marked damaged, not `OK`.
- **Old volume geometry.** If Windows was reinstalled with a different partition layout, the old volume's start
  and cluster size are found by voting over evidence from the old records and index blocks.
- **Video repair.** Phone videos whose index (`moov`) is missing are paired with an index found elsewhere on the
  disk, frame by frame. Videos stored in pieces are put back together when every frame checks out.

Details: [tools/DESIGN.md](tools/DESIGN.md).

## Requirements

- Windows 11 (Windows 10 untested), 64-bit, with administrator rights.
- Nothing to install: the download includes its own copy of Python. To run from the source code instead, install
  [Python 3.11 or newer](https://www.python.org/downloads/windows/); FormatBack uses only its standard library.
- Microsoft Edge (comes with Windows). The app window is a local page; nothing leaves your PC.
- **Space for the image and the results**: about twice the size of the disk to recover. FormatBack can join empty
  internal disks into one drive for this. **Everything on those disks is erased.**
- Optional: PhotoRec for carving. Download TestDisk & PhotoRec for Windows from
  [cgsecurity.org](https://www.cgsecurity.org/wiki/TestDisk_Download) and unzip it into `windows\photorec\`.

## Getting started

1. Download `FormatBack-<version>-windows.zip` from the [Releases](../../releases) page and unzip it, for
   example to `C:\FormatBack`.
2. **Do not plug in the disk to recover yet.**
3. Double-click `windows\FormatBack.bat` and allow the administrator prompt. A desktop shortcut is created for
   next time.
4. In the window:
   1. **Protection → Turn on.** From now on Windows does not open new disks.
   2. **Target → Prepare.** Pick the empty disk(s) for the image and the results.
   3. **Recover a new disk.** Plug the disk in when asked. FormatBack identifies it by serial number, checks its
      health, images it and recovers the files. This takes hours; you can stop and continue later.
5. Open the report from the disk's card. Your files are in the `RECOVERED` folder.

The box at the top of the window always says in one sentence what to do now. If you close the window, a running
step finishes in the background and then FormatBack quits; open it again to watch.

### If Windows asks to format or repair the disk

Say **no** or **cancel**. If the disk clicks, stalls or gets very slow, stop and do not retry: a mechanically
failing disk needs a recovery lab, and every extra hour of spinning can make it worse.

## The results folder

```
DISK01/
  disk.img, disk.map         the image and its map of read / unreadable areas
  recon/                     the analysis (analysis.json, the record database)
  RECOVERED/
    REPORT.html              start here
    VOL1_old/                the old file system: your folders, names and dates
    VOL1_old/$ORPHANS/       files whose parent folder is unknown
    VOL1_old/$DELETED/       files that were deleted before the format
    VOL2_current/            what is on the disk now
    CARVED/                  files found by content, without names
    SELECTED/                your photos, videos, audio and documents, by year (links, no extra space)
    VIDEO_REPAIR/            videos whose missing index was found
    VOLn_old.manifest.csv    every file: status, size, SHA-256, all 8 NTFS timestamps
    validation.csv           the integrity check of every file
```

| Status | Meaning |
|---|---|
| `OK` | Read in full, nothing wrote over it, structure intact. |
| `SUSPECT`, `BAD_SIGNATURE` | Might be wrong. Open it and look. |
| `PARTIAL`, `OVERWRITTEN` | New data was written over part or all of it. |
| `ZEROED` | The area is all zeros: wiped by TRIM (SSD) or a full format. It cannot come back. |
| `INCOMPLETE` | Part of the file's location is unknown or unreadable. |

## Before you sell a disk: secure erase

**Erase a disk securely** writes zeros over every sector, then reads the whole disk back and checks that every
byte is zero. It writes a report you can show a buyer, with the serial number partly hidden.

- For hard disks this is the *Clear* level of NIST SP 800-88 Rev. 2: one verified pass is enough.
- On SATA SSDs, USB sticks and memory cards, writing cannot reach the drive's spare area, and the report says so.
  For those, physical destruction is the safe choice if the data was very sensitive.
- **NVMe drives** can be erased with the drive's own **Sanitize** command (Crypto Erase or Block Erase), which also
  reaches the spare area (*Purge*). 1024 sample sectors are compared before and after. This is **experimental**:
  try it first on a drive you do not need.
- The system disk, the target and the disk that holds FormatBack are never offered. Your own disks (the ones
  recorded when you turned protection on) are offered but marked as yours, with how much is on them; one is
  switched off for Windows only after you type its word. The confirmation word contains the last four characters
  of that disk's serial number (`ERASE-1A2B`).
- The report records what was done and read back. It is not a certificate. Every erase is listed in the window,
  where its report (and a copy for a sales listing) can be opened or written again.

**Give a disk back to Windows** switches an erased or fully imaged disk on again, with a drive letter you choose.
An erased disk can also be picked as the target.

## Limits

- The old file system must be **NTFS**. FAT32, exFAT and others are only carved.
- A **full format** (not quick) on Windows Vista and later writes zeros everywhere. Nothing can come back.
- On **SSDs**, Windows usually sends TRIM when formatting, and the drive then returns zeros. Expect `ZEROED`.
- **BitLocker**-encrypted volumes cannot be read without the key.
- Whatever Windows wrote after the format (an installation, updates, new files) is gone for good. The report
  shows how much.

## Development

The recovery engine (`tools/ntfsrecon`) runs anywhere Python 3.11 runs and works on image files. The Windows
app (`tools/winsaver`) has a demo mode with fake disks, so it can be developed on any OS:

```bash
cd tools
python3 -m unittest discover -s tests                     # the full suite
python3 -m winsaver app --demo --port 8780 --token demo   # the app window with fake disks
python3 -m ntfsrecon run disk.img work/                   # recover an image from the command line
```

- `tests/build_synthetic.py` is an independent NTFS writer. It builds test disks with known contents (quick
  format at the same offset, repartitioned, fragmented, compressed, EFS, Windows installed on top) and the ground
  truth to compare against. One rule holds for every change: no file with wrong content may be marked `OK`.
- `python3 tools/build_release.py` builds the Windows download (`dist/FormatBack-<version>-windows.zip`) from
  the files tracked by git plus the official embeddable Python, checked against a pinned SHA-256.
- The tests that run the real PhotoRec are skipped when it is not installed. The browser tests need Chrome or Edge.

```
tools/
  ntfsrecon/     recovery engine: scan, analyze, tree, extract, carve, validate, report
  winsaver/      Windows app: disk protection, imager, secure erase, local web UI
  tests/         unit and end-to-end tests, synthetic NTFS builder
windows/         launchers
```

## Third-party software

FormatBack does not include other programs. When PhotoRec is present, FormatBack runs it as a separate program.
PhotoRec is made by CGSecurity and licensed under the GNU GPL v2 or later; it is not part of FormatBack, and
CGSecurity does not endorse FormatBack.

## License

Copyright 2026 Hazen Network Solutions.
Licensed under the [Apache License, Version 2.0](LICENSE). The name FormatBack and its logo are not covered by the
license (see section 6 of the license).

This software comes without any warranty. If the data is valuable and the disk is failing, go to a recovery lab
first.
