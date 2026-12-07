# Changelog

## 1.41 — first public version

FormatBack was developed privately up to this version and used on real quick-formatted disks. In short:

- **Recovery:** read-only imaging of the source disk (resumable, several passes), then recovery from the image.
  Original NTFS file and folder names and dates are rebuilt; files without a known parent go to `$ORPHANS/`, and
  carving with PhotoRec (optional, installed by the user) adds files without names. Every file gets a status
  and a structure check; `RECOVERED/REPORT.html` summarises the result.
- **Protection:** new disks are kept offline and read-only while FormatBack runs; disks are identified by
  serial number; the target is never a source.
- **Quick look:** a short read-only look at a disk before imaging, skipped for disks whose SMART reports
  problems.
- **Target:** a Storage Spaces volume can be built from spare disks and split again later.
- **Secure erase:** one pass of zeros with a full read-back and a report for the buyer; NVMe Sanitize is
  available as an experimental option.
- **Download:** a Windows zip that includes its own Python, so nothing needs to be installed.
- **Interface:** an app window in English or Turkish. Every step that changes a disk shows a review and
  asks for a typed confirmation word.
