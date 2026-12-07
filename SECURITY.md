# Security

FormatBack runs with administrator rights and works directly with disks, so safety problems matter more than in
most programs. Please report one if you find it, for example:

- FormatBack writes to a source disk, or to any disk other than the target or a disk being erased.
- The system disk or the target can be chosen as a source, or erased.
- A disk is identified wrongly (the wrong serial number, or by disk number alone).
- Another program or website can control FormatBack's local page without its token.
- A file with wrong content is marked OK in the recovery report.

## How to report

Use **Report a vulnerability** on the repository's **Security** tab. This opens a private report that only the
maintainers can see. Please do not open a public issue for a security problem.

Include the FormatBack version (shown in the app window), the Windows version and the steps that lead to the
problem. Do not attach disk images or recovered files that contain personal data.

## Supported versions

Only the latest version is fixed.
