<#
Makes a test disk with a real Windows quick format (a VIRTUAL disk; touches none of your real disks).

Run in an administrator PowerShell:
    Set-ExecutionPolicy -Scope Process Bypass
    .\windows_make_test_vhd.ps1                      # default: C:\FormatBackTest, 8 GB
    .\windows_make_test_vhd.ps1 -SizeGB 8 -NewDataMB 300

Ne yapar:
  1. Creates a FIXED-size virtual disk C:\FormatBackTest\test.vhd (fixed VHD = raw disk + 512 bytes).
  2. MBR + one NTFS partition (like the Windows 7 era) and writes known files into it:
     non-ASCII (Turkish) names, long names, deep folders, a folder with 1500 files, small (resident) files,
     fragmented files, an NTFS-compressed folder, a sparse file, an alternate data stream (ADS), deleted files.
  3. Writes every file's path, size, SHA256 and dates to truth.csv.
  4. QUICK-formats the partition with "format /Q" (the same as what happened to the disks to recover).
  5. Optional: writes NewDataMB of new data after the format (overwrite test).
  6. Detaches the virtual disk. The app's self-test uses test.vhd + truth.csv.
#>
param(
    [string]$Dir = "C:\FormatBackTest",
    [int]$SizeGB = 8,
    [int]$NewDataMB = 0,
    [int]$Seed = 1234
)
$ErrorActionPreference = "Stop"

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run as administrator."
}
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$vhd = Join-Path $Dir "test.vhd"
if (Test-Path $vhd) { throw "$vhd already exists. Delete it or pass another -Dir." }

# ---------- 1. Create the VHD (diskpart is only used for 'create vdisk')
$dp = Join-Path $Dir "create.txt"
"create vdisk file=`"$vhd`" maximum=$($SizeGB*1024) type=fixed" | Set-Content -Encoding ASCII $dp
diskpart /s $dp | Out-Host
Remove-Item $dp

function Get-VhdDisk {
    $img = Mount-DiskImage -ImagePath $vhd -PassThru
    $disk = $img | Get-Disk
    # SAFETY: work only with the virtual disk that comes from this file
    if ($disk.BusType -ne "File Backed Virtual" -or $disk.Location -ne $vhd) {
        Dismount-DiskImage -ImagePath $vhd | Out-Null
        throw "Beklenmeyen disk: $($disk.Number) $($disk.BusType) $($disk.Location)"
    }
    # With protection on (SAN OfflineAll) the virtual disk also arrives offline: switch on ONLY this virtual disk
    if ($disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $false }
    if ($disk.IsReadOnly) { Set-Disk -Number $disk.Number -IsReadOnly $false }
    return (Get-Disk -Number $disk.Number)
}

$disk = Get-VhdDisk
Initialize-Disk -Number $disk.Number -PartitionStyle MBR
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
$letter = $part.DriveLetter
Format-Volume -DriveLetter $letter -FileSystem NTFS -NewFileSystemLabel "ESKI" -Confirm:$false | Out-Null
$root = "$($letter):\"
Write-Host "Test volume: $root (disk $($disk.Number))"

# ---------- 2. Content
$rng = New-Object System.Random $Seed
function New-Blob([int]$size, [string]$kind) {
    $b = New-Object byte[] $size
    $rng.NextBytes($b)
    switch ($kind) {
        "jpg" { if ($size -ge 4) { $b[0]=0xFF; $b[1]=0xD8; $b[2]=0xFF; $b[3]=0xE0; $b[$size-2]=0xFF; $b[$size-1]=0xD9 } }
        "pdf" { $h=[Text.Encoding]::ASCII.GetBytes("%PDF-1.4`n"); [Array]::Copy($h,$b,[Math]::Min($h.Length,$size)) }
    }
    return ,$b
}
function Write-Blob([string]$path, [int]$size, [string]$kind = "bin") {
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    [IO.File]::WriteAllBytes($path, (New-Blob $size $kind))
}

$names = @("Belgeler","Fotoğraflar","Müzik","Çalışmalar","Öğrenci İşleri","Şirket","Güncel","İşlemler","Yedek")
# a) Normal folders and files of mixed sizes
foreach ($n in $names) {
    for ($i = 0; $i -lt 40; $i++) {
        $kind = @("pdf","jpg","bin")[$i % 3]
        $size = @(300, 900, 5000, 70000, 400000, 2500000)[$i % 6] + $rng.Next(0, 1000)
        Write-Blob (Join-Path $root "$n\dosya_$i çğıöşü.$kind") $size $kind
    }
}
# b) A folder with many files (many INDX blocks)
for ($i = 0; $i -lt 1500; $i++) { Write-Blob (Join-Path $root "Fotoğraflar\2013\Tatil\IMG_$('{0:D4}' -f $i).jpg") (20000 + $rng.Next(0,200000)) "jpg" }
# c) A deep folder
$deep = $root; for ($d = 0; $d -lt 12; $d++) { $deep = Join-Path $deep "seviye_$d" }
Write-Blob (Join-Path $deep "derindeki_dosya.txt") 12345
# d) A long non-ASCII name (over 255 bytes in UTF-8)
Write-Blob (Join-Path $root ("Uzun\" + ("çok_uzun_dosya_adı_ğüşiöç_" * 7) + ".pdf")) 33333 "pdf"
# e) Fragmented files: append small pieces to two files in turn
New-Item -ItemType Directory -Force -Path (Join-Path $root "Parcali") | Out-Null
$fa = [IO.File]::Open((Join-Path $root "Parcali\video_a.bin"), "Create"); $fb = [IO.File]::Open((Join-Path $root "Parcali\video_b.bin"), "Create")
for ($i = 0; $i -lt 400; $i++) { $x = New-Blob 65536 "bin"; $fa.Write($x,0,$x.Length); $fa.Flush($true); $y = New-Blob 65536 "bin"; $fb.Write($y,0,$y.Length); $fb.Flush($true) }
$fa.Close(); $fb.Close()
# f) NTFS-compressed folder (compressible text)
$cdir = Join-Path $root "Sikistirilmis"; New-Item -ItemType Directory -Force -Path $cdir | Out-Null
compact /c "$cdir" | Out-Null
for ($i = 0; $i -lt 20; $i++) { Set-Content -Encoding UTF8 -Path (Join-Path $cdir "metin_$i.txt") -Value (("Satır $i ğüşıöç lorem ipsum " * 200) * (1 + $i)) }
# g) Sparse file
$sp = Join-Path $root "Sparse\seyrek.bin"; Write-Blob $sp 8388608
fsutil sparse setflag "$sp" | Out-Null
fsutil sparse setrange "$sp" 1048576 4194304 | Out-Null
# h) ADS
Set-Content -Path (Join-Path $root "Belgeler\dosya_0 çğıöşü.pdf") -Stream "Zone.Identifier" -Value "[ZoneTransfer]`r`nZoneId=3"
# i) Files deleted BEFORE the format (--include-deleted test)
for ($i = 0; $i -lt 30; $i++) { Write-Blob (Join-Path $root "Silinecek\sil_$i.bin") 50000 }
Remove-Item -Recurse -Force (Join-Path $root "Silinecek")

# ---------- 3. Ground truth
Write-Host "Writing truth.csv..."
$truth = Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\System Volume Information\\' } | ForEach-Object {
    [PSCustomObject]@{
        path     = $_.FullName.Substring(3).Replace('\','/')
        size     = $_.Length
        sha256   = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLower()
        mtime    = $_.LastWriteTimeUtc.ToString("o")
        ctime    = $_.CreationTimeUtc.ToString("o")
        atime    = $_.LastAccessTimeUtc.ToString("o")
        compressed = [int](($_.Attributes -band [IO.FileAttributes]::Compressed) -ne 0)
        sparse   = [int](($_.Attributes -band [IO.FileAttributes]::SparseFile) -ne 0)
    }
}
$truth | Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $Dir "truth.csv")
fsutil fsinfo ntfsinfo "$($letter):" | Out-File -Encoding UTF8 (Join-Path $Dir "ntfsinfo_before.txt")
Write-Host "Files: $($truth.Count)"

# ---------- 4. QUICK format (format.com /Q, the same as 'Quick Format' in Explorer)
cmd /c "format $($letter): /FS:NTFS /Q /V:YENI /Y" | Out-Host
fsutil fsinfo ntfsinfo "$($letter):" | Out-File -Encoding UTF8 (Join-Path $Dir "ntfsinfo_after.txt")

# ---------- 5. Optional new data
if ($NewDataMB -gt 0) {
    Write-Host "Writing $NewDataMB MB of new data after the format..."
    for ($i = 0; $i -lt $NewDataMB; $i++) { Write-Blob (Join-Path $root "YeniVeri\yeni_$i.bin") 1048576 }
}

# ---------- 6. Detach
Dismount-DiskImage -ImagePath $vhd | Out-Null
Write-Host ""
Write-Host "Done: $vhd , $(Join-Path $Dir 'truth.csv') , ntfsinfo_*.txt"
Write-Host "Note: a fixed VHD = raw disk image + a 512-byte footer; usable directly as an image."
