#!/usr/bin/env python3
"""mkdisk.py — Create GPT disk image with ESP + ext4 for Mophere OS.

Layout:
  mophere-disk.img (512 MiB, GPT)
  ├── Partition 1: ESP (FAT32, 64 MiB)
  │   ├── EFI/BOOT/BOOTX64.EFI
  │   └── system/*.k
  └── Partition 2: Linux (ext4, ~440 MiB)
      └── usr/{bin,lib}/...  (Arch Linux packages)

Requires WSL for ext4 creation on Windows.
"""

import os
import sys
import struct
import subprocess
import shutil
import uuid
import hashlib

SECTOR = 512
IMG_SIZE = 512 * 1024 * 1024  # 512 MiB
ESP_SIZE = 64 * 1024 * 1024   # 64 MiB
GPT_HEADER_LBA = 1
GPT_ENTRIES_LBA = 2
GPT_ENTRIES_COUNT = 128
GPT_ENTRY_SIZE = 128
GPT_ENTRIES_SECTORS = (GPT_ENTRIES_COUNT * GPT_ENTRY_SIZE + SECTOR - 1) // SECTOR

# GUIDs (mixed-endian as stored on disk)
EFI_SYSTEM_GUID = bytes([
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
])
LINUX_FS_GUID = bytes([
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
    0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
])


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_dir = os.path.join(root, "target")
    img_path = os.path.join(out_dir, "mophere-disk.img")
    esp_dir = os.path.join(out_dir, "esp")
    staging_dir = os.path.join(out_dir, "staging")

    os.makedirs(out_dir, exist_ok=True)

    # Check prerequisites
    if not os.path.isdir(esp_dir):
        print("Error: ESP directory not found. Run build.py + mkimage.py first.")
        sys.exit(1)

    print(f"=== Mophere Disk Image Builder ===\n")

    # Calculate partition layout
    total_sectors = IMG_SIZE // SECTOR
    esp_start = GPT_ENTRIES_LBA + GPT_ENTRIES_SECTORS  # after GPT entries
    esp_sectors = ESP_SIZE // SECTOR
    esp_end = esp_start + esp_sectors - 1
    ext4_start = esp_end + 1
    # Reserve space for backup GPT at end
    ext4_end = total_sectors - GPT_ENTRIES_SECTORS - 2
    ext4_sectors = ext4_end - ext4_start + 1

    print(f"Image: {IMG_SIZE // (1024*1024)} MiB ({total_sectors} sectors)")
    print(f"ESP:   LBA {esp_start}..{esp_end} ({esp_sectors * SECTOR // (1024*1024)} MiB)")
    print(f"ext4:  LBA {ext4_start}..{ext4_end} ({ext4_sectors * SECTOR // (1024*1024)} MiB)")

    # Create empty image
    with open(img_path, "wb") as f:
        f.truncate(IMG_SIZE)

    # Write protective MBR
    write_protective_mbr(img_path, total_sectors)

    # Write GPT
    disk_guid = uuid.uuid4().bytes_le[:16] if hasattr(uuid.uuid4(), 'bytes_le') else random_guid()
    partitions = [
        (EFI_SYSTEM_GUID, esp_start, esp_end, "EFI System"),
        (LINUX_FS_GUID, ext4_start, ext4_end, "Linux filesystem"),
    ]
    write_gpt(img_path, total_sectors, disk_guid, partitions)

    # ESP partition left empty in disk image — QEMU boots from separate fat:rw: drive

    # Write ext4 partition
    if os.path.isdir(staging_dir):
        print("Creating ext4 partition...")
        write_ext4_partition(img_path, ext4_start, ext4_sectors, staging_dir)
    else:
        print(f"No staging dir ({staging_dir}), ext4 partition left empty.")
        print("Run fetch_packages.py first to populate it.")

    print(f"\nDisk image: {img_path}")
    print("Done. Use run_qemu.py to boot.")


def random_guid():
    return os.urandom(16)


def write_protective_mbr(img_path, total_sectors):
    """Write protective MBR for GPT."""
    mbr = bytearray(512)
    # Partition entry 1 at offset 446: protective GPT partition
    pe = 446
    mbr[pe + 0] = 0x00       # not bootable
    mbr[pe + 1:pe + 4] = b'\x00\x02\x00'  # CHS start
    mbr[pe + 4] = 0xEE       # GPT protective
    mbr[pe + 5:pe + 8] = b'\xFF\xFF\xFF'   # CHS end
    struct.pack_into("<I", mbr, pe + 8, 1)  # LBA start
    struct.pack_into("<I", mbr, pe + 12, min(total_sectors - 1, 0xFFFFFFFF))
    mbr[510] = 0x55
    mbr[511] = 0xAA
    with open(img_path, "r+b") as f:
        f.write(mbr)


def write_gpt(img_path, total_sectors, disk_guid, partitions):
    """Write primary and backup GPT."""
    # Build partition entries
    entries = bytearray(GPT_ENTRIES_COUNT * GPT_ENTRY_SIZE)
    for i, (type_guid, start, end, name) in enumerate(partitions):
        off = i * GPT_ENTRY_SIZE
        entries[off:off + 16] = type_guid
        entries[off + 16:off + 32] = random_guid()  # unique partition GUID
        struct.pack_into("<Q", entries, off + 32, start)
        struct.pack_into("<Q", entries, off + 40, end)
        # Name (UTF-16LE)
        name_bytes = name.encode("utf-16-le")[:72]
        entries[off + 56:off + 56 + len(name_bytes)] = name_bytes

    entries_crc = crc32(entries)

    # Primary GPT header at LBA 1
    hdr = build_gpt_header(
        my_lba=1,
        alt_lba=total_sectors - 1,
        first_usable=GPT_ENTRIES_LBA + GPT_ENTRIES_SECTORS,
        last_usable=total_sectors - GPT_ENTRIES_SECTORS - 2,
        disk_guid=disk_guid,
        entries_lba=GPT_ENTRIES_LBA,
        entries_crc=entries_crc,
    )

    # Backup GPT header at last LBA
    backup_entries_lba = total_sectors - GPT_ENTRIES_SECTORS - 1
    backup_hdr = build_gpt_header(
        my_lba=total_sectors - 1,
        alt_lba=1,
        first_usable=GPT_ENTRIES_LBA + GPT_ENTRIES_SECTORS,
        last_usable=total_sectors - GPT_ENTRIES_SECTORS - 2,
        disk_guid=disk_guid,
        entries_lba=backup_entries_lba,
        entries_crc=entries_crc,
    )

    with open(img_path, "r+b") as f:
        # Primary header + entries
        f.seek(1 * SECTOR)
        f.write(hdr)
        f.seek(GPT_ENTRIES_LBA * SECTOR)
        f.write(entries)
        # Backup entries + header
        f.seek(backup_entries_lba * SECTOR)
        f.write(entries)
        f.seek((total_sectors - 1) * SECTOR)
        f.write(backup_hdr)


def build_gpt_header(my_lba, alt_lba, first_usable, last_usable,
                     disk_guid, entries_lba, entries_crc):
    """Build a 92-byte GPT header, padded to 512 bytes."""
    hdr = bytearray(512)
    # Signature
    hdr[0:8] = b"EFI PART"
    # Revision 1.0
    struct.pack_into("<I", hdr, 8, 0x00010000)
    # Header size
    struct.pack_into("<I", hdr, 12, 92)
    # CRC32 (filled later)
    struct.pack_into("<I", hdr, 16, 0)
    # Reserved
    struct.pack_into("<I", hdr, 20, 0)
    # My LBA
    struct.pack_into("<Q", hdr, 24, my_lba)
    # Alternate LBA
    struct.pack_into("<Q", hdr, 32, alt_lba)
    # First usable LBA
    struct.pack_into("<Q", hdr, 40, first_usable)
    # Last usable LBA
    struct.pack_into("<Q", hdr, 48, last_usable)
    # Disk GUID
    hdr[56:72] = disk_guid
    # Partition entries LBA
    struct.pack_into("<Q", hdr, 72, entries_lba)
    # Number of entries
    struct.pack_into("<I", hdr, 80, GPT_ENTRIES_COUNT)
    # Entry size
    struct.pack_into("<I", hdr, 84, GPT_ENTRY_SIZE)
    # Entries CRC32
    struct.pack_into("<I", hdr, 88, entries_crc)
    # Header CRC32
    struct.pack_into("<I", hdr, 16, crc32(hdr[:92]))
    return bytes(hdr)


def crc32(data):
    """CRC32 matching GPT spec (same as zlib.crc32)."""
    import zlib
    return zlib.crc32(data) & 0xFFFFFFFF


def write_esp_partition(img_path, start_lba, sector_count, esp_dir):
    """Create FAT32 image from esp_dir and write to partition."""
    esp_img = img_path + ".esp.tmp"
    esp_size = sector_count * SECTOR

    # Try mtools (mformat + mcopy)
    mformat = shutil.which("mformat")
    if mformat:
        create_fat32_mtools(esp_img, esp_size, esp_dir)
    else:
        # Try mkfs.fat via WSL
        wsl = shutil.which("wsl")
        if wsl:
            create_fat32_wsl(esp_img, esp_size, esp_dir)
        else:
            print("  Warning: No FAT32 tools found (mtools or WSL).")
            print("  Creating minimal FAT32 image with Python...")
            create_fat32_minimal(esp_img, esp_size, esp_dir)

    # Copy into disk image
    if os.path.exists(esp_img):
        with open(img_path, "r+b") as dst, open(esp_img, "rb") as src:
            dst.seek(start_lba * SECTOR)
            shutil.copyfileobj(src, dst)
        os.remove(esp_img)
        print(f"  ESP written at LBA {start_lba}")


def create_fat32_mtools(img, size, esp_dir):
    """Create FAT32 using mtools."""
    with open(img, "wb") as f:
        f.truncate(size)
    subprocess.run(["mformat", "-i", img, "-F", "::"], check=True)
    # Copy files
    for dirpath, _, filenames in os.walk(esp_dir):
        rel = os.path.relpath(dirpath, esp_dir).replace("\\", "/")
        if rel != ".":
            subprocess.run(["mmd", "-i", img, f"::{rel}"], check=False)
        for fn in filenames:
            src = os.path.join(dirpath, fn)
            dst = f"::{rel}/{fn}" if rel != "." else f"::{fn}"
            subprocess.run(["mcopy", "-i", img, src, dst], check=True)


def create_fat32_wsl(img, size, esp_dir):
    """Create FAT32 using WSL mkfs.fat."""
    with open(img, "wb") as f:
        f.truncate(size)
    wsl_img = subprocess.run(
        ["wsl", "wslpath", "-a", img],
        capture_output=True, text=True
    ).stdout.strip()
    subprocess.run(["wsl", "mkfs.fat", "-F", "32", wsl_img], check=True)
    # Mount and copy via WSL
    subprocess.run(["wsl", "bash", "-c",
        f"mkdir -p /tmp/moph_esp && mount -o loop {wsl_img} /tmp/moph_esp"
    ], check=False)
    # Fallback: use mcopy if mount fails (no root in WSL)
    for dirpath, _, filenames in os.walk(esp_dir):
        rel = os.path.relpath(dirpath, esp_dir).replace("\\", "/")
        for fn in filenames:
            src = os.path.join(dirpath, fn)
            wsl_src = subprocess.run(
                ["wsl", "wslpath", "-a", src],
                capture_output=True, text=True
            ).stdout.strip()
            dst_dir = f"/tmp/moph_esp/{rel}"
            subprocess.run(["wsl", "mkdir", "-p", dst_dir], check=False)
            subprocess.run(["wsl", "cp", wsl_src, f"{dst_dir}/{fn}"], check=False)
    subprocess.run(["wsl", "umount", "/tmp/moph_esp"], check=False)


def create_fat32_minimal(img, size, esp_dir):
    """Create a minimal FAT32 image using pure Python (basic, for QEMU)."""
    # For now just create the raw file — QEMU's fat:rw: mode handles ESP
    with open(img, "wb") as f:
        f.truncate(size)
    print("  (Minimal FAT32 — use QEMU fat:rw: mode for full support)")


def win_to_wsl(path):
    """Convert Windows path to WSL path: E:\\foo\\bar -> /mnt/e/foo/bar"""
    path = os.path.abspath(path)
    drive, rest = os.path.splitdrive(path)
    letter = drive[0].lower()
    return "/mnt/host/" + letter + rest.replace("\\", "/")


def write_ext4_partition(img_path, start_lba, sector_count, staging_dir):
    """Create ext4 image from staging_dir and write to partition."""
    ext4_img = img_path + ".ext4.tmp"
    ext4_size = sector_count * SECTOR

    wsl = shutil.which("wsl")
    if not wsl:
        print("  Warning: WSL not found. ext4 partition left empty.")
        print("  Install WSL to create ext4 partitions on Windows.")
        return

    wsl_img = win_to_wsl(ext4_img)
    wsl_staging = win_to_wsl(staging_dir)

    # Create the file from WSL side so it's visible
    dd_result = subprocess.run(["wsl", "sh", "-c",
        f"dd if=/dev/zero of={wsl_img} bs=1M count={ext4_size // (1024*1024)} 2>&1"],
        capture_output=True, text=True)
    if dd_result.returncode != 0:
        print(f"  dd failed: {dd_result.stderr.strip()}")
        return

    # Ensure mkfs.ext4 is available
    subprocess.run(["wsl", "bash", "-c",
        "which mkfs.ext4 >/dev/null 2>&1 || (sudo apt-get update -qq && sudo apt-get install -y -qq e2fsprogs)"],
        capture_output=True)

    # mkfs.ext4 -d populates from directory
    result = subprocess.run(
        ["wsl", "mkfs.ext4", "-F", "-d", wsl_staging, "-L", "mophere-data", wsl_img],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f"  mkfs.ext4 -d failed: {result.stderr.strip()}")
        result2 = subprocess.run(
            ["wsl", "mkfs.ext4", "-F", "-L", "mophere-data", wsl_img],
            capture_output=True, text=True)
        if result2.returncode != 0:
            print(f"  mkfs.ext4 also failed: {result2.stderr.strip()}")
            return
        print("  ext4 created (empty, no -d support)")
    else:
        print("  ext4 created with staging contents")

    # Copy into disk image
    if os.path.exists(ext4_img):
        with open(img_path, "r+b") as dst, open(ext4_img, "rb") as src:
            dst.seek(start_lba * SECTOR)
            shutil.copyfileobj(src, dst)
        os.remove(ext4_img)
        print(f"  ext4 written at LBA {start_lba}")


if __name__ == "__main__":
    main()
