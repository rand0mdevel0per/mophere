#!/usr/bin/env python3
"""fetch_packages.py — Download Arch Linux x86_64 packages for Mophere OS.

Downloads statically-linked or glibc-based packages from Arch mirrors,
extracts them to a staging directory for disk image creation.
"""

import os
import sys
import subprocess
import tarfile
import urllib.request
import shutil

MIRROR = "https://archive.archlinux.org/packages"

# Minimal package set for MVP
PACKAGES = [
    # (package_name, path on mirror)
    ("coreutils", "c/coreutils/coreutils-9.9-1-x86_64.pkg.tar.zst"),
    ("bash", "b/bash/bash-5.3.9-1-x86_64.pkg.tar.zst"),
    ("grep", "g/grep/grep-3.9-1-x86_64.pkg.tar.zst"),
    ("less", "l/less/less-580-1-x86_64.pkg.tar.zst"),
    ("nano", "n/nano/nano-8.7.1-1-x86_64.pkg.tar.zst"),
    ("git", "g/git/git-2.48.1-1-x86_64.pkg.tar.zst"),
    ("glibc", "g/glibc/glibc-2.43%2Br5%2Bg856c426a7534-1-x86_64.pkg.tar.zst"),
    ("ncurses", "n/ncurses/ncurses-6.6-1-x86_64.pkg.tar.zst"),
    ("readline", "r/readline/readline-8.3.003-1-x86_64.pkg.tar.zst"),
    ("pcre2", "p/pcre2/pcre2-10.47-1-x86_64.pkg.tar.zst"),
]


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cache_dir = os.path.join(root, "target", "pkg_cache")
    staging_dir = os.path.join(root, "target", "staging")

    os.makedirs(cache_dir, exist_ok=True)
    if os.path.exists(staging_dir):
        def handle_remove_readonly(func, path, exc):
            import stat
            os.chmod(path, stat.S_IWRITE)
            func(path)
        shutil.rmtree(staging_dir, onerror=handle_remove_readonly)
    os.makedirs(staging_dir)

    for name, path in PACKAGES:
        url = f"{MIRROR}/{path}"
        pkg_file = os.path.join(cache_dir, os.path.basename(path))

        # Download if not cached
        if not os.path.exists(pkg_file):
            print(f"Downloading {name}...")
            try:
                urllib.request.urlretrieve(url, pkg_file)
            except Exception as e:
                print(f"  FAILED: {e}")
                print(f"  You can manually place the package at: {pkg_file}")
                continue
        else:
            print(f"Cached: {name}")

        # Extract using zstd + tar
        extract_pkg(pkg_file, staging_dir, name)

    print(f"\nStaging directory: {staging_dir}")
    # Show what we got
    for d in ["usr/bin", "usr/lib"]:
        full = os.path.join(staging_dir, d)
        if os.path.isdir(full):
            files = os.listdir(full)
            print(f"  {d}/: {len(files)} files")


def extract_pkg(pkg_file, staging_dir, name):
    """Extract .pkg.tar.zst to staging directory."""
    # Try zstd decompression
    tar_file = pkg_file.replace(".zst", "")
    if pkg_file.endswith(".zst"):
        zstd = shutil.which("zstd")
        if zstd:
            subprocess.run([zstd, "-d", "-f", "-q", pkg_file, "-o", tar_file],
                           check=True)
        else:
            # Try python zstandard module
            try:
                import zstandard
                with open(pkg_file, "rb") as f_in:
                    dctx = zstandard.ZstdDecompressor()
                    with open(tar_file, "wb") as f_out:
                        dctx.copy_stream(f_in, f_out)
            except ImportError:
                print(f"  Skip {name}: install zstd or pip install zstandard")
                return
    else:
        tar_file = pkg_file

    # Extract tar
    try:
        with tarfile.open(tar_file) as tf:
            # Only extract usr/ contents, skip .PKGINFO etc, and strip usr/ prefix
            members = []
            for m in tf.getmembers():
                if m.name.startswith("usr/"):
                    # Strip usr/ prefix: usr/bin/nano -> bin/nano
                    m.name = m.name[4:]  # Remove "usr/"
                    if m.name:  # Skip if name becomes empty
                        members.append(m)
            tf.extractall(staging_dir, members=members)
            print(f"  Extracted {name}: {len(members)} files")
    except Exception as e:
        print(f"  Extract failed for {name}: {e}")


if __name__ == "__main__":
    main()
