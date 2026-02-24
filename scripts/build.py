#!/usr/bin/env python3
"""build.py — Unified build for Mophere OS.

1. Build L0 kernel (UEFI target)
2. Build .k service binaries (custom target, if services/ exists)
3. Assemble system image via mkimage.py
"""

import os
import sys
import subprocess


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    release = "--release" in sys.argv

    profile = "release" if release else "debug"
    print(f"=== Mophere OS Build ({profile}) ===\n")

    # Step 1: Build L0 kernel
    print("--- Building L0 kernel (x86_64-unknown-uefi) ---")
    cmd = ["cargo", "build", "-p", "mophere-boot",
           "--target", "x86_64-unknown-uefi"]
    if release:
        cmd.append("--release")
    run(cmd, cwd=root)

    # Step 2: Build .k services (if services/ dir exists)
    services_dir = os.path.join(root, "services")
    target_json = os.path.join(root, "x86_64-mophere.json")

    if os.path.isdir(services_dir) and os.path.exists(target_json):
        for name in sorted(os.listdir(services_dir)):
            cargo_toml = os.path.join(services_dir, name, "Cargo.toml")
            if not os.path.exists(cargo_toml):
                continue
            print(f"\n--- Building {name}.k ---")
            cmd = ["cargo", "build", "-p", f"{name}-k",
                   "--target", target_json]
            if release:
                cmd.append("--release")
            run(cmd, cwd=root)

    # Step 3: Assemble ESP image
    print("\n--- Assembling system image ---")
    mkimage = os.path.join(root, "scripts", "mkimage.py")
    run([sys.executable, mkimage], cwd=root)

    # Step 4: Build GPT disk image (if staging dir exists from fetch_packages.py)
    staging_dir = os.path.join(root, "target", "staging")
    if os.path.isdir(staging_dir) or "--disk" in sys.argv:
        print("\n--- Building GPT disk image ---")
        mkdisk = os.path.join(root, "scripts", "mkdisk.py")
        run([sys.executable, mkdisk], cwd=root)

    print("\n=== Build complete ===")


def run(cmd, cwd):
    result = subprocess.run(cmd, cwd=cwd)
    if result.returncode != 0:
        print(f"Error: command failed with code {result.returncode}")
        sys.exit(1)


if __name__ == "__main__":
    main()
