import os
import sys
import subprocess
import shutil

def find_qemu():
    # 1. Check user specified path
    user_path = r"D:\qemu\qemu-system-x86_64.exe"
    if os.path.exists(user_path):
        return user_path

    # 2. Check PATH
    qemu = shutil.which("qemu-system-x86_64")
    if qemu:
        return qemu

    print("Error: QEMU not found at D:\\qemu or in PATH")
    sys.exit(1)

def find_ovmf():
    # Check QEMU share directory for EDK2 firmware
    paths = [
        r"D:\qemu\share\edk2-x86_64-code.fd",
        r"D:\qemu\edk2-x86_64-code.fd",
    ]
    for p in paths:
        if os.path.exists(p):
            return p
    print("Error: OVMF/EDK2 firmware not found")
    sys.exit(1)

def main():
    qemu_exe = find_qemu()
    ovmf = find_ovmf()
    efi_file = sys.argv[1]

    # Create EFI partition structure: /EFI/BOOT/BOOTX64.EFI
    build_dir = os.path.dirname(efi_file)
    esp_dir = os.path.join(build_dir, "esp")
    boot_dir = os.path.join(esp_dir, "EFI", "BOOT")

    if os.path.exists(esp_dir):
        shutil.rmtree(esp_dir)
    os.makedirs(boot_dir)

    shutil.copy(efi_file, os.path.join(boot_dir, "BOOTX64.EFI"))

    cmd = [
        qemu_exe,
        "-nodefaults",
        "-vga", "std",
        "-machine", "q35,accel=tcg",
        "-m", "256M",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
        "-drive", f"format=raw,file=fat:rw:{esp_dir}",
        # VirtIO-net with user-mode networking (OVMF provides SNP driver)
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,netdev=net0",
        "-serial", "stdio",
        "-display", "gtk",
    ]

    print(f"Running: {' '.join(cmd)}")
    subprocess.run(cmd)

if __name__ == "__main__":
    main()
