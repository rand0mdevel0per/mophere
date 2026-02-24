import os
import sys
import subprocess
import shutil

def find_qemu():
    user_path = r"D:\qemu\qemu-system-x86_64.exe"
    if os.path.exists(user_path):
        return user_path
    qemu = shutil.which("qemu-system-x86_64")
    if qemu:
        return qemu
    print("Error: QEMU not found at D:\\qemu or in PATH")
    sys.exit(1)

def find_ovmf():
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
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    # Use pre-built ESP from mkimage.py if available, else fall back to arg
    esp_dir = os.path.join(root, "target", "esp")
    if not os.path.isdir(esp_dir):
        if len(sys.argv) < 2:
            print("Error: No ESP dir found. Run build.py first, or pass .efi path.")
            sys.exit(1)
        # Legacy mode: build ESP from .efi argument
        efi_file = sys.argv[1]
        build_dir = os.path.dirname(efi_file)
        esp_dir = os.path.join(build_dir, "esp")
        boot_dir = os.path.join(esp_dir, "EFI", "BOOT")
        if os.path.exists(esp_dir):
            shutil.rmtree(esp_dir)
        os.makedirs(boot_dir)
        shutil.copy(efi_file, os.path.join(boot_dir, "BOOTX64.EFI"))

    # Check for GPT disk image (has AHCI + ext4 partition)
    disk_img = os.path.join(root, "target", "mophere-disk.img")
    use_disk = os.path.exists(disk_img) and "--no-disk" not in sys.argv

    cmd = [
        qemu_exe,
        "-nodefaults",
        "-vga", "std",
        "-machine", "q35,accel=tcg",
        "-m", "256M",
        "-smp", "4",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
        "-drive", f"format=raw,file=fat:rw:{esp_dir}",
    ]

    if use_disk:
        # Attach disk image via AHCI for ext4 partition access
        cmd += [
            "-drive", f"id=disk0,if=none,format=raw,file={disk_img}",
            "-device", "ahci,id=ahci0",
            "-device", "ide-hd,drive=disk0,bus=ahci0.0",
        ]
        print(f"AHCI disk: {disk_img}")

    cmd += [
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,netdev=net0",
        "-serial", "stdio",
        "-display", "gtk",
    ]

    print(f"Running: {' '.join(cmd)}")
    subprocess.run(cmd)

if __name__ == "__main__":
    main()
