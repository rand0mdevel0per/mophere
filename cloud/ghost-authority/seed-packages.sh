#!/bin/bash
# Seed all Mophere OS packages into the ghost-authority CF Worker
# Usage: ./seed-packages.sh [BASE_URL] [ADMIN_TOKEN]
#
# For local dev:   ./seed-packages.sh http://localhost:8787 test-token
# For production:  ./seed-packages.sh https://ghost.mophere.dev $ADMIN_TOKEN

BASE="${1:-http://localhost:8787}"
TOKEN="${2:-test-token}"

publish() {
  local name="$1" ver="$2" desc="$3" cat="$4" deps="$5" files="$6" size="$7"
  curl -s -X POST "$BASE/api/admin/packages" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
      \"name\": \"$name\",
      \"version\": \"$ver\",
      \"description\": \"$desc\",
      \"category\": \"$cat\",
      \"dependencies\": [$deps],
      \"files\": [$files],
      \"size_bytes\": $size
    }" | head -c 120
  echo ""
}

echo "=== Seeding Mophere packages to $BASE ==="

# L0 — Kernel subsystems
publish "mophere-l0"    "0.1.0" "Kernel core (scheduler, MPMC, memory)"     "kernel"    "" "\"/boot/l0.bin\"" 65536
publish "scheduler"     "0.1.0" "Process scheduler"                          "kernel"    "\"mophere-l0\"" "\"/lib/scheduler.ko\"" 8192
publish "mpmc"          "0.1.0" "Multi-producer multi-consumer IPC router"   "kernel"    "\"mophere-l0\"" "\"/lib/mpmc.ko\"" 4096
publish "iommu"         "0.1.0" "IOMMU memory protection"                    "kernel"    "\"mophere-l0\"" "\"/lib/iommu.ko\"" 4096
publish "numa"          "0.1.0" "NUMA-aware scheduler"                       "kernel"    "\"scheduler\"" "\"/lib/numa.ko\"" 4096
publish "watchdog"      "0.1.0" "Hardware watchdog system"                   "kernel"    "\"mophere-l0\"" "\"/lib/watchdog.ko\"" 2048
publish "container-rt"  "0.1.0" "Container runtime (L0 segments)"            "kernel"    "\"mophere-l0\",\"iommu\"" "\"/lib/container-rt.ko\"" 16384
publish "acpi"          "0.1.0" "ACPI power management"                      "kernel"    "\"mophere-l0\"" "\"/lib/acpi.ko\"" 8192
publish "security-shim" "0.1.0" "Security verification shim"                 "kernel"    "\"mophere-l0\"" "\"/lib/security-shim.ko\"" 4096

# L1 — Core services
publish "mophere-l1"    "0.1.0" "Service mesh framework"                     "system"    "\"mophere-l0\"" "\"/lib/l1.so\"" 32768
publish "ioutils"       "0.1.0" "Framebuffer console + keyboard I/O"         "system"    "\"mophere-l1\"" "\"/lib/ioutils.ko\"" 16384
publish "fsdriver"      "0.1.0" "Filesystem aggregator service"              "system"    "\"mophere-l1\"" "\"/lib/fsdriver.ko\"" 8192
publish "ramfs"         "0.1.0" "In-memory filesystem provider"              "system"    "\"fsdriver\"" "\"/lib/ramfs.ko\"" 4096
publish "vfs"           "0.1.0" "Virtual filesystem manager"                 "system"    "\"fsdriver\"" "\"/lib/vfs.ko\"" 8192
publish "phered"        "0.1.0" "Service registry + capability manager"      "system"    "\"mophere-l1\"" "\"/lib/phered.ko\"" 8192
publish "mreg"          "0.1.0" "M-Registry configuration store"             "system"    "\"mophere-l1\"" "\"/lib/mreg.ko\"" 8192
publish "mosh"          "0.1.0" "Mophere interactive shell"                  "system"    "\"ioutils\",\"fsdriver\"" "\"/bin/mosh\"" 32768
publish "mpkg"          "0.1.0" "Package manager"                            "system"    "\"mreg\",\"fsdriver\"" "\"/bin/mpkg\"" 16384
publish "dman"          "0.1.0" "Service manager (systemd-like)"             "system"    "\"phered\"" "\"/bin/dman\"" 8192
publish "login"         "0.1.0" "Login service + session management"         "system"    "\"ioutils\"" "\"/lib/login.ko\"" 4096
publish "privmgr"       "0.1.0" "Privilege manager (su/sudo/passwd)"         "system"    "\"login\"" "\"/lib/privmgr.ko\"" 4096

# L1 — Network + security
publish "ghost"         "0.1.0" "Certificate revocation sync client"         "security"  "" "\"/lib/ghost.ko\"" 4096
publish "tofu"          "0.1.0" "Trust-on-first-use certificate cache"       "security"  "" "\"/lib/tofu.ko\"" 4096
publish "netstack"      "0.1.0" "TCP/IP network stack (smoltcp)"             "network"   "\"mophere-l1\"" "\"/lib/netstack.ko\"" 32768
publish "loopback"      "0.1.0" "Loopback network provider"                 "network"   "\"netstack\"" "\"/lib/loopback.ko\"" 2048
publish "snp"           "0.1.0" "UEFI SNP network device driver"            "network"   "\"netstack\"" "\"/lib/snp.ko\"" 8192

# L1 — Containers + compat
publish "cinitd"        "0.1.0" "Container init daemon (OCI runtime)"        "container" "\"container-rt\"" "\"/bin/cinitd\"" 16384
publish "podctl"        "0.1.0" "Container management CLI"                   "container" "\"cinitd\"" "\"/bin/podctl\"" 8192
publish "rump-compat"   "0.1.0" "NetBSD Rump Kernel compat layer"           "compat"    "" "\"/lib/rump-compat.ko\"" 16384
publish "dde-compat"    "0.1.0" "Linux DDE compat layer"                    "compat"    "" "\"/lib/dde-compat.ko\"" 16384

# Libraries
publish "mophere-core"  "0.1.0" "Core type definitions + constants"          "lib"       "" "\"/lib/mophere-core.a\"" 4096
publish "mophere-vfs"   "0.1.0" "VFS permission + inode layer"              "lib"       "" "\"/lib/mophere-vfs.a\"" 4096

# Extra packages (not pre-installed)
publish "openssh"       "0.1.0" "Secure shell client and server"             "network"   "\"netstack\",\"tofu\"" "\"/bin/ssh\",\"/bin/sshd\",\"/etc/ssh/sshd_config\"" 65536
publish "nano"          "0.1.0" "Simple text editor"                         "util"      "\"ioutils\"" "\"/bin/nano\"" 16384
publish "htop"          "0.1.0" "Interactive process viewer"                 "util"      "\"ioutils\"" "\"/bin/htop\"" 8192
publish "git"           "0.1.0" "Distributed version control"                "dev"       "\"netstack\"" "\"/bin/git\"" 131072
publish "make"          "0.1.0" "Build automation tool"                      "dev"       "" "\"/bin/make\"" 32768
publish "gcc"           "0.1.0" "GNU C compiler (cross-compiled)"            "dev"       "\"make\"" "\"/bin/gcc\",\"/lib/libgcc.a\"" 524288
publish "python"        "0.1.0" "Python 3 interpreter (micropython)"         "dev"       "" "\"/bin/python3\"" 262144
publish "lua"           "0.1.0" "Lua 5.4 interpreter"                        "dev"       "" "\"/bin/lua\"" 65536
publish "nmap"          "0.1.0" "Network scanner"                            "security"  "\"netstack\"" "\"/bin/nmap\"" 32768
publish "wireguard"     "0.1.0" "WireGuard VPN"                              "network"   "\"netstack\"" "\"/bin/wg\",\"/lib/wireguard.ko\"" 32768

echo ""
echo "=== Done: $(echo 40) packages seeded ==="
