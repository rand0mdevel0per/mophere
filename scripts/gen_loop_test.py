#!/usr/bin/env python3
"""Generate a minimal x86_64 Linux ELF that just loops forever."""

import struct

# ELF header
elf_header = bytearray([
    0x7f, 0x45, 0x4c, 0x46,  # magic
    0x02,                     # 64-bit
    0x01,                     # little endian
    0x01,                     # ELF version
    0x00,                     # System V ABI
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  # padding
    0x02, 0x00,              # executable
    0x3e, 0x00,              # x86-64
    0x01, 0x00, 0x00, 0x00,  # version
])

entry = 0x400078
phoff = 0x40
elf_header += struct.pack('<Q', entry)
elf_header += struct.pack('<Q', phoff)
elf_header += struct.pack('<Q', 0)  # shoff
elf_header += struct.pack('<I', 0)  # flags
elf_header += struct.pack('<H', 64)  # ehsize
elf_header += struct.pack('<H', 56)  # phentsize
elf_header += struct.pack('<H', 1)   # phnum
elf_header += struct.pack('<H', 0)   # shentsize
elf_header += struct.pack('<H', 0)   # shnum
elf_header += struct.pack('<H', 0)   # shstrndx

# Program header
prog_header = bytearray([
    0x01, 0x00, 0x00, 0x00,  # PT_LOAD
    0x05, 0x00, 0x00, 0x00,  # PF_R | PF_X
])
prog_header += struct.pack('<Q', 0)         # p_offset
prog_header += struct.pack('<Q', 0x400000)  # p_vaddr
prog_header += struct.pack('<Q', 0x400000)  # p_paddr
prog_header += struct.pack('<Q', 0x200)     # p_filesz
prog_header += struct.pack('<Q', 0x200)     # p_memsz
prog_header += struct.pack('<Q', 0x1000)    # p_align

# Code: infinite loop
code = bytearray([
    0xeb, 0xfe,  # jmp $-2 (infinite loop)
])

binary = elf_header + prog_header + code
binary += b'\x00' * (512 - len(binary))

with open('target/loop_test', 'wb') as f:
    f.write(binary)

print(f"Generated loop_test: {len(binary)} bytes, entry=0x{entry:x}")
