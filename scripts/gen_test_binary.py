#!/usr/bin/env python3
"""Generate a minimal x86_64 Linux ELF binary for testing."""

import struct

# ELF header (64 bytes)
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

# Entry point at 0x400078 (right after headers)
entry = 0x400078
phoff = 0x40
shoff = 0

elf_header += struct.pack('<Q', entry)
elf_header += struct.pack('<Q', phoff)
elf_header += struct.pack('<Q', shoff)
elf_header += struct.pack('<I', 0)
elf_header += struct.pack('<H', 64)
elf_header += struct.pack('<H', 56)
elf_header += struct.pack('<H', 1)
elf_header += struct.pack('<H', 0)
elf_header += struct.pack('<H', 0)
elf_header += struct.pack('<H', 0)

# Program header - PT_LOAD covering entire file
prog_header = bytearray([
    0x01, 0x00, 0x00, 0x00,  # PT_LOAD
    0x05, 0x00, 0x00, 0x00,  # PF_R | PF_X
])
prog_header += struct.pack('<Q', 0)
prog_header += struct.pack('<Q', 0x400000)
prog_header += struct.pack('<Q', 0x400000)
prog_header += struct.pack('<Q', 0x200)
prog_header += struct.pack('<Q', 0x200)
prog_header += struct.pack('<Q', 0x1000)

# Code at offset 0x78
code = bytearray([
    # sys_write(1, msg, 6)
    0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00,  # mov rax, 1
    0x48, 0xc7, 0xc7, 0x01, 0x00, 0x00, 0x00,  # mov rdi, 1
    0x48, 0x8d, 0x35, 0x14, 0x00, 0x00, 0x00,  # lea rsi, [rip+0x14]
    0x48, 0xc7, 0xc2, 0x06, 0x00, 0x00, 0x00,  # mov rdx, 6
    0x0f, 0x05,                                # syscall
    # sys_exit(0)
    0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00,  # mov rax, 60
    0x48, 0x31, 0xff,                          # xor rdi, rdi
    0x0f, 0x05,                                # syscall
    # data: "hello\n"
    0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x0a,
])

# Build final binary
binary = elf_header + prog_header + code
binary += b'\x00' * (512 - len(binary))  # pad to 512 bytes

with open('target/test_hello', 'wb') as f:
    f.write(binary)

print(f"Generated test_hello: {len(binary)} bytes, entry=0x{entry:x}")
