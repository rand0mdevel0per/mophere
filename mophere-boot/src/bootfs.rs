//! Boot partition reader — maps UEFI FAT32 boot volume into VFS at /boot/
//!
//! Uses raw FFI to EFI_SIMPLE_FILE_SYSTEM_PROTOCOL + EFI_FILE_PROTOCOL.
//! Reads files during boot and copies them into the RamFs-backed VFS.

use mophere_l1::vfs::VfsManager;
use core::ffi::c_void;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use alloc::format;

const EFI_SUCCESS: usize = 0;

/// EFI_SIMPLE_FILE_SYSTEM_PROTOCOL GUID
/// {964E5B22-6459-11D2-8E39-00A0C969723B}
const SFS_GUID: uefi::Guid = uefi::Guid::from_bytes([
    0x22, 0x5B, 0x4E, 0x96,
    0x59, 0x64,
    0xD2, 0x11,
    0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
]);

/// EFI_FILE_PROTOCOL vtable layout (offsets in pointer-sized units)
/// 0: Revision
/// 1: Open
/// 2: Close
/// 3: Delete
/// 4: Read
/// 5: Write
/// 6: GetPosition
/// 7: SetPosition
/// 8: GetInfo
/// 9: SetInfo
/// 10: Flush

/// EFI_FILE_INFO GUID (for GetInfo)
const FILE_INFO_GUID: [u8; 16] = [
    0x25, 0x73, 0x41, 0x09,
    0x6A, 0x00,
    0xD2, 0x11,
    0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
];

const EFI_FILE_MODE_READ: u64 = 0x0000000000000001;
const EFI_FILE_DIRECTORY: u64 = 0x0000000000000010;

/// Read the UEFI boot partition and populate /boot/ in VFS.
/// Returns number of files copied.
pub fn populate_boot_vfs(raw_st: *const c_void, vfs: &VfsManager) -> usize {
    let sfs = match locate_sfs(raw_st) {
        Some(p) => p,
        None => {
            log::warn!("bootfs: SimpleFileSystem not found");
            return 0;
        }
    };

    let root = match open_volume(sfs) {
        Some(r) => r,
        None => {
            log::warn!("bootfs: failed to open volume");
            return 0;
        }
    };

    let _ = vfs.mkdir("/boot");
    let count = read_dir_recursive(root, "/boot", vfs, 0);
    close_file(root);
    log::info!("bootfs: mapped {} files to /boot/", count);
    count
}

fn locate_sfs(raw_st: *const c_void) -> Option<*mut c_void> {
    unsafe {
        let st_raw = raw_st as *const u8;
        let bs_ptr = core::ptr::read_unaligned(st_raw.add(0x60) as *const *const u8);

        type LocateProtocolFn = unsafe extern "efiapi" fn(
            *const uefi::Guid, *const c_void, *mut *mut c_void,
        ) -> usize;

        let locate: LocateProtocolFn =
            core::mem::transmute(core::ptr::read_unaligned(bs_ptr.add(0x140) as *const usize));

        let mut iface: *mut c_void = core::ptr::null_mut();
        let status = locate(&SFS_GUID, core::ptr::null(), &mut iface);
        if status == EFI_SUCCESS && !iface.is_null() {
            Some(iface)
        } else {
            None
        }
    }
}

fn open_volume(sfs: *mut c_void) -> Option<*mut c_void> {
    unsafe {
        // SFS vtable: [Revision, OpenVolume]
        let vtable = sfs as *const *const u8;
        type OpenVolumeFn = unsafe extern "efiapi" fn(*mut c_void, *mut *mut c_void) -> usize;
        let open_vol: OpenVolumeFn = core::mem::transmute(
            core::ptr::read_unaligned(vtable.add(1) as *const usize),
        );
        let mut root: *mut c_void = core::ptr::null_mut();
        let status = open_vol(sfs, &mut root);
        if status == EFI_SUCCESS && !root.is_null() {
            Some(root)
        } else {
            None
        }
    }
}

fn close_file(file: *mut c_void) {
    unsafe {
        let vtable = file as *const *const u8;
        type CloseFn = unsafe extern "efiapi" fn(*mut c_void) -> usize;
        let close: CloseFn = core::mem::transmute(
            core::ptr::read_unaligned(vtable.add(2) as *const usize),
        );
        close(file);
    }
}

fn open_child(parent: *mut c_void, name_utf16: &[u16]) -> Option<*mut c_void> {
    unsafe {
        let vtable = parent as *const *const u8;
        type OpenFn = unsafe extern "efiapi" fn(
            *mut c_void, *mut *mut c_void, *const u16, u64, u64,
        ) -> usize;
        let open: OpenFn = core::mem::transmute(
            core::ptr::read_unaligned(vtable.add(1) as *const usize),
        );
        let mut child: *mut c_void = core::ptr::null_mut();
        let status = open(parent, &mut child, name_utf16.as_ptr(), EFI_FILE_MODE_READ, 0);
        if status == EFI_SUCCESS && !child.is_null() {
            Some(child)
        } else {
            None
        }
    }
}

fn read_file_contents(file: *mut c_void) -> Vec<u8> {
    unsafe {
        let vtable = file as *const *const u8;
        type ReadFn = unsafe extern "efiapi" fn(*mut c_void, *mut usize, *mut u8) -> usize;
        let read: ReadFn = core::mem::transmute(
            core::ptr::read_unaligned(vtable.add(4) as *const usize),
        );
        let mut result = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024]; // 64KB chunks
        loop {
            let mut size = chunk.len();
            let status = read(file, &mut size, chunk.as_mut_ptr());
            if status != EFI_SUCCESS || size == 0 {
                break;
            }
            result.extend_from_slice(&chunk[..size]);
            if size < chunk.len() {
                break; // EOF
            }
        }
        result
    }
}

/// Read a directory entry from an open directory handle.
/// Returns (name, is_dir, file_size) or None if no more entries.
fn read_dir_entry(dir: *mut c_void, buf: &mut [u8]) -> Option<(String, bool, u64)> {
    unsafe {
        let vtable = dir as *const *const u8;
        type ReadFn = unsafe extern "efiapi" fn(*mut c_void, *mut usize, *mut u8) -> usize;
        let read: ReadFn = core::mem::transmute(
            core::ptr::read_unaligned(vtable.add(4) as *const usize),
        );
        let mut size = buf.len();
        let status = read(dir, &mut size, buf.as_mut_ptr());
        if status != EFI_SUCCESS || size == 0 {
            return None;
        }

        // EFI_FILE_INFO layout:
        // u64 Size, u64 FileSize, u64 PhysicalSize, EFI_TIME Create/Access/Modify (3x16 bytes),
        // u64 Attribute, CHAR16[] FileName
        // Offset of Attribute = 8 + 8 + 8 + 48 = 72
        // Offset of FileName = 72 + 8 = 80
        let file_size = u64::from_le_bytes(buf[8..16].try_into().unwrap_or([0; 8]));
        let attr = u64::from_le_bytes(buf[72..80].try_into().unwrap_or([0; 8]));
        let is_dir = (attr & EFI_FILE_DIRECTORY) != 0;

        // Read UTF-16LE filename starting at offset 80
        let name_bytes = &buf[80..size];
        let mut name = String::new();
        let mut i = 0;
        while i + 1 < name_bytes.len() {
            let ch = u16::from_le_bytes([name_bytes[i], name_bytes[i + 1]]);
            if ch == 0 { break; }
            if ch < 0x80 {
                name.push(ch as u8 as char);
            }
            i += 2;
        }

        if name.is_empty() || name == "." || name == ".." {
            // Skip . and .. but signal "try again"
            return Some((String::new(), false, 0));
        }

        Some((name, is_dir, file_size))
    }
}

fn str_to_utf16(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0); // null terminate
    v
}

fn read_dir_recursive(dir: *mut c_void, vfs_path: &str, vfs: &VfsManager, depth: usize) -> usize {
    if depth > 4 { return 0; } // limit recursion
    let mut count = 0usize;
    let mut info_buf = vec![0u8; 1024];

    loop {
        match read_dir_entry(dir, &mut info_buf) {
            None => break,
            Some((name, _, _)) if name.is_empty() => continue, // . or ..
            Some((name, is_dir, _file_size)) => {
                let child_vfs = if vfs_path == "/" {
                    format!("/{}", name)
                } else {
                    format!("{}/{}", vfs_path, name)
                };

                let name_utf16 = str_to_utf16(&name);
                if is_dir {
                    let _ = vfs.mkdir(&child_vfs);
                    if let Some(child) = open_child(dir, &name_utf16) {
                        count += read_dir_recursive(child, &child_vfs, vfs, depth + 1);
                        close_file(child);
                    }
                } else {
                    if let Some(child) = open_child(dir, &name_utf16) {
                        let data = read_file_contents(child);
                        if !data.is_empty() {
                            let _ = vfs.write_file(&child_vfs, &data);
                        } else {
                            let _ = vfs.write_file(&child_vfs, &[]);
                        }
                        close_file(child);
                        count += 1;
                    }
                }
            }
        }
    }
    count
}
