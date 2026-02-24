//! MPMC syscall trampoline functions
//! These functions are mapped to negative address space and handle syscall forwarding to L1 services

use crate::mpmc::MpmcRouter;
use blake3::Hasher;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use spin::Mutex;

type HmacSha256 = Hmac<Sha256>;

/// Global MPMC router reference for syscall trampoline
static MPMC_ROUTER: Mutex<Option<&'static MpmcRouter>> = Mutex::new(None);

/// Initialize the global MPMC router reference (called during boot)
pub fn init_mpmc_router(router: &'static MpmcRouter) {
    *MPMC_ROUTER.lock() = Some(router);
}

/// Syscall request structure sent via MPMC
#[repr(C)]
pub struct SyscallRequest {
    pub nr: u64,
    pub a1: u64,
    pub a2: u64,
    pub a3: u64,
    pub a4: u64,
    pub a5: u64,
    pub a6: u64,
}

/// MPMC envelope structure (72 bytes)
#[repr(C)]
pub struct Envelope {
    pub service_id: u64,
    pub ptr: *const u8,
    pub size: usize,
    pub hash: [u8; 32],
    pub hmac: [u8; 32],
}

/// Get HMAC key for a service
fn get_service_hmac_key(service_id: u64) -> [u8; 32] {
    let router = MPMC_ROUTER.lock();
    if let Some(r) = *router {
        if let Some(key) = r.service_key(service_id) {
            return *key;
        }
    }
    [0u8; 32] // Return zero key if not found (will fail HMAC verification)
}

/// Allocate shared memory in negative address space
unsafe fn allocate_shared_memory(size: usize) -> *mut u8 {
    // TODO: implement proper negative space allocation
    // For now, use regular heap allocation
    let layout = core::alloc::Layout::from_size_align_unchecked(size, 8);
    alloc::alloc::alloc(layout)
}

/// Send request via MPMC queue
unsafe fn send_mpmc_request(service_id: u64, request: &SyscallRequest) -> isize {
    // 1. Allocate shared memory for request
    let size = core::mem::size_of::<SyscallRequest>();
    let shared_ptr = allocate_shared_memory(size);
    if shared_ptr.is_null() {
        return -12; // ENOMEM
    }

    // 2. Copy request to shared memory
    core::ptr::copy_nonoverlapping(
        request as *const SyscallRequest as *const u8,
        shared_ptr,
        size,
    );

    // 3. Compute BLAKE3 hash of payload
    let payload_slice = core::slice::from_raw_parts(shared_ptr, size);
    let mut hasher = Hasher::new();
    hasher.update(payload_slice);
    let hash_output = hasher.finalize();
    let hash: [u8; 32] = *hash_output.as_bytes();

    // 4. Compute HMAC-SHA256 of hash (not payload!)
    let hmac_key = get_service_hmac_key(service_id);
    let mut mac = HmacSha256::new_from_slice(&hmac_key)
        .expect("HMAC key length error");
    mac.update(&hash);
    let hmac_result = mac.finalize();
    let hmac: [u8; 32] = hmac_result.into_bytes().into();

    // 5. Construct envelope
    let envelope = Envelope {
        service_id,
        ptr: shared_ptr,
        size,
        hash,
        hmac,
    };

    // 6. Send via MPMC queue
    send_envelope_to_mpmc(&envelope);

    // 7. Wait for response
    wait_for_response(service_id)
}

/// Send envelope to MPMC queue
fn send_envelope_to_mpmc(envelope: &Envelope) {
    // Convert syscall envelope to standard MPMC envelope format
    use crate::mpmc::Envelope as MpmcEnvelope;
    use mophere_core::types::{Pid, Signature};

    // Serialize the syscall envelope to bytes
    let payload = unsafe {
        let ptr = envelope as *const Envelope as *const u8;
        let size = core::mem::size_of::<Envelope>();
        core::slice::from_raw_parts(ptr, size).to_vec()
    };

    let mpmc_envelope = MpmcEnvelope {
        sender: Pid(0), // Kernel PID
        service_id: envelope.service_id,
        opcode: 0xFF, // Special opcode for syscall requests
        payload,
        signature: Signature::S1,
        hmac: envelope.hmac,
    };

    let router = MPMC_ROUTER.lock();
    if let Some(r) = *router {
        let _ = r.push(mpmc_envelope);
    }
}

/// Wait for response from service
fn wait_for_response(service_id: u64) -> isize {
    let router = MPMC_ROUTER.lock();
    if let Some(r) = *router {
        if let Some(response_queue) = r.response_queue(service_id) {
            drop(router); // Release lock while waiting

            // Poll for response (blocking)
            loop {
                if let Some(envelope) = response_queue.pop() {
                    // Extract return value from payload
                    if envelope.payload.len() >= 8 {
                        let ret = i64::from_le_bytes([
                            envelope.payload[0], envelope.payload[1],
                            envelope.payload[2], envelope.payload[3],
                            envelope.payload[4], envelope.payload[5],
                            envelope.payload[6], envelope.payload[7],
                        ]);
                        return ret as isize;
                    }
                    return -22; // -EINVAL
                }
                core::hint::spin_loop();
            }
        }
    }
    -38 // -ENOSYS
}

/// MPMC send function for sys_read (mapped to NEG_SYS_READ)
#[no_mangle]
pub extern "C" fn mpmc_sys_read(fd: i32, buf: *mut u8, count: usize) -> isize {
    let request = SyscallRequest {
        nr: 0, // SYS_READ
        a1: fd as u64,
        a2: buf as u64,
        a3: count as u64,
        a4: 0,
        a5: 0,
        a6: 0,
    };
    unsafe { send_mpmc_request(2, &request) } // service_id=2 (fsdriver.k)
}

/// MPMC send function for sys_write (mapped to NEG_SYS_WRITE)
#[no_mangle]
pub extern "C" fn mpmc_sys_write(fd: i32, buf: *const u8, count: usize) -> isize {
    let request = SyscallRequest {
        nr: 1, // SYS_WRITE
        a1: fd as u64,
        a2: buf as u64,
        a3: count as u64,
        a4: 0,
        a5: 0,
        a6: 0,
    };
    unsafe { send_mpmc_request(2, &request) }
}

/// MPMC send function for sys_open (mapped to NEG_SYS_OPEN)
#[no_mangle]
pub extern "C" fn mpmc_sys_open(path: *const u8, flags: i32, mode: u32) -> isize {
    let request = SyscallRequest {
        nr: 2, // SYS_OPEN
        a1: path as u64,
        a2: flags as u64,
        a3: mode as u64,
        a4: 0,
        a5: 0,
        a6: 0,
    };
    unsafe { send_mpmc_request(2, &request) }
}

/// MPMC send function for sys_close (mapped to NEG_SYS_CLOSE)
#[no_mangle]
pub extern "C" fn mpmc_sys_close(fd: i32) -> isize {
    let request = SyscallRequest {
        nr: 3, // SYS_CLOSE
        a1: fd as u64,
        a2: 0,
        a3: 0,
        a4: 0,
        a5: 0,
        a6: 0,
    };
    unsafe { send_mpmc_request(2, &request) }
}
