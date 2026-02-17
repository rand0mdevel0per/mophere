# Mophere OS Technical Specification

**Version**: 1.0.0-draft  
**Date**: February 08, 2026  
**Status**: Pre-Implementation Specification  
**Authors**: Mophere OS Foundation  
**License**: MIT  

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Architecture Overview](#2-architecture-overview)
3. [Core Mechanisms](#3-core-mechanisms)
4. [L1 Service Framework](#4-l1-service-framework)
5. [Watchdog and Reliability](#5-watchdog-and-reliability)
6. [Hardware Integration](#6-hardware-integration)
7. [Configuration Management](#7-configuration-management)
8. [Container Support](#8-container-support)
9. [Real-Time Support](#9-real-time-support)
10. [Security Model](#10-security-model)
11. [Power Management](#11-power-management)
12. [File System and VFS](#12-file-system-and-vfs)
13. [Shell and User Interface](#13-shell-and-user-interface)
14. [Implementation Roadmap](#14-implementation-roadmap)
15. [Appendices](#15-appendices)

---

## 1. Executive Summary

### 1.1 Design Philosophy

Mophere OS is built on four fundamental principles:

1. **Microservices-Oriented Operating System**
   - Every system function is an independent L1 service (like Kubernetes Pods)
   - Services are isolated, scalable, and self-healing
   - No monolithic kernel - minimal L0 coordinates everything

2. **Zero-Copy Communication Everywhere**
   - Shadow PID space enables pointer-based IPC
   - Negative address space for shared memory mappings
   - No data copying across process boundaries
   - Sub-100ns IPC latency (vs 2μs in traditional microkernels)

3. **Signature-Based Trust Chain**
   - S1/S2/S3/S4 signature hierarchy replaces privilege rings
   - Bootloader → L0 → Phered → L1 Services form trust chain
   - Certificate revocation with distributed verification
   - **L2 processes optional signing** (S3/S4 or unsigned)

4. **Cloud-Native DNA**
   - Built for containers from day one (PID segment isolation)
   - Horizontal scaling through pool services (HPA)
   - Declarative configuration (M-Registry)
   - Plan 9-inspired service mounting

### 1.2 Core Differences from Existing OSes

| Aspect | Traditional OS | Mophere OS |
|--------|---------------|------------|
| **Modularity** | Monolithic or isolated processes | Independent L1 services |
| **IPC** | Copy-based syscalls | Zero-copy shadow PID |
| **Trust Model** | Ring 0/3 + capabilities | Signature hierarchy |
| **Configuration** | Text files or binary registry | M-Registry (B-Link + MVCC) |
| **Containers** | Namespaces (heavyweight) | PID segments (lightweight) |
| **Drivers** | Kernel modules or user processes | Signed L1 services with PCIe passthrough |
| **Fault Tolerance** | Process restart or kernel panic | Auto-scaling + Watchdog hierarchy |

### 1.3 Target Scenarios

- **Cloud Infrastructure**: Hypervisor replacement with better isolation and performance
- **Container Orchestration**: Run 1000+ containers with <1% overhead (vs 5% in Linux)
- **Edge Computing**: Secure service mesh for IoT gateways
- **Real-Time Systems**: <200μs audio/video latency through PCIe passthrough
- **Development Workstations**: POSIX compatibility layer for legacy software

### 1.4 Key Innovations

1. **Shadow PID Space**: PID 2^63~2^64 reserved for IPC, enabling zero-copy without page table overhead
2. **Negative Address Space**: Addresses < 0 map to peer's memory, unified with positive space
3. **MPMC Queue with HMAC**: All L1→L0 communication through one lockless channel
4. **Pool Services**: Auto-scaling L1 services monitored by L0 Watchers (Kubernetes-style HPA)
5. **Service Mounting**: Plan 9-like VFS where everything is a mountable service
6. **Immutable Send**: Ownership transfer with readonly marking for safe zero-copy

---

## 2. Architecture Overview

### 2.1 Three-Layer Model

```
┌─────────────────────────────────────────────────────────────────┐
│  L2: User Processes                                             │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │ • POSIX programs (via vfs-compat.k compatibility layer)   │  │
│  │ • Native Mophere programs (direct service calls)          │  │
│  │ • Containers (PID segment isolation)                      │  │
│  │ • Signing: Optional (S3/S4 or unsigned)                   │  │
│  └───────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                    ↕ (IPC via negative address space)
┌─────────────────────────────────────────────────────────────────┐
│  L1: Service Mesh (Signed .k modules, Ring 3 privileged)       │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │ Core Services (S1 signature)                              │  │
│  │ • phered.k         - Service registry, on-demand loading  │  │
│  │ • rtbhandler.k     - Interrupt dispatcher pool            │  │
│  │ • l2handler.k      - L2 request broker with HPA           │  │
│  │ • acpihandler.k    - Power management                     │  │
│  │ • pheresock.k      - Socket as memmap                     │  │
│  ├───────────────────────────────────────────────────────────┤  │
│  │ Storage & FS (S1/S2 signature)                            │  │
│  │ • fsdriver.k       - File system driver                   │  │
│  │ • vfs-compat.k     - POSIX VFS compatibility layer        │  │
│  ├───────────────────────────────────────────────────────────┤  │
│  │ Network (S2 signature)                                    │  │
│  │ • netstack.k       - Network stack                        │  │
│  ├───────────────────────────────────────────────────────────┤  │
│  │ Hardware Drivers (S2 signature, PCIe passthrough)         │  │
│  │ • audiodriver.k    - Audio with DMA                       │  │
│  │ • gpudriver.k      - GPU driver                           │  │
│  │ • realtek.k        - Vendor-specific drivers              │  │
│  ├───────────────────────────────────────────────────────────┤  │
│  │ System Utilities (S1 signature)                           │  │
│  │ • ls.k, cat.k, grep.k - High-frequency commands           │  │
│  │ • coreutils.k      - Mid/low-frequency commands           │  │
│  │ • mosh.k           - Native shell backend                 │  │
│  ├───────────────────────────────────────────────────────────┤  │
│  │ Configuration & Security (S1 signature)                   │  │
│  │ • mpkg.k           - Package manager                      │  │
│  │ • ghost.k          - Certificate revocation sync          │  │
│  └───────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                    ↕ (MPMC queue + HMAC verification)
┌─────────────────────────────────────────────────────────────────┐
│  L0: Minimal Kernel (~50K LOC)                                  │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │ • Scheduler         - NUMA-aware, work-stealing           │  │
│  │ • Memory Manager    - Shadow PID, buddy allocator         │  │
│  │ • IOMMU Manager     - Hot/cold path separation            │  │
│  │ • MPMC Router       - Message queue with HMAC             │  │
│  │ • Watchdog System   - Multi-component self-healing        │  │
│  │ • Boot & Init       - Signature verification, TPM         │  │
│  │ • Watcher Pool      - Monitors L1 pool services           │  │
│  └───────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                    ↕ (Hardware abstraction)
┌─────────────────────────────────────────────────────────────────┐
│  Hardware Layer                                                 │
│  • CPU (Multi-core, NUMA)                                       │
│  • Memory (Physical RAM, IOMMU)                                 │
│  • PCIe Devices (Direct passthrough to L1)                      │
│  • TPM (Measured boot, attestation)                             │
│  • Hardware Watchdog Timer (Final failsafe)                     │
└─────────────────────────────────────────────────────────────────┘
```

### 2.2 Trust Chain

#### 2.2.1 Boot Sequence with Signature Verification

```
1. Power On
   ↓
2. Bootloader (UEFI/GRUB)
   • Verifies L0 kernel with Root Key (burned in firmware or TPM)
   • Root Key is hardcoded and never changes
   ↓
3. L0 Kernel Initialization
   • Initializes IOMMU (DMA protection BEFORE any code loads)
   • Creates protected memory region for core services
   • Disables all interrupts until rtbhandler.k is ready
   • Records hashes in TPM (measured boot for remote attestation)
   ↓
4. Load phered.k (Service Registry)
   • L0 verifies S1 signature of phered.k
   • Loads into protected memory region
   • Generates initial HMAC keys
   • phered.k can exit after registration - not persistent!
   ↓
5. Load Core L1 Services
   • phered.k (or L0 directly) loads rtbhandler.k, l2handler.k, etc.
   • Each service verified with S1/S2 signature
   • Service receives: service_id, HMAC key, MPMC channel
   • Interrupts enabled only after rtbhandler.k registers handlers
   ↓
6. System Ready
   • L1 services accept requests from L2
   • L2 processes can be unsigned or S3/S4 signed
```

#### 2.2.2 Signature Hierarchy

```
Root Key (Hardware/TPM)
  ↓ signs
┌──────────────────────────────────────────────────────┐
│ S1: System Core (Internal Use - Mophere Foundation)  │
│ • L0 kernel itself                                   │
│ • phered.k, rtbhandler.k, l2handler.k               │
│ • Core utilities: ls.k, cat.k, grep.k, coreutils.k  │
│ • System services: mpkg.k, ghost.k, acpihandler.k   │
│ Capabilities: All (kernel-level access)             │
└──────────────────────────────────────────────────────┘
  ↓ delegates to
┌──────────────────────────────────────────────────────┐
│ S2: Drivers & Critical Infrastructure                │
│ • Hardware drivers: audiodriver.k, gpudriver.k      │
│ • Network stack: netstack.k                         │
│ • File systems: fsdriver.k                          │
│ • Vendor drivers: realtek.k, nvidia.k               │
│ Capabilities: PCIe passthrough, DMA, hardware IRQ   │
└──────────────────────────────────────────────────────┘
  ↓ delegates to
┌──────────────────────────────────────────────────────┐
│ S3: Organizations & Trusted Software                 │
│ • Enterprise applications                            │
│ • Open-source projects (Firefox, Chromium, etc.)    │
│ • Development tools (compilers, IDEs)               │
│ Capabilities: File system, network, limited IPC     │
└──────────────────────────────────────────────────────┘
  ↓ delegates to
┌──────────────────────────────────────────────────────┐
│ S4: Individual Developers                            │
│ • Personal projects                                  │
│ • Testing/experimental software                      │
│ Capabilities: Basic file system, standard IPC       │
└──────────────────────────────────────────────────────┘
  ↓
┌──────────────────────────────────────────────────────┐
│ Unsigned: L2 User Processes (Optional)               │
│ • No signature required for L2!                      │
│ • Runs in fully sandboxed environment                │
│ • Limited capabilities by default                    │
│ Capabilities: Minimal (read own files, stdio)       │
└──────────────────────────────────────────────────────┘
```

**Important**: L2 processes do **NOT** require signatures. They can be completely unsigned and still run. The signature system only applies to L0 (mandatory) and L1 services (mandatory S1/S2).

#### 2.2.3 Certificate Revocation Mechanism

```rust
/// Ghost process (L2, protected by L1) handles certificate revocation
pub struct GhostProcess {
    /// Cached revocation lists
    revocation_cache: HashMap<SignatureType, RevocationList>,
    
    /// Last sync time
    last_sync: SystemTime,
    
    /// Update interval (default: 1 hour)
    update_interval: Duration,
}

impl GhostProcess {
    /// Periodic sync with distributed verification
    pub fn sync_revocation_lists(&mut self) -> Result<(), SyncError> {
        // Query multiple sources for consensus
        let sources = vec![
            "https://revoke.mophere.org/revocation.json",
            "https://cloudflare-dns.com/mophere-revoke",
            "https://8.8.8.8/mophere-revoke",  // Google DNS
        ];
        
        let mut responses = vec![];
        for source in sources {
            if let Ok(list) = fetch_revocation_list(source) {
                responses.push(list);
            }
        }
        
        // Require 2/3 consensus
        if responses.len() < 2 {
            return Err(SyncError::InsufficientResponses);
        }
        
        let consensus_list = find_consensus(&responses)?;
        self.revocation_cache.insert(SignatureType::S1, consensus_list);
        self.last_sync = SystemTime::now();
        
        Ok(())
    }
    
    /// Check if a signature is revoked
    pub fn is_revoked(&self, signature: &Signature) -> bool {
        if let Some(list) = self.revocation_cache.get(&signature.sig_type) {
            list.contains(&signature.serial_number)
        } else {
            // Conservative: if cache is empty, allow (offline mode)
            false
        }
    }
}

/// Critical operations trigger synchronous revocation check
pub fn verify_before_install(pkg: &Package) -> Result<(), VerifyError> {
    let ghost = get_ghost_process()?;
    
    // Force sync if cache is stale
    if ghost.last_sync.elapsed()? > Duration::from_secs(3600) {
        ghost.sync_revocation_lists()?;
    }
    
    // Check revocation
    if ghost.is_revoked(&pkg.signature) {
        return Err(VerifyError::SignatureRevoked);
    }
    
    // Verify signature
    verify_signature(&pkg.signature, &pkg.data)?;
    
    Ok(())
}
```

---

## 3. Core Mechanisms

### 3.1 Shadow PID and Negative Address Space

#### 3.1.1 PID Space Division

```rust
/// PID type: 64-bit unsigned integer
pub type Pid = u64;

/// Real PIDs: 1 ~ 2^63-1 (0x0000_0000_0000_0001 to 0x7FFF_FFFF_FFFF_FFFF)
/// Shadow PIDs: 2^63 ~ 2^64-1 (0x8000_0000_0000_0000 to 0xFFFF_FFFF_FFFF_FFFF)
pub const PID_REAL_MAX: Pid = 0x7FFF_FFFF_FFFF_FFFF;
pub const PID_SHADOW_BASE: Pid = 0x8000_0000_0000_0000;

/// Convert real PID to shadow PID (O(1) bit operation)
#[inline(always)]
pub const fn to_shadow_pid(real_pid: Pid) -> Pid {
    real_pid | PID_SHADOW_BASE
}

/// Convert shadow PID back to real PID
#[inline(always)]
pub const fn from_shadow_pid(shadow_pid: Pid) -> Pid {
    shadow_pid & PID_REAL_MAX
}

/// Check if a PID is in shadow space
#[inline(always)]
pub const fn is_shadow_pid(pid: Pid) -> bool {
    (pid & PID_SHADOW_BASE) != 0
}

/// Example:
/// Real PID:   0x0000_0000_0000_0042 (66)
/// Shadow PID: 0x8000_0000_0000_0042 (9223372036854775874)
/// Conversion: Single OR operation, no page table manipulation!
```

#### 3.1.2 Negative Address Space for IPC

```rust
/// Virtual addresses can be negative!
/// This enables unified memory management for local + remote memory
pub type VAddr = i128;  // Signed 128-bit for future expansion

/// Address space semantics:
/// Positive (0 to +∞):  Process's own memory
/// Negative (-1 to -∞): IPC mappings to peer processes
/// 
/// Example:
///   Local allocation:  VAddr = 0x0000_1000_0000_0000
///   IPC mapping:       VAddr = -0x0000_5000_0000_0000
///   
/// Negative addresses map to shadow PID's positive space!
```

#### 3.1.3 Memory Segment Structure

```rust
/// A memory segment represents a contiguous virtual address range
#[repr(C)]
pub struct MemorySegment {
    /// Virtual address start (can be negative for IPC!)
    pub vaddr_start: VAddr,
    
    /// Virtual address end (inclusive)
    pub vaddr_end: VAddr,
    
    /// Physical pages backing this segment
    /// (multiple pages for large segments)
    pub phys_pages: Vec<PhysAddr>,
    
    /// Access permissions
    pub permissions: Permissions,
    
    /// Segment size in bytes
    pub msize: usize,
    
    /// Position within larger object (for partial mappings)
    /// Example: mapping bytes 1024-2047 of a 4KB page
    pub msegpos: u64,
    
    /// Segment type
    pub seg_type: SegmentType,
    
    /// Reference count (for shared memory)
    pub refcount: AtomicU32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Permissions {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum SegmentType {
    /// Normal heap/stack memory
    Normal,
    
    /// Shared IPC memory (immutable send)
    IpcShared,
    
    /// Shadow PID mapping (points to another process)
    ShadowMapping { peer_pid: Pid },
    
    /// MMIO for hardware access
    Mmio { device_id: DeviceId },
}

/// Unified memory descriptor per process
/// No separate page table for shadow PID!
#[repr(C)]
pub struct ProcessMemory {
    pub pid: Pid,
    
    /// Shadow PID is automatically calculated
    pub shadow_pid: Pid,  // = pid | PID_SHADOW_BASE
    
    /// All memory segments (positive AND negative addresses)
    /// BTreeMap keeps them sorted for fast lookup
    pub segments: BTreeMap<VAddr, MemorySegment>,
    
    /// Page table base (CR3 register)
    pub cr3: PhysAddr,
    
    /// Total memory usage statistics
    pub stats: MemoryStats,
}

#[repr(C)]
pub struct MemoryStats {
    pub total_bytes: usize,
    pub positive_space_bytes: usize,
    pub negative_space_bytes: usize,
    pub shared_bytes: usize,
}

impl ProcessMemory {
    /// Allocate memory in positive space (normal allocation)
    pub fn alloc_positive(&mut self, size: usize, perms: Permissions) -> Result<VAddr, MemError> {
        let vaddr = self.find_free_positive_range(size)?;
        let phys_pages = allocate_physical_pages(size)?;
        
        self.segments.insert(vaddr, MemorySegment {
            vaddr_start: vaddr,
            vaddr_end: vaddr + size as i128 - 1,
            phys_pages,
            permissions: perms,
            msize: size,
            msegpos: 0,
            seg_type: SegmentType::Normal,
            refcount: AtomicU32::new(1),
        });
        
        self.stats.total_bytes += size;
        self.stats.positive_space_bytes += size;
        
        Ok(vaddr)
    }
    
    /// Map peer's memory into negative space (zero-copy IPC!)
    pub fn map_peer_memory(
        &mut self,
        peer_pid: Pid,
        peer_vaddr: VAddr,
        size: usize,
        perms: Permissions
    ) -> Result<VAddr, MemError> {
        // Find free space in negative address range
        let neg_vaddr = self.find_free_negative_range(size)?;
        
        // Get peer's physical pages
        let peer_mem = get_process_memory(peer_pid)?;
        let peer_seg = peer_mem.segments.get(&peer_vaddr).ok_or(MemError::InvalidAddress)?;
        
        // Create mapping (shares physical pages!)
        self.segments.insert(neg_vaddr, MemorySegment {
            vaddr_start: neg_vaddr,
            vaddr_end: neg_vaddr - size as i128 + 1,
            phys_pages: peer_seg.phys_pages.clone(),  // Shared reference
            permissions: perms,
            msize: size,
            msegpos: 0,
            seg_type: SegmentType::ShadowMapping { peer_pid },
            refcount: AtomicU32::new(1),
        });
        
        // Update stats
        self.stats.total_bytes += size;
        self.stats.negative_space_bytes += size;
        self.stats.shared_bytes += size;
        
        // Increase refcount on peer's segment
        peer_seg.refcount.fetch_add(1, Ordering::SeqCst);
        
        Ok(neg_vaddr)
    }
    
    /// Translate virtual address to physical (handles negative addresses!)
    pub fn virt_to_phys(&self, vaddr: VAddr) -> Result<PhysAddr, MemError> {
        // Find segment containing this address
        let seg = self.find_segment(vaddr)?;
        
        // Calculate offset within segment
        let offset = if vaddr >= 0 {
            (vaddr - seg.vaddr_start) as usize
        } else {
            (seg.vaddr_start - vaddr) as usize  // Negative space
        };
        
        // Find which physical page
        let page_index = offset / PAGE_SIZE;
        let page_offset = offset % PAGE_SIZE;
        
        Ok(seg.phys_pages[page_index] + page_offset as u64)
    }
}
```

### 3.2 MPMC Message Queue

#### 3.2.1 Channel Architecture

```rust
/// Unified message queue for all L1→L0 communication
/// Uses lock-free ring buffer (crossbeam-style)
pub struct MpmcQueue {
    /// Ring buffer for envelopes
    buffer: RingBuffer<Envelope>,
    
    /// Service registry (for HMAC key lookup)
    service_keys: Arc<RwLock<HashMap<ServiceId, HmacKey>>>,
    
    /// Metrics
    metrics: Arc<QueueMetrics>,
}

/// Envelope is only 72 bytes!
/// Actual payload is in shared memory
#[repr(C)]
pub struct Envelope {
    /// Which service sent this message
    pub service_id: ServiceId,  // 8 bytes
    
    /// Pointer to payload in shared memory
    pub ptr: *const u8,  // 8 bytes
    
    /// Payload size
    pub size: usize,  // 8 bytes
    
    /// BLAKE3 hash of payload
    pub hash: [u8; 32],  // 32 bytes
    
    /// HMAC of hash (NOT payload!)
    /// This is the key optimization: HMAC(hash) instead of HMAC(payload)
    /// For 1MB payload: hash = 0.3ms, HMAC(32 bytes) = 0.001ms
    /// vs HMAC(1MB) = 5ms
    pub hmac: [u8; 32],  // 32 bytes
}

/// Lock-free ring buffer implementation
pub struct RingBuffer<T> {
    buffer: Vec<UnsafeCell<MaybeUninit<T>>>,
    capacity: usize,
    head: AtomicUsize,  // Producer position
    tail: AtomicUsize,  // Consumer position
}

unsafe impl<T: Send> Send for RingBuffer<T> {}
unsafe impl<T: Send> Sync for RingBuffer<T> {}

impl<T> RingBuffer<T> {
    pub fn new(capacity: usize) -> Self {
        let mut buffer = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            buffer.push(UnsafeCell::new(MaybeUninit::uninit()));
        }
        
        Self {
            buffer,
            capacity,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }
    
    /// Push item (multi-producer safe)
    pub fn push(&self, item: T) -> Result<(), QueueError> {
        loop {
            let head = self.head.load(Ordering::Acquire);
            let next_head = (head + 1) % self.capacity;
            let tail = self.tail.load(Ordering::Acquire);
            
            // Check if full
            if next_head == tail {
                return Err(QueueError::Full);
            }
            
            // Try to claim this slot
            if self.head.compare_exchange_weak(
                head,
                next_head,
                Ordering::Release,
                Ordering::Relaxed
            ).is_ok() {
                // Successfully claimed slot, write data
                unsafe {
                    let slot = &*self.buffer[head].get();
                    let slot_ptr = slot.as_ptr() as *mut T;
                    ptr::write(slot_ptr, item);
                }
                return Ok(());
            }
            // CAS failed, retry
        }
    }
    
    /// Pop item (multi-consumer safe)
    pub fn pop(&self) -> Option<T> {
        loop {
            let tail = self.tail.load(Ordering::Acquire);
            let head = self.head.load(Ordering::Acquire);
            
            // Check if empty
            if tail == head {
                return None;
            }
            
            let next_tail = (tail + 1) % self.capacity;
            
            // Try to claim this slot
            if self.tail.compare_exchange_weak(
                tail,
                next_tail,
                Ordering::Release,
                Ordering::Relaxed
            ).is_ok() {
                // Successfully claimed slot, read data
                let item = unsafe {
                    let slot = &*self.buffer[tail].get();
                    let slot_ptr = slot.as_ptr();
                    ptr::read(slot_ptr)
                };
                return Some(item);
            }
            // CAS failed, retry
        }
    }
}
```

#### 3.2.2 HMAC Verification Mechanism

```rust
impl MpmcQueue {
    /// L1 service sends message to L0
    pub fn send(&self, service_id: ServiceId, payload: &[u8]) -> Result<(), QueueError> {
        // 1. Allocate shared memory for payload
        let shared_ptr = allocate_shared_memory(payload.len())?;
        unsafe {
            ptr::copy_nonoverlapping(
                payload.as_ptr(),
                shared_ptr as *mut u8,
                payload.len()
            );
        }
        
        // 2. Mark memory as readonly (immutable send)
        //    This prevents TOCTOU attacks!
        mark_readonly_memory(shared_ptr, payload.len())?;
        
        // 3. Compute hash of payload (BLAKE3, ~0.3ms for 1MB)
        let hash = blake3::hash(payload);
        
        // 4. Get HMAC key for this service
        let keys = self.service_keys.read().unwrap();
        let key = keys.get(&service_id).ok_or(QueueError::UnknownService)?;
        
        // 5. Compute HMAC of hash (NOT payload!)
        //    HMAC-SHA256 on 32 bytes = ~0.001ms
        //    vs HMAC on 1MB = ~5ms
        //    This is 5000x faster!
        let hmac = hmac_sha256(&hash.as_bytes(), key);
        
        // 6. Create envelope (only 72 bytes)
        let envelope = Envelope {
            service_id,
            ptr: shared_ptr,
            size: payload.len(),
            hash: hash.into(),
            hmac,
        };
        
        // 7. Push to lock-free queue
        self.buffer.push(envelope)?;
        
        // 8. Update metrics
        self.metrics.messages_sent.fetch_add(1, Ordering::Relaxed);
        
        Ok(())
    }
    
    /// L0 worker receives and verifies message
    pub fn recv(&self) -> Option<VerifiedMessage> {
        // 1. Pop from lock-free queue
        let envelope = self.buffer.pop()?;
        
        // 2. Get HMAC key for this service
        let keys = self.service_keys.read().unwrap();
        let key = keys.get(&envelope.service_id)?;
        
        // 3. Verify HMAC (prevents tampering)
        if !verify_hmac(&envelope.hash, &envelope.hmac, key) {
            log_security_violation(envelope.service_id);
            self.metrics.hmac_failures.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        
        // 4. Optionally verify hash (paranoid mode)
        //    Usually not needed since memory is readonly
        #[cfg(feature = "paranoid")]
        {
            let payload = unsafe {
                slice::from_raw_parts(envelope.ptr, envelope.size)
            };
            let actual_hash = blake3::hash(payload);
            if actual_hash.as_bytes() != &envelope.hash {
                log_security_violation(envelope.service_id);
                return None;
            }
        }
        
        // 5. Zero-copy access to payload
        let payload = unsafe {
            slice::from_raw_parts(envelope.ptr, envelope.size)
        };
        
        self.metrics.messages_received.fetch_add(1, Ordering::Relaxed);
        
        Some(VerifiedMessage {
            service_id: envelope.service_id,
            payload,
        })
    }
}

pub struct VerifiedMessage<'a> {
    pub service_id: ServiceId,
    pub payload: &'a [u8],  // Zero-copy view!
}
```

### 3.3 Zero-Copy IPC

#### 3.3.1 Three IPC Modes

```rust
/// Mode 1: Bidirectional Memory Map (Both ends RW)
/// Use case: Shared state, collaborative editing
pub fn ipc_bidir_memmap(
    src_pid: Pid,
    dst_pid: Pid,
    size: usize
) -> Result<(VAddr, VAddr), IpcError> {
    // Allocate physical pages
    let phys_pages = allocate_pages(size)?;
    
    // Map to negative space of both processes with RW permissions
    let src_mem = get_process_memory_mut(src_pid)?;
    let src_neg_addr = src_mem.map_peer_memory(
        dst_pid,
        0,  // Not used for shared alloc
        size,
        Permissions { readable: true, writable: true, executable: false }
    )?;
    
    let dst_mem = get_process_memory_mut(dst_pid)?;
    let dst_neg_addr = dst_mem.map_peer_memory(
        src_pid,
        0,
        size,
        Permissions { readable: true, writable: true, executable: false }
    )?;
    
    Ok((src_neg_addr, dst_neg_addr))
}

/// Mode 2: Immutable Send (Both ends R, ownership transfer)
/// Use case: L2→L1→L0 message passing
/// This is the most common mode in Mophere!
pub fn ipc_immutable_send<T>(
    src_pid: Pid,
    dst_pid: Pid,
    data: T
) -> Result<IpcHandle<T>, IpcError> {
    // Take ownership of data
    let ptr = Box::into_raw(Box::new(data));
    let addr = ptr as usize as VAddr;
    
    // Mark as readonly in source process (prevents TOCTOU!)
    let src_mem = get_process_memory_mut(src_pid)?;
    if let Some(seg) = src_mem.find_segment_mut(addr)? {
        seg.permissions.writable = false;
    }
    
    // Map to destination's negative space (also readonly)
    let dst_mem = get_process_memory_mut(dst_pid)?;
    let dst_neg_addr = dst_mem.map_peer_memory(
        src_pid,
        addr,
        size_of::<T>(),
        Permissions { readable: true, writable: false, executable: false }
    )?;
    
    // Return handle that restores ownership when dropped
    Ok(IpcHandle {
        src_pid,
        ptr,
        _phantom: PhantomData,
    })
}

/// RAII handle for immutable send
/// Restores ownership and write permissions on drop
pub struct IpcHandle<T> {
    src_pid: Pid,
    ptr: *mut T,
    _phantom: PhantomData<T>,
}

impl<T> Drop for IpcHandle<T> {
    fn drop(&mut self) {
        // Restore write permissions
        let src_mem = get_process_memory_mut(self.src_pid).unwrap();
        let addr = self.ptr as usize as VAddr;
        if let Some(seg) = src_mem.find_segment_mut(addr).unwrap() {
            seg.permissions.writable = true;
        }
        
        // Restore ownership to source process
        unsafe {
            let _data = Box::from_raw(self.ptr);
            // Dropped here, memory freed
        }
    }
}

/// Mode 3: SPSC Ring Buffer (Producer RW, Consumer R)
/// Use case: Audio streaming, video frames, logging
pub struct SpscRingBuffer<T> {
    buffer: *mut T,
    capacity: usize,
    read_pos: AtomicUsize,
    write_pos: AtomicUsize,
    producer_pid: Pid,
    consumer_pid: Pid,
}

unsafe impl<T: Send> Send for SpscRingBuffer<T> {}
unsafe impl<T: Send> Sync for SpscRingBuffer<T> {}

impl<T: Copy> SpscRingBuffer<T> {
    pub fn new(
        capacity: usize,
        producer_pid: Pid,
        consumer_pid: Pid
    ) -> Result<Self, IpcError> {
        let size = capacity * size_of::<T>();
        let phys_pages = allocate_pages(size)?;
        
        // Producer: RW permissions
        let prod_mem = get_process_memory_mut(producer_pid)?;
        let prod_addr = prod_mem.map_peer_memory(
            consumer_pid,
            0,
            size,
            Permissions { readable: true, writable: true, executable: false }
        )?;
        
        // Consumer: R permissions only
        let cons_mem = get_process_memory_mut(consumer_pid)?;
        let cons_addr = cons_mem.map_peer_memory(
            producer_pid,
            prod_addr,
            size,
            Permissions { readable: true, writable: false, executable: false }
        )?;
        
        Ok(Self {
            buffer: prod_addr as *mut T,
            capacity,
            read_pos: AtomicUsize::new(0),
            write_pos: AtomicUsize::new(0),
            producer_pid,
            consumer_pid,
        })
    }
    
    /// Producer pushes item
    pub fn push(&mut self, item: T) -> Result<(), IpcError> {
        let write = self.write_pos.load(Ordering::Acquire);
        let read = self.read_pos.load(Ordering::Acquire);
        
        // Check if full
        if (write + 1) % self.capacity == read {
            return Err(IpcError::BufferFull);
        }
        
        // Write data
        unsafe {
            ptr::write(self.buffer.add(write), item);
        }
        
        // Update write position
        self.write_pos.store((write + 1) % self.capacity, Ordering::Release);
        Ok(())
    }
    
    /// Consumer pops item
    pub fn pop(&self) -> Option<T> {
        let read = self.read_pos.load(Ordering::Acquire);
        let write = self.write_pos.load(Ordering::Acquire);
        
        // Check if empty
        if read == write {
            return None;
        }
        
        // Read data
        let item = unsafe {
            ptr::read(self.buffer.add(read))
        };
        
        // Update read position
        self.read_pos.store((read + 1) % self.capacity, Ordering::Release);
        Some(item)
    }
}
```

#### 3.3.2 Coroutine Attachment (Advanced)

```rust
/// Attach coroutine to IPC channel for async processing
/// This enables ergonomic async/await on top of zero-copy IPC
pub async fn ipc_recv_async<T>(channel: &IpcChannel<T>) -> Result<T, IpcError> {
    loop {
        // Try non-blocking receive
        if let Some(msg) = channel.try_recv()? {
            return Ok(msg);
        }
        
        // Yield to scheduler
        tokio::task::yield_now().await;
    }
}

/// Example: Async audio processing pipeline
pub async fn audio_pipeline() {
    let ring_buffer = SpscRingBuffer::<AudioFrame>::new(/* ... */).unwrap();
    
    loop {
        // Zero-copy read from hardware DMA
        let frame = ipc_recv_async(&ring_buffer).await.unwrap();
        
        // Process audio (FFT, filters, etc.)
        let processed = process_audio(frame);
        
        // Zero-copy write to output
        output_ring.push(processed).unwrap();
    }
}
```

---

## 4. L1 Service Framework

### 4.1 Service Registration (Phered)

#### 4.1.1 Phered.k Architecture

```rust
/// phered.k is the service registry
/// KEY FEATURE: Can be loaded on-demand and doesn't need to be persistent!
/// After all services are registered, phered.k can exit
pub struct Phered {
    /// Registered services
    services: HashMap<ServiceId, ServiceMetadata>,
    
    /// HMAC keys for each service
    /// Each service gets a unique key for L1→L0 communication
    hmac_keys: HashMap<ServiceId, HmacKey>,
    
    /// Next available service ID
    next_service_id: AtomicU64,
    
    /// Shared with L0 for lookups
    shared_registry: Arc<RwLock<ServiceRegistry>>,
}

#[repr(C)]
pub struct ServiceMetadata {
    pub id: ServiceId,
    pub name: String,          // e.g., "fsdriver.k"
    pub signature: Signature,  // S1 or S2 signature
    pub capabilities: Vec<Capability>,  // Requested permissions
    pub is_pool: bool,         // Whether this is a pool service
    pub pool_config: Option<PoolConfig>,
    pub version: Version,
    pub author: String,
}

#[derive(Debug, Clone)]
pub enum Capability {
    /// Access file system
    FileSystem,
    
    /// Network access
    Network,
    
    /// PCIe device passthrough
    PciePassthrough { device_id: DeviceId },
    
    /// DMA access
    Dma { regions: Vec<MemoryRange> },
    
    /// Hardware interrupt handling
    Irq { irq_number: u8 },
    
    /// Access to M-Registry
    Registry { write_access: bool },
    
    /// Process management
    ProcessManagement,
}

impl Phered {
    /// Register a new L1 service
    pub fn register_service(
        &mut self,
        metadata: ServiceMetadata
    ) -> Result<ServiceHandle, RegistryError> {
        // 1. Verify signature
        verify_signature(&metadata.signature, &metadata)?;
        
        // 2. Check for revocation
        let ghost = get_ghost_process()?;
        if ghost.is_revoked(&metadata.signature) {
            return Err(RegistryError::SignatureRevoked);
        }
        
        // 3. Validate capabilities against signature level
        for cap in &metadata.capabilities {
            if !can_request_capability(&metadata.signature, cap) {
                return Err(RegistryError::InsufficientSignature);
            }
        }
        
        // 4. Generate unique service ID
        let service_id = self.next_service_id.fetch_add(1, Ordering::SeqCst);
        
        // 5. Generate HMAC key for this service
        let hmac_key = generate_hmac_key();
        self.hmac_keys.insert(service_id, hmac_key.clone());
        
        // 6. Register with L0
        let mpmc_sender = register_with_l0(service_id, hmac_key.clone())?;
        
        // 7. Store metadata
        self.services.insert(service_id, metadata.clone());
        self.shared_registry.write().unwrap().insert(service_id, metadata);
        
        // 8. Return handle to service
        Ok(ServiceHandle {
            service_id,
            mpmc_channel: mpmc_sender,
            hmac_key,
        })
    }
    
    /// Register a pool service with auto-scaling
    pub fn register_pool_service(
        &mut self,
        metadata: ServiceMetadata,
        pool_config: PoolConfig
    ) -> Result<PoolHandle, RegistryError> {
        // Register as normal service first
        let base_handle = self.register_service(metadata)?;
        
        // Create watcher in L0
        let watcher_id = create_watcher(base_handle.service_id, pool_config)?;
        
        Ok(PoolHandle {
            base: base_handle,
            watcher_id,
        })
    }
    
    /// Unregister service (blue-green shutdown)
    pub fn unregister_service(
        &mut self,
        service_id: ServiceId,
        force: bool
    ) -> Result<(), RegistryError> {
        let metadata = self.services.get(&service_id).ok_or(RegistryError::NotFound)?;
        
        if !force {
            // Wait for refcount to reach zero
            let timeout = Duration::from_secs(30);
            let start = Instant::now();
            
            loop {
                let refcount = get_service_refcount(service_id)?;
                if refcount == 0 {
                    break;
                }
                
                if start.elapsed() > timeout {
                    return Err(RegistryError::StillInUse { refcount });
                }
                
                sleep(Duration::from_millis(100));
            }
        }
        
        // Remove from L0
        unregister_from_l0(service_id)?;
        
        // Remove from phered
        self.services.remove(&service_id);
        self.hmac_keys.remove(&service_id);
        self.shared_registry.write().unwrap().remove(&service_id);
        
        Ok(())
    }
}

/// Service handle returned to L1 service after registration
#[repr(C)]
pub struct ServiceHandle {
    pub service_id: ServiceId,
    pub mpmc_channel: MpmcSender,
    pub hmac_key: HmacKey,
}

impl ServiceHandle {
    /// Send message to L0
    pub fn send_to_l0(&self, msg: &[u8]) -> Result<(), IpcError> {
        self.mpmc_channel.send(self.service_id, msg)
    }
    
    /// Request capability (e.g., PCIe passthrough)
    pub fn request_capability(&self, cap: Capability) -> Result<(), CapabilityError> {
        let request = CapabilityRequest {
            service_id: self.service_id,
            capability: cap,
        };
        self.send_to_l0(&serialize(&request))?;
        
        // Wait for response from L0
        wait_for_capability_grant(self.service_id)
    }
}

/// Pool service handle with watcher
#[repr(C)]
pub struct PoolHandle {
    pub base: ServiceHandle,
    pub watcher_id: WatcherId,
}
```

### 4.2 Pool Services

#### 4.2.1 Watcher Mechanism

```rust
/// Watchers monitor pool services and auto-scale them
/// Watchers run in L0 protected memory
pub struct Watcher {
    pub id: WatcherId,
    pub service_id: ServiceId,
    pub pool_config: PoolConfig,
    
    /// Shared memory for metrics (written by pool service)
    pub metrics: Arc<PoolMetrics>,
    
    /// Current worker PIDs
    pub workers: Vec<Pid>,
    
    /// Crash history for CrashLoopBackOff detection
    pub crash_history: VecDeque<CrashEvent>,
}

#[repr(C)]
pub struct PoolConfig {
    pub min_workers: u32,
    pub max_workers: u32,
    pub scale_up_threshold: f32,    // 0.0-1.0, queue depth percentage
    pub scale_down_threshold: f32,  // 0.0-1.0
    pub health_check_interval: Duration,
    pub health_check_fn: Option<fn() -> bool>,
}

/// Shared metrics updated by pool service
#[repr(C)]
pub struct PoolMetrics {
    pub current_workers: AtomicU32,
    pub queue_depth: AtomicU32,
    pub avg_latency_us: AtomicU32,
    pub crash_count: AtomicU32,
    pub requests_processed: AtomicU64,
}

#[repr(C)]
pub struct CrashEvent {
    pub timestamp: SystemTime,
    pub pid: Pid,
    pub signal: i32,
}

impl Watcher {
    /// Called periodically by L0 watchdog (every 100ms)
    pub fn check_and_scale(&mut self) -> WatcherAction {
        let metrics = &self.metrics;
        let depth = metrics.queue_depth.load(Ordering::Relaxed);
        let workers = metrics.current_workers.load(Ordering::Relaxed);
        
        // Calculate load factor
        // Assuming each worker can handle ~10 tasks in queue
        let capacity = workers * 10;
        let load = if capacity > 0 {
            depth as f32 / capacity as f32
        } else {
            1.0  // No workers, need to scale up!
        };
        
        // Check for CrashLoopBackOff
        let recent_crashes = self.crash_history.iter()
            .filter(|e| e.timestamp.elapsed().unwrap() < Duration::from_secs(60))
            .count();
        
        if recent_crashes >= 3 {
            return WatcherAction::KernelPanic {
                reason: "Service crashed 3+ times in 60 seconds",
                trace_file: format!("{}.l1.krnl.trace", self.service_id),
            };
        }
        
        // Scale up if load is high
        if load > self.pool_config.scale_up_threshold && workers < self.pool_config.max_workers {
            let target = (workers * 2).min(self.pool_config.max_workers);
            return WatcherAction::ScaleUp { target_workers: target };
        }
        
        // Scale down if load is low
        if load < self.pool_config.scale_down_threshold && workers > self.pool_config.min_workers {
            let target = (workers / 2).max(self.pool_config.min_workers);
            return WatcherAction::ScaleDown { target_workers: target };
        }
        
        // Health check
        if let Some(health_fn) = self.pool_config.health_check_fn {
            if !health_fn() {
                return WatcherAction::Restart;
            }
        }
        
        WatcherAction::NoAction
    }
    
    /// Execute scaling action
    pub fn execute_action(&mut self, action: WatcherAction) -> Result<(), WatcherError> {
        match action {
            WatcherAction::NoAction => Ok(()),
            
            WatcherAction::ScaleUp { target_workers } => {
                let current = self.workers.len() as u32;
                let to_spawn = target_workers - current;
                
                for _ in 0..to_spawn {
                    let worker_pid = fork_service_worker(self.service_id)?;
                    self.workers.push(worker_pid);
                }
                
                self.metrics.current_workers.store(target_workers, Ordering::Release);
                Ok(())
            }
            
            WatcherAction::ScaleDown { target_workers } => {
                let current = self.workers.len() as u32;
                let to_kill = current - target_workers;
                
                for _ in 0..to_kill {
                    if let Some(pid) = self.workers.pop() {
                        kill_gracefully(pid, Duration::from_secs(5))?;
                    }
                }
                
                self.metrics.current_workers.store(target_workers, Ordering::Release);
                Ok(())
            }
            
            WatcherAction::Restart => {
                // Kill all workers
                for pid in &self.workers {
                    kill_forcefully(*pid)?;
                }
                self.workers.clear();
                
                // Restart with min_workers
                for _ in 0..self.pool_config.min_workers {
                    let worker_pid = fork_service_worker(self.service_id)?;
                    self.workers.push(worker_pid);
                }
                
                Ok(())
            }
            
            WatcherAction::KernelPanic { reason, trace_file } => {
                // Generate detailed trace
                generate_l1_trace(self.service_id, &trace_file)?;
                
                // Trigger kernel panic
                panic!("Service {} entered CrashLoopBackOff: {}", self.service_id, reason);
            }
        }
    }
    
    /// Record crash event
    pub fn on_worker_crash(&mut self, pid: Pid, signal: i32) {
        self.crash_history.push_back(CrashEvent {
            timestamp: SystemTime::now(),
            pid,
            signal,
        });
        
        // Keep only last 10 crashes
        if self.crash_history.len() > 10 {
            self.crash_history.pop_front();
        }
        
        self.metrics.crash_count.fetch_add(1, Ordering::Relaxed);
        
        // Remove from workers list
        self.workers.retain(|&p| p != pid);
    }
}

pub enum WatcherAction {
    NoAction,
    ScaleUp { target_workers: u32 },
    ScaleDown { target_workers: u32 },
    Restart,
    KernelPanic { reason: &'static str, trace_file: String },
}
```

### 4.3 Core Services

#### 4.3.1 rtbhandler.k (Interrupt Dispatcher)

```rust
/// Real-Time Broker Handler
/// Dispatches hardware interrupts to L1 services
/// Runs as pool service with HPA based on IRQ load
pub struct RtbHandler {
    /// Map IRQ number to handler functions
    irq_handlers: HashMap<u8, Vec<IrqHandler>>,
    
    /// Worker pool for interrupt processing
    worker_pool: Vec<WorkerThread>,
    
    /// Metrics for watcher
    metrics: Arc<PoolMetrics>,
}

pub struct IrqHandler {
    pub service_id: ServiceId,
    pub handler_fn: unsafe extern "C" fn(irq: u8),
    pub priority: Priority,
}

#[repr(u8)]
pub enum Priority {
    High = 0,     // Process immediately
    Normal = 1,   // Normal scheduling
    Low = 2,      // Defer if busy
}

impl RtbHandler {
    /// Register IRQ handler (called by L1 services)
    pub fn register_irq_handler(
        &mut self,
        irq: u8,
        service_id: ServiceId,
        handler_fn: unsafe extern "C" fn(irq: u8),
        priority: Priority
    ) -> Result<(), IrqError> {
        // Verify service has IRQ capability
        let metadata = get_service_metadata(service_id)?;
        if !metadata.capabilities.iter().any(|c| matches!(c, Capability::Irq { irq_number } if *irq_number == irq)) {
            return Err(IrqError::InsufficientCapability);
        }
        
        self.irq_handlers.entry(irq).or_default().push(IrqHandler {
            service_id,
            handler_fn,
            priority,
        });
        
        // Sort by priority
        if let Some(handlers) = self.irq_handlers.get_mut(&irq) {
            handlers.sort_by_key(|h| h.priority as u8);
        }
        
        Ok(())
    }
    
    /// Called by L0 when hardware interrupt occurs
    /// This runs in interrupt context, must be fast!
    pub unsafe fn on_interrupt(&self, irq: u8) {
        if let Some(handlers) = self.irq_handlers.get(&irq) {
            for handler in handlers {
                // Call handler (zero overhead function pointer call)
                (handler.handler_fn)(irq);
            }
            
            // Update metrics
            self.metrics.requests_processed.fetch_add(1, Ordering::Relaxed);
        } else {
            log_spurious_irq(irq);
        }
        
        // Send EOI to hardware
        send_eoi(irq);
    }
}
```

#### 4.3.2 l2handler.k (L2 Request Broker)

```rust
/// Handles requests from L2 processes
/// Auto-scales based on queue depth (HPA)
pub struct L2Handler {
    /// Request queue
    queue: Arc<MpmcQueue>,
    
    /// Worker threads
    workers: Vec<WorkerThread>,
    
    /// Shared metrics for watcher
    metrics: Arc<PoolMetrics>,
    
    /// Service handle
    handle: ServiceHandle,
}

impl L2Handler {
    pub fn new() -> Result<Self, InitError> {
        // Register with phered.k
        let metadata = ServiceMetadata {
            id: 0,  // Will be assigned by phered
            name: "l2handler.k".to_string(),
            signature: load_signature()?,
            capabilities: vec![
                Capability::ProcessManagement,
                Capability::FileSystem,
            ],
            is_pool: true,
            pool_config: Some(PoolConfig {
                min_workers: 4,
                max_workers: 64,
                scale_up_threshold: 0.7,
                scale_down_threshold: 0.3,
                health_check_interval: Duration::from_secs(5),
                health_check_fn: Some(Self::health_check),
            }),
            version: Version::new(1, 0, 0),
            author: "Mophere Foundation".to_string(),
        };
        
        let phered = find_or_load_phered()?;
        let pool_handle = phered.register_pool_service(metadata, pool_config)?;
        
        Ok(Self {
            queue: Arc::new(MpmcQueue::new(1024)),
            workers: vec![],
            metrics: Arc::new(PoolMetrics::default()),
            handle: pool_handle.base,
        })
    }
    
    /// Main worker loop
    pub fn run_worker(&self) {
        loop {
            // Receive request from queue
            if let Some(msg) = self.queue.recv() {
                // Update metrics
                self.metrics.queue_depth.fetch_sub(1, Ordering::Relaxed);
                
                // Process request
                let start = Instant::now();
                self.handle_request(&msg);
                let latency_us = start.elapsed().as_micros() as u32;
                
                // Update average latency (exponential moving average)
                let old_avg = self.metrics.avg_latency_us.load(Ordering::Relaxed);
                let new_avg = (old_avg * 9 + latency_us) / 10;
                self.metrics.avg_latency_us.store(new_avg, Ordering::Relaxed);
                
                self.metrics.requests_processed.fetch_add(1, Ordering::Relaxed);
            } else {
                // No messages, yield CPU
                sleep(Duration::from_micros(100));
            }
        }
    }
    
    /// Health check function
    fn health_check() -> bool {
        // Check if worker is responsive
        // This is called by watcher every 5 seconds
        true  // For now, always healthy
    }
    
    fn handle_request(&self, msg: &VerifiedMessage) {
        // Decode request
        let request: L2Request = deserialize(msg.payload).unwrap();
        
        match request {
            L2Request::OpenFile { path, flags } => {
                // Forward to fsdriver.k
                let fsdriver = find_service("fsdriver.k").unwrap();
                call_service(fsdriver, &request).unwrap();
            }
            L2Request::NetworkSend { socket, data } => {
                // Forward to netstack.k
                let netstack = find_service("netstack.k").unwrap();
                call_service(netstack, &request).unwrap();
            }
            // ... more request types
        }
    }
}
```

#### 4.3.3 pheresock.k (Socket as Memmap)

```rust
/// Converts BSD sockets into memory-mapped IPC channels
/// This is a key innovation: sockets become zero-copy!
pub struct PhereSock {
    /// Active socket mappings
    mappings: HashMap<SocketFd, MemmapInfo>,
}

#[repr(C)]
pub struct MemmapInfo {
    pub local_pid: Pid,
    pub remote_pid: Pid,
    pub local_addr: VAddr,   // Negative address in local process
    pub remote_addr: VAddr,  // Negative address in remote process
    pub size: usize,
    pub mode: IpcMode,
}

#[derive(Debug, Clone, Copy)]
pub enum IpcMode {
    Bidirectional,
    Immutable,
    Spsc,
}

impl PhereSock {
    /// Attach a socket to IPC memmap
    pub fn attach(
        &mut self,
        socket_fd: SocketFd,
        mode: IpcMode
    ) -> Result<VAddr, SockError> {
        let local_pid = current_pid();
        let remote_pid = get_peer_pid(socket_fd)?;
        
        // Allocate shared memory
        let size = DEFAULT_SOCKET_BUFFER_SIZE;  // 64KB
        let (local_addr, remote_addr) = match mode {
            IpcMode::Bidirectional => {
                ipc_bidir_memmap(local_pid, remote_pid, size)?
            }
            IpcMode::Immutable => {
                // Both readonly
                let (local, remote) = ipc_bidir_memmap(local_pid, remote_pid, size)?;
                mark_readonly_memory(local, size)?;
                mark_readonly_memory(remote, size)?;
                (local, remote)
            }
            IpcMode::Spsc => {
                // Local RW, Remote R
                let phys_pages = allocate_pages(size)?;
                let local = map_to_negative_space(
                    local_pid,
                    &phys_pages,
                    Permissions { readable: true, writable: true, executable: false }
                )?;
                let remote = map_to_negative_space(
                    remote_pid,
                    &phys_pages,
                    Permissions { readable: true, writable: false, executable: false }
                )?;
                (local, remote)
            }
        };
        
        self.mappings.insert(socket_fd, MemmapInfo {
            local_pid,
            remote_pid,
            local_addr,
            remote_addr,
            size,
            mode,
        });
        
        Ok(local_addr)
    }
    
    /// Send data through socket (now just a memory write!)
    pub fn send(&self, socket_fd: SocketFd, data: &[u8]) -> Result<(), SockError> {
        let mapping = self.mappings.get(&socket_fd).ok_or(SockError::NotMapped)?;
        
        if data.len() > mapping.size {
            return Err(SockError::BufferTooSmall);
        }
        
        // Zero-copy write to shared memory
        unsafe {
            let ptr = mapping.local_addr as *mut u8;
            ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        }
        
        // For blocking sockets, notify remote end
        // For non-blocking, remote polls the memory
        
        Ok(())
    }
    
    /// Receive data from socket (just a memory read!)
    pub fn recv(&self, socket_fd: SocketFd, buf: &mut [u8]) -> Result<usize, SockError> {
        let mapping = self.mappings.get(&socket_fd).ok_or(SockError::NotMapped)?;
        
        // Zero-copy read from shared memory
        unsafe {
            let ptr = mapping.local_addr as *const u8;
            let len = buf.len().min(mapping.size);
            ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), len);
            Ok(len)
        }
    }
}

/// Usage example: Network loopback becomes INSTANT
pub fn loopback_example() {
    let sock = socket(AF_INET, SOCK_STREAM, 0);
    connect(sock, "127.0.0.1:8080");
    
    // Attach socket to memmap
    let pheresock = get_pheresock_service();
    let memmap_addr = pheresock.attach(sock, IpcMode::Bidirectional).unwrap();
    
    // Now send() is just a memcpy!
    pheresock.send(sock, b"Hello").unwrap();
    
    // Latency: ~50ns vs ~5μs for traditional loopback
}
```

---

## 5. Watchdog and Reliability

### 5.1 Multi-Component Watchdog

```rust
/// Multi-component watchdog in L0 protected memory
/// N watchdog components monitor each other
pub struct WatchdogSystem {
    /// Individual watchdog components
    components: Vec<WatchdogComponent>,
    
    /// Hardware watchdog timer (final failsafe)
    hw_timer: HardwareWatchdog,
}

pub struct WatchdogComponent {
    pub id: u8,
    pub last_heartbeat: AtomicU64,  // Timestamp
    pub monitored_watchers: Vec<WatcherId>,
}

impl WatchdogSystem {
    pub fn new(num_components: usize) -> Self {
        let mut components = Vec::new();
        for i in 0..num_components {
            components.push(WatchdogComponent {
                id: i as u8,
                last_heartbeat: AtomicU64::new(now_tsc()),
                monitored_watchers: vec![],
            });
        }
        
        Self {
            components,
            hw_timer: HardwareWatchdog::new(Duration::from_secs(60)),
        }
    }
    
    /// Main watchdog loop (runs in each watchdog component)
    pub fn run_watchdog(&self, component_id: u8) {
        loop {
            // 1. Pet hardware watchdog
            self.hw_timer.pet();
            
            // 2. Check peer watchdog components
            for (i, peer) in self.components.iter().enumerate() {
                if i == component_id as usize {
                    continue;  // Don't check self
                }
                
                let last_beat = peer.last_heartbeat.load(Ordering::Acquire);
                let elapsed = now_tsc() - last_beat;
                
                if elapsed > TSC_FREQ {  // 1 second
                    // Peer watchdog is dead! Restart it
                    self.restart_watchdog_component(peer.id);
                }
            }
            
            // 3. Check all watchers (pool service monitors)
            let watchers = get_all_watchers();
            for watcher in watchers {
                let action = watcher.check_and_scale();
                watcher.execute_action(action).unwrap();
            }
            
            // 4. Update own heartbeat
            self.components[component_id as usize].last_heartbeat.store(now_tsc(), Ordering::Release);
            
            // 5. Sleep for 100ms
            sleep(Duration::from_millis(100));
        }
    }
    
    /// Restart a failed watchdog component
    fn restart_watchdog_component(&self, id: u8) {
        log_critical!("Watchdog component {} failed, restarting", id);
        
        // Spawn new watchdog thread
        let watchdog_clone = self.clone();
        spawn_kernel_thread(move || {
            watchdog_clone.run_watchdog(id);
        });
    }
}

/// Hardware watchdog timer (IPMI BMC or equivalent)
pub struct HardwareWatchdog {
    timeout: Duration,
    last_pet: Instant,
}

impl HardwareWatchdog {
    pub fn new(timeout: Duration) -> Self {
        // Program hardware watchdog
        unsafe {
            program_hw_watchdog(timeout);
        }
        
        Self {
            timeout,
            last_pet: Instant::now(),
        }
    }
    
    /// Pet the watchdog (reset timer)
    pub fn pet(&mut self) {
        unsafe {
            reset_hw_watchdog();
        }
        self.last_pet = Instant::now();
    }
}
```

### 5.2 Crash Handling

#### 5.2.1 Trace File Generation

```rust
/// Generate trace files for crashes
pub fn generate_crash_trace(
    crash_type: CrashType,
    service_id: Option<ServiceId>,
    pid: Pid,
    signal: i32
) -> Result<PathBuf, TraceError> {
    let trace_file = match crash_type {
        CrashType::L0 => {
            // L0 kernel crash
            format!("/var/log/mophere/{}.l0.krnl.trace", pid)
        }
        CrashType::L1 => {
            // L1 service crash
            let service_id = service_id.ok_or(TraceError::MissingServiceId)?;
            format!("/var/log/mophere/{}.l1.krnl.trace", service_id)
        }
        CrashType::L2 => {
            // L2 process crash (optional trace)
            format!("/var/log/mophere/{}.l2.trace", pid)
        }
    };
    
    let mut trace = TraceFile::create(&trace_file)?;
    
    // Write header
    trace.write_header(&TraceHeader {
        version: 1,
        timestamp: SystemTime::now(),
        pid,
        signal,
        crash_type,
    })?;
    
    // Write stack trace
    let backtrace = capture_backtrace(pid)?;
    trace.write_backtrace(&backtrace)?;
    
    // Write register state
    let regs = capture_registers(pid)?;
    trace.write_registers(&regs)?;
    
    // Write memory map
    let memmap = capture_memory_map(pid)?;
    trace.write_memory_map(&memmap)?;
    
    // For L1 crashes, write service metadata
    if crash_type == CrashType::L1 {
        let metadata = get_service_metadata(service_id.unwrap())?;
        trace.write_service_metadata(&metadata)?;
    }
    
    trace.finalize()?;
    
    Ok(PathBuf::from(trace_file))
}

pub enum CrashType {
    L0,   // Requires S1 signature to read
    L1,   // Requires S2 signature to read
    L2,   // No signature required
}

/// Read trace file (with signature check!)
pub fn read_trace_file(path: &Path, signature: &Signature) -> Result<TraceFile, TraceError> {
    let trace = TraceFile::open(path)?;
    let header = trace.read_header()?;
    
    // Check signature level
    match header.crash_type {
        CrashType::L0 => {
            if signature.sig_type != SignatureType::S1 {
                return Err(TraceError::InsufficientSignature);
            }
        }
        CrashType::L1 => {
            if signature.sig_type != SignatureType::S1 && signature.sig_type != SignatureType::S2 {
                return Err(TraceError::InsufficientSignature);
            }
        }
        CrashType::L2 => {
            // Anyone can read L2 traces
        }
    }
    
    Ok(trace)
}
```

#### 5.2.2 CrashLoopBackOff → Kernel Panic

```rust
/// When a service crashes repeatedly, trigger kernel panic
pub fn handle_crash_loop_backoff(watcher: &Watcher) {
    let recent_crashes = watcher.crash_history.iter()
        .filter(|e| e.timestamp.elapsed().unwrap() < Duration::from_secs(60))
        .count();
    
    if recent_crashes >= 3 {
        // Generate detailed trace
        let trace_file = format!(
            "/var/log/mophere/{}.l1.krnl.trace",
            watcher.service_id
        );
        generate_crash_trace(
            CrashType::L1,
            Some(watcher.service_id),
            0,  // No specific PID
            0   // No specific signal
        ).unwrap();
        
        // Log to console
        eprintln!("KERNEL PANIC: Service {} crashed {} times in 60s",
                  watcher.service_id, recent_crashes);
        eprintln!("Trace file: {}", trace_file);
        
        // Trigger kernel panic
        panic!("CrashLoopBackOff: Service {} is unstable", watcher.service_id);
    }
}
```

### 5.3 Safe Mode

```rust
/// Boot into safe mode if previous boot failed
pub fn check_safe_mode() -> bool {
    let flag_file = Path::new("/boot/safe_mode_flag");
    
    if flag_file.exists() {
        // Previous boot failed, enter safe mode
        eprintln!("WARNING: Entering safe mode due to previous boot failure");
        
        // Load only essential services
        load_essential_services_only();
        
        // Remove flag (will be recreated by init)
        std::fs::remove_file(flag_file).ok();
        
        return true;
    }
    
    // Normal boot
    // Create flag (will be removed by init if boot succeeds)
    std::fs::write(flag_file, b"").ok();
    
    false
}

pub fn load_essential_services_only() {
    // Only load:
    // - phered.k (service registry)
    // - fsdriver.k (file system)
    // - mosh.k (shell for debugging)
    
    let phered = load_service("phered.k").unwrap();
    let fsdriver = load_service("fsdriver.k").unwrap();
    let mosh = load_service("mosh.k").unwrap();
    
    eprintln!("Safe mode: Only essential services loaded");
    eprintln!("Run 'mpkg --fix' to repair system");
}
```

---

## 6. Hardware Integration

### 6.1 IOMMU

#### 6.1.1 Hot/Cold Path Separation

```rust
/// IOMMU manager with hot/cold path optimization
pub struct IommuManager {
    /// Hot rules: hardware-accelerated (limited slots, e.g., 100)
    /// These are programmed into IOMMU hardware
    hot_rules: Vec<IommuRule>,
    
    /// Cold rules: software-checked (unlimited)
    /// Slower but no hardware limit
    cold_rules: HashMap<DmaAddr, IommuRule>,
    
    /// Access frequency tracker
    access_tracker: HashMap<DmaAddr, AccessStats>,
    
    /// Hysteresis thresholds (prevent oscillation)
    promote_threshold: u32,    // e.g., 1000 accesses/sec
    demote_threshold: u32,     // e.g., 100 accesses/sec
}

#[repr(C)]
pub struct IommuRule {
    pub device_id: DeviceId,
    pub allowed_regions: Vec<MemoryRange>,
    pub permissions: DmaPermissions,
}

#[repr(C)]
pub struct AccessStats {
    pub access_count: u32,
    pub last_access: Instant,
    pub average_frequency: f32,  // accesses per second
}

impl IommuManager {
    /// Check if DMA access is allowed
    pub fn check_dma_access(
        &mut self,
        device_id: DeviceId,
        addr: DmaAddr,
        size: usize
    ) -> Result<(), IommuError> {
        // 1. Try hot path (hardware check)
        if self.check_hot_path(device_id, addr, size) {
            return Ok(());
        }
        
        // 2. Fall back to cold path (software check)
        if self.check_cold_path(device_id, addr, size)? {
            // Update access tracker
            self.track_access(addr);
            
            // Maybe promote to hot path
            self.maybe_promote(addr)?;
            
            return Ok(());
        }
        
        Err(IommuError::AccessDenied)
    }
    
    /// Promote cold rule to hot if access frequency exceeds threshold
    pub fn maybe_promote(&mut self, addr: DmaAddr) -> Result<(), IommuError> {
        if let Some(stats) = self.access_tracker.get_mut(&addr) {
            // Calculate frequency
            let elapsed = stats.last_access.elapsed().as_secs_f32();
            stats.average_frequency = stats.access_count as f32 / elapsed;
            
            // Promote if frequency > threshold and hot rules not full
            if stats.average_frequency > self.promote_threshold as f32 
               && self.hot_rules.len() < MAX_HOT_RULES 
            {
                if let Some(rule) = self.cold_rules.remove(&addr) {
                    self.hot_rules.push(rule.clone());
                    
                    // Program hardware IOMMU
                    unsafe {
                        program_iommu_rule(&rule)?;
                    }
                    
                    log_info!("Promoted IOMMU rule for addr {:x} to hot path (freq: {:.0} ops/s)",
                              addr, stats.average_frequency);
                }
            }
        }
        
        Ok(())
    }
    
    /// Demote hot rule to cold if access frequency drops
    pub fn maybe_demote(&mut self) {
        // Periodically check hot rules (called every second)
        let mut to_demote = vec![];
        
        for (i, rule) in self.hot_rules.iter().enumerate() {
            let addr = rule.allowed_regions[0].start;
            
            if let Some(stats) = self.access_tracker.get(&addr) {
                // Calculate frequency
                let elapsed = stats.last_access.elapsed().as_secs_f32();
                let frequency = stats.access_count as f32 / elapsed;
                
                // Demote if frequency < threshold
                if frequency < self.demote_threshold as f32 {
                    to_demote.push(i);
                }
            }
        }
        
        // Demote in reverse order to maintain indices
        for i in to_demote.into_iter().rev() {
            let rule = self.hot_rules.swap_remove(i);
            let addr = rule.allowed_regions[0].start;
            
            self.cold_rules.insert(addr, rule.clone());
            
            // Remove from hardware IOMMU
            unsafe {
                unprogram_iommu_rule(&rule);
            }
            
            log_info!("Demoted IOMMU rule for addr {:x} to cold path", addr);
        }
    }
    
    fn check_hot_path(&self, device_id: DeviceId, addr: DmaAddr, size: usize) -> bool {
        // Hardware checks this automatically, just query result
        unsafe {
            query_iommu_permission(device_id, addr, size)
        }
    }
    
    fn check_cold_path(
        &self,
        device_id: DeviceId,
        addr: DmaAddr,
        size: usize
    ) -> Result<bool, IommuError> {
        // Software check
        if let Some(rule) = self.cold_rules.get(&addr) {
            if rule.device_id != device_id {
                return Ok(false);
            }
            
            for region in &rule.allowed_regions {
                if addr >= region.start && (addr + size as u64) <= region.end {
                    return Ok(true);
                }
            }
        }
        
        Ok(false)
    }
    
    fn track_access(&mut self, addr: DmaAddr) {
        let stats = self.access_tracker.entry(addr).or_insert(AccessStats {
            access_count: 0,
            last_access: Instant::now(),
            average_frequency: 0.0,
        });
        
        stats.access_count += 1;
        stats.last_access = Instant::now();
    }
}
```

#### 6.1.2 PCIe Passthrough

```rust
/// L1 service requests PCIe passthrough
pub fn request_pcie_passthrough(
    service_handle: &ServiceHandle,
    device_id: DeviceId
) -> Result<MmioMapping, CapabilityError> {
    // 1. Request capability from L0
    service_handle.request_capability(Capability::PciePassthrough { device_id })?;
    
    // 2. L0 verifies signature (must be S2!)
    let metadata = get_service_metadata(service_handle.service_id)?;
    if metadata.signature.sig_type != SignatureType::S2 {
        return Err(CapabilityError::InsufficientSignature);
    }
    
    // 3. L0 programs IOMMU rule
    let iommu = get_iommu_manager();
    let mmio_regions = get_device_mmio_regions(device_id)?;
    
    iommu.add_rule(IommuRule {
        device_id,
        allowed_regions: mmio_regions.clone(),
        permissions: DmaPermissions {
            read: true,
            write: true,
        },
    })?;
    
    // 4. Map MMIO to service's address space
    let service_mem = get_process_memory_mut(get_service_pid(service_handle.service_id)?)?;
    let mmio_addr = service_mem.map_mmio(device_id, &mmio_regions)?;
    
    Ok(MmioMapping {
        device_id,
        mmio_addr,
        size: mmio_regions.iter().map(|r| r.end - r.start).sum(),
    })
}

pub struct MmioMapping {
    pub device_id: DeviceId,
    pub mmio_addr: VAddr,
    pub size: u64,
}

/// Example: Audio driver with PCIe passthrough
pub fn audio_driver_example() -> Result<(), DriverError> {
    let service_handle = register_service(/* audiodriver.k metadata */)?;
    
    // Request direct access to audio device
    let audio_device_id = DeviceId::new(0, 3, 0);  // PCI 00:03.0
    let mmio = request_pcie_passthrough(&service_handle, audio_device_id)?;
    
    // Now driver can access hardware directly!
    unsafe {
        let control_reg = (mmio.mmio_addr + 0x10) as *mut u32;
        *control_reg = 0x0001;  // Enable audio
    }
    
    // Zero-copy DMA setup
    let ring_buffer = setup_dma_ring_buffer(audio_device_id, 4096)?;
    
    // Total latency: <200μs (vs 1-5ms in Linux ALSA)
    Ok(())
}
```

### 6.2 NUMA

#### 6.2.1 NUMA-Aware Scheduling

```rust
/// NUMA-aware scheduler in L0
pub struct NumaScheduler {
    /// Per-NUMA-node run queues
    run_queues: Vec<RunQueue>,
    
    /// Process→NUMA mapping
    process_node_map: HashMap<Pid, NodeId>,
    
    /// Node topology
    topology: NumaTopology,
}

pub struct RunQueue {
    pub node_id: NodeId,
    pub tasks: VecDeque<Pid>,
    pub load: AtomicU32,  // Number of tasks
}

pub struct NumaTopology {
    pub nodes: Vec<NumaNode>,
    pub distances: Vec<Vec<u32>>,  // Inter-node latency matrix
}

pub struct NumaNode {
    pub id: NodeId,
    pub cpus: Vec<CpuId>,
    pub memory_gb: u64,
}

impl NumaScheduler {
    /// Schedule process on NUMA node
    pub fn schedule_on_node(
        &mut self,
        pid: Pid,
        preferred_node: Option<NodeId>
    ) -> Result<NodeId, SchedError> {
        let node = if let Some(node) = preferred_node {
            // Explicit node preference
            node
        } else {
            // Find least loaded node
            self.find_least_loaded_node()
        };
        
        // Add to run queue
        self.run_queues[node as usize].tasks.push_back(pid);
        self.run_queues[node as usize].load.fetch_add(1, Ordering::Relaxed);
        
        // Record mapping
        self.process_node_map.insert(pid, node);
        
        Ok(node)
    }
    
    /// Schedule shadow PID on same node as real PID
    pub fn schedule_shadow_pid(&mut self, real_pid: Pid) -> Result<(), SchedError> {
        let shadow_pid = to_shadow_pid(real_pid);
        let node = self.process_node_map.get(&real_pid).ok_or(SchedError::ProcessNotFound)?;
        
        // Shadow PID must be on same NUMA node!
        self.schedule_on_node(shadow_pid, Some(*node))?;
        
        Ok(())
    }
    
    /// Find least loaded NUMA node
    fn find_least_loaded_node(&self) -> NodeId {
        self.run_queues.iter()
            .enumerate()
            .min_by_key(|(_, rq)| rq.load.load(Ordering::Relaxed))
            .map(|(i, _)| i as NodeId)
            .unwrap_or(0)
    }
    
    /// Work-stealing between nodes (only when imbalanced)
    pub fn balance_load(&mut self) {
        let avg_load = self.run_queues.iter()
            .map(|rq| rq.load.load(Ordering::Relaxed))
            .sum::<u32>() / self.run_queues.len() as u32;
        
        for node in 0..self.run_queues.len() {
            let load = self.run_queues[node].load.load(Ordering::Relaxed);
            
            if load > avg_load * 2 {
                // Node is overloaded, steal tasks
                self.steal_tasks(node as NodeId, avg_load);
            }
        }
    }
    
    fn steal_tasks(&mut self, from_node: NodeId, target_load: u32) {
        let from_queue = &mut self.run_queues[from_node as usize];
        let current_load = from_queue.load.load(Ordering::Relaxed);
        let to_steal = current_load - target_load;
        
        for _ in 0..to_steal {
            if let Some(pid) = from_queue.tasks.pop_front() {
                // Find closest node with capacity
                let to_node = self.find_closest_available_node(from_node);
                
                // Move task
                self.run_queues[to_node as usize].tasks.push_back(pid);
                self.run_queues[to_node as usize].load.fetch_add(1, Ordering::Relaxed);
                from_queue.load.fetch_sub(1, Ordering::Relaxed);
                
                // Update mapping
                self.process_node_map.insert(pid, to_node);
            }
        }
    }
    
    fn find_closest_available_node(&self, from_node: NodeId) -> NodeId {
        // Find node with lowest latency and available capacity
        let distances = &self.topology.distances[from_node as usize];
        
        (0..self.run_queues.len())
            .filter(|&i| i != from_node as usize)
            .min_by_key(|&i| {
                let load = self.run_queues[i].load.load(Ordering::Relaxed);
                let distance = distances[i];
                // Score = load * distance (prefer close AND underloaded)
                load * distance
            })
            .unwrap_or(0) as NodeId
    }
}
```

---

## 7. Configuration Management

### 7.1 M-Registry

#### 7.1.1 B-Link Tree + MVCC Architecture

```rust
/// M-Registry: Configuration management with B-Link Tree + MVCC
/// B-Link Tree provides concurrent access without locking
/// MVCC provides transaction isolation
pub struct MRegistry {
    /// Root of B-Link tree
    root: Arc<AtomicPtr<BLinkNode>>,
    
    /// Current transaction ID
    current_txid: AtomicU64,
    
    /// MVCC garbage collector
    gc: MvccGc,
    
    /// Snapshot storage
    snapshots: Arc<RwLock<HashMap<SnapshotId, Snapshot>>>,
}

/// B-Link Tree node
/// The "Link" part allows concurrent traversal without locks
#[repr(C)]
pub struct BLinkNode {
    /// Keys in this node (sorted)
    keys: Vec<RegistryKey>,
    
    /// Values (or child pointers if internal node)
    values: Vec<NodeValue>,
    
    /// Right sibling link (enables lock-free traversal!)
    right_link: Option<Arc<AtomicPtr<BLinkNode>>>,
    
    /// High key (largest key in this subtree)
    high_key: Option<RegistryKey>,
    
    /// Is this a leaf node?
    is_leaf: bool,
}

pub type RegistryKey = String;  // e.g., "/apps/firefox/version"

pub enum NodeValue {
    /// Child pointer (for internal nodes)
    Child(Arc<AtomicPtr<BLinkNode>>),
    
    /// Actual value (for leaf nodes)
    Value(RegistryValue),
}

/// MVCC value with version history
#[repr(C)]
pub struct RegistryValue {
    /// All versions of this value (sorted by txid)
    versions: Vec<ValueVersion>,
}

#[repr(C)]
pub struct ValueVersion {
    pub txid: u64,
    pub data: RegistryData,
    pub is_deleted: bool,
    pub timestamp: SystemTime,
}

/// Registry data types
pub enum RegistryData {
    /// Simple values
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Bytes(Vec<u8>),
    
    /// File pointer (for large configs like images, binaries)
    FilePointer { path: PathBuf },
    
    /// AppEntry (special type for installed applications)
    AppEntry(AppEntry),
}

/// AppEntry represents an installed application
#[repr(C)]
pub struct AppEntry {
    /// Application ID (e.g., "firefox")
    pub app_id: String,
    
    /// Version
    pub version: Version,
    
    /// Installation path
    pub install_path: PathBuf,
    
    /// Dependencies
    pub dependencies: Vec<Dependency>,
    
    /// Configuration subtree pointer
    /// All app config is stored under this key
    /// Example: /apps/firefox/config
    pub config_stub: RegistryKey,
    
    /// Signature (for verification)
    pub signature: Signature,
    
    /// Installed timestamp
    pub installed_at: SystemTime,
    
    /// L1 services provided by this app (if any)
    pub l1_services: Vec<String>,
}

#[repr(C)]
pub struct Dependency {
    pub name: String,
    pub version_constraint: VersionConstraint,
}

impl MRegistry {
    /// Get value with MVCC isolation
    pub fn get(&self, key: &str) -> Result<RegistryData, RegistryError> {
        // Start transaction (get current txid)
        let txid = self.current_txid.load(Ordering::Acquire);
        
        // Traverse B-Link tree (lock-free!)
        let node = self.find_leaf_node(key)?;
        
        // Find value in leaf
        let value = node.find_value(key)?;
        
        // MVCC: Return version with txid <= current transaction
        let version = value.versions.iter()
            .rev()  // Search from newest to oldest
            .find(|v| v.txid <= txid && !v.is_deleted)
            .ok_or(RegistryError::NotFound)?;
        
        Ok(version.data.clone())
    }
    
    /// Set value with MVCC (creates new version)
    pub fn set(&mut self, key: &str, data: RegistryData) -> Result<(), RegistryError> {
        // Allocate new transaction ID
        let txid = self.current_txid.fetch_add(1, Ordering::SeqCst);
        
        // Find leaf node (may need to split if full)
        let mut node = self.find_or_create_leaf_node(key)?;
        
        // Add new version (or create new value)
        if let Some(value) = node.find_value_mut(key)? {
            // Existing key: add new version
            value.versions.push(ValueVersion {
                txid,
                data,
                is_deleted: false,
                timestamp: SystemTime::now(),
            });
        } else {
            // New key: create value with first version
            node.insert(key.to_string(), RegistryValue {
                versions: vec![ValueVersion {
                    txid,
                    data,
                    is_deleted: false,
                    timestamp: SystemTime::now(),
                }],
            });
        }
        
        Ok(())
    }
    
    /// Delete value (MVCC: adds tombstone version)
    pub fn delete(&mut self, key: &str) -> Result<(), RegistryError> {
        let txid = self.current_txid.fetch_add(1, Ordering::SeqCst);
        
        let mut node = self.find_leaf_node(key)?;
        let value = node.find_value_mut(key)?
            .ok_or(RegistryError::NotFound)?;
        
        // Add tombstone version
        value.versions.push(ValueVersion {
            txid,
            data: RegistryData::Bool(false),  // Dummy data
            is_deleted: true,
            timestamp: SystemTime::now(),
        });
        
        Ok(())
    }
    
    /// Create snapshot for rollback
    pub fn create_snapshot(&self, name: String) -> Result<SnapshotId, RegistryError> {
        let txid = self.current_txid.load(Ordering::Acquire);
        let snapshot_id = SnapshotId(uuid::Uuid::new_v4());
        
        let snapshot = Snapshot {
            id: snapshot_id,
            name,
            txid,
            timestamp: SystemTime::now(),
        };
        
        self.snapshots.write().unwrap().insert(snapshot_id, snapshot);
        
        Ok(snapshot_id)
    }
    
    /// Restore to snapshot
    pub fn restore_snapshot(&mut self, snapshot_id: SnapshotId) -> Result<(), RegistryError> {
        let snapshots = self.snapshots.read().unwrap();
        let snapshot = snapshots.get(&snapshot_id).ok_or(RegistryError::SnapshotNotFound)?;
        
        // Rollback: set current_txid to snapshot's txid
        // This makes all newer versions invisible!
        self.current_txid.store(snapshot.txid, Ordering::Release);
        
        Ok(())
    }
    
    /// Garbage collect old versions
    pub fn gc(&mut self, keep_versions: usize) -> Result<(), RegistryError> {
        // Walk through entire tree
        self.gc.collect(self.root.load(Ordering::Acquire), keep_versions)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnapshotId(pub uuid::Uuid);

#[repr(C)]
pub struct Snapshot {
    pub id: SnapshotId,
    pub name: String,
    pub txid: u64,
    pub timestamp: SystemTime,
}
```

#### 7.1.2 AppEntry Lifecycle

```rust
/// When application is installed, AppEntry is created
pub fn install_app_lifecycle(pkg: &Package) -> Result<(), InstallError> {
    let registry = get_registry();
    
    // 1. Create AppEntry
    let app_entry = AppEntry {
        app_id: pkg.name.clone(),
        version: pkg.version.clone(),
        install_path: PathBuf::from(format!("/usr/local/{}", pkg.name)),
        dependencies: pkg.dependencies.clone(),
        config_stub: format!("/apps/{}/config", pkg.name),
        signature: pkg.signature.clone(),
        installed_at: SystemTime::now(),
        l1_services: pkg.l1_services.clone(),
    };
    
    // 2. Store in M-Registry
    registry.set(
        &format!("/apps/{}", pkg.name),
        RegistryData::AppEntry(app_entry)
    )?;
    
    // 3. Create config subtree (empty initially)
    registry.set(&format!("/apps/{}/config", pkg.name), RegistryData::String("".to_string()))?;
    
    // 4. Install L1 services if any
    for service_name in &pkg.l1_services {
        let service_path = app_entry.install_path.join(service_name);
        load_and_register_service(&service_path)?;
    }
    
    Ok(())
}

/// When application is uninstalled, AppEntry is deleted
/// This cascades to config_stub!
pub fn uninstall_app_lifecycle(app_id: &str, force: bool) -> Result<(), UninstallError> {
    let mut registry = get_registry();
    
    // 1. Get AppEntry
    let app_entry: AppEntry = match registry.get(&format!("/apps/{}", app_id))? {
        RegistryData::AppEntry(entry) => entry,
        _ => return Err(UninstallError::InvalidAppEntry),
    };
    
    // 2. Check dependencies (blue-green)
    if !force {
        let refcount = count_dependent_apps(&app_entry)?;
        if refcount > 0 {
            return Err(UninstallError::StillInUse { refcount });
        }
    }
    
    // 3. Unregister L1 services
    for service_name in &app_entry.l1_services {
        let service_id = find_service_id(service_name)?;
        unregister_service(service_id, force)?;
    }
    
    // 4. Delete AppEntry (MVCC: adds tombstone)
    registry.delete(&format!("/apps/{}", app_id))?;
    
    // 5. Delete config subtree (cascade)
    registry.delete(&app_entry.config_stub)?;
    
    // 6. Remove files from disk
    std::fs::remove_dir_all(&app_entry.install_path)?;
    
    Ok(())
}
```

### 7.2 Package Management (Mpkg)

#### 7.2.1 Pacman-Compatible Interface

```rust
/// Mpkg: Mophere package manager
/// Bottom-layer tool like dpkg/rpm
/// Higher-level package managers (yay-like, nix-like) can wrap it
pub struct Mpkg {
    registry: Arc<MRegistry>,
    repo_manager: RepoManager,
    cache_dir: PathBuf,
}

impl Mpkg {
    /// -S: Install package(s)
    pub fn sync_install(&mut self, packages: &[String]) -> Result<(), MpkgError> {
        for pkg_name in packages {
            // 1. Resolve package
            let pkg = self.repo_manager.resolve(pkg_name)?;
            
            // 2. Download package
            let pkg_file = self.repo_manager.download(&pkg)?;
            
            // 3. Verify signature
            verify_package_signature(&pkg_file)?;
            
            // 4. Check dependencies
            let deps = self.resolve_dependencies(&pkg)?;
            for dep in deps {
                if !self.is_installed(&dep.name) {
                    self.sync_install(&[dep.name])?;
                }
            }
            
            // 5. Extract files
            extract_package(&pkg_file, &pkg.install_path)?;
            
            // 6. Create AppEntry in M-Registry
            install_app_lifecycle(&pkg)?;
            
            println!("Installed {} {}", pkg.name, pkg.version);
        }
        
        Ok(())
    }
    
    /// -R: Remove package(s)
    pub fn remove(&mut self, packages: &[String], force: bool) -> Result<(), MpkgError> {
        for pkg_name in packages {
            uninstall_app_lifecycle(pkg_name, force)?;
            println!("Removed {}", pkg_name);
        }
        
        Ok(())
    }
    
    /// -Ss: Search remote repository
    pub fn search_remote(&self, keyword: &str) -> Result<Vec<PackageInfo>, MpkgError> {
        self.repo_manager.search(keyword)
    }
    
    /// -Qs: Search locally installed packages
    pub fn search_local(&self, keyword: &str) -> Result<Vec<AppEntry>, MpkgError> {
        // Query M-Registry for all AppEntries
        let mut results = vec![];
        
        // Walk /apps/* in registry
        let apps = self.registry.list("/apps")?;
        for app_key in apps {
            if let Ok(RegistryData::AppEntry(entry)) = self.registry.get(&app_key) {
                if entry.app_id.contains(keyword) {
                    results.push(entry);
                }
            }
        }
        
        Ok(results)
    }
    
    /// -Qi: Query installed package
    pub fn query_info(&self, pkg_name: &str) -> Result<AppEntry, MpkgError> {
        match self.registry.get(&format!("/apps/{}", pkg_name))? {
            RegistryData::AppEntry(entry) => Ok(entry),
            _ => Err(MpkgError::NotInstalled),
        }
    }
    
    /// -Si: Query remote package
    pub fn query_remote_info(&self, pkg_name: &str) -> Result<PackageInfo, MpkgError> {
        self.repo_manager.get_info(pkg_name)
    }
    
    /// -Ql: List files owned by package
    pub fn list_files(&self, pkg_name: &str) -> Result<Vec<PathBuf>, MpkgError> {
        let entry = self.query_info(pkg_name)?;
        list_directory_recursive(&entry.install_path)
    }
    
    /// -Qo: File ownership query
    pub fn query_owner(&self, file: &Path) -> Result<String, MpkgError> {
        let apps = self.registry.list("/apps")?;
        
        for app_key in apps {
            if let Ok(RegistryData::AppEntry(entry)) = self.registry.get(&app_key) {
                if file.starts_with(&entry.install_path) {
                    return Ok(entry.app_id);
                }
            }
        }
        
        Err(MpkgError::NoOwner)
    }
    
    /// -Sy: Sync package database
    pub fn sync_db(&mut self) -> Result<(), MpkgError> {
        self.repo_manager.sync_database()
    }
    
    /// -Su: System upgrade
    pub fn system_upgrade(&mut self) -> Result<(), MpkgError> {
        // Get all installed packages
        let apps = self.registry.list("/apps")?;
        let mut to_upgrade = vec![];
        
        for app_key in apps {
            if let Ok(RegistryData::AppEntry(entry)) = self.registry.get(&app_key) {
                // Check if newer version available
                if let Ok(remote_info) = self.repo_manager.get_info(&entry.app_id) {
                    if remote_info.version > entry.version {
                        to_upgrade.push(entry.app_id.clone());
                    }
                }
            }
        }
        
        // Upgrade all
        for pkg in to_upgrade {
            println!("Upgrading {}...", pkg);
            self.remove(&[pkg.clone()], false)?;
            self.sync_install(&[pkg])?;
        }
        
        Ok(())
    }
    
    /// -Syu: Sync + upgrade (most common operation)
    pub fn sync_and_upgrade(&mut self) -> Result<(), MpkgError> {
        self.sync_db()?;
        self.system_upgrade()
    }
    
    /// -Sc: Clean cache (old packages)
    pub fn clean_cache(&mut self, aggressive: bool) -> Result<(), MpkgError> {
        let cache_files = std::fs::read_dir(&self.cache_dir)?;
        
        for entry in cache_files {
            let entry = entry?;
            let path = entry.path();
            
            if aggressive {
                // Remove all cached packages
                std::fs::remove_file(&path)?;
            } else {
                // Only remove old versions
                if !self.is_package_installed(&path) {
                    std::fs::remove_file(&path)?;
                }
            }
        }
        
        Ok(())
    }
    
    /// --snapshot create: Create configuration snapshot
    pub fn snapshot_create(&self, name: &str) -> Result<SnapshotId, MpkgError> {
        let snapshot_id = self.registry.create_snapshot(name.to_string())?;
        println!("Created snapshot: {} (ID: {})", name, snapshot_id.0);
        Ok(snapshot_id)
    }
    
    /// --snapshot list: List all snapshots
    pub fn snapshot_list(&self) -> Result<Vec<Snapshot>, MpkgError> {
        Ok(self.registry.list_snapshots())
    }
    
    /// --snapshot restore: Restore to snapshot
    pub fn snapshot_restore(&mut self, snapshot_id: SnapshotId) -> Result<(), MpkgError> {
        self.registry.restore_snapshot(snapshot_id)?;
        println!("Restored to snapshot {}", snapshot_id.0);
        Ok(())
    }
}
```

#### 7.2.2 CLI Examples

```bash
# Install packages
$ mpkg -S firefox
$ mpkg -S vim neovim emacs

# Remove packages
$ mpkg -R firefox
$ mpkg -R -f malware-package  # Force remove (bypasses refcount)

# Search
$ mpkg -Ss browser
  extra/firefox 121.0-1
      Standalone web browser from mozilla.org
  extra/chromium 120.0-2
      A web browser built for speed, simplicity, and security

$ mpkg -Qs vim
  local/vim 9.0.2189-1
      Vi Improved, a highly configurable, improved version of the vi text editor

# Query info
$ mpkg -Qi firefox
Name            : firefox
Version         : 121.0-1
Description     : Standalone web browser from mozilla.org
Install Date    : 2026-02-08 10:30:00
Install Path    : /usr/local/firefox
Dependencies    : gtk3, dbus-glib, ffmpeg
Signature       : S3 (Mozilla Foundation)
L1 Services     : None

$ mpkg -Si firefox  # Remote info
...

# List files
$ mpkg -Ql firefox
/usr/local/firefox/firefox
/usr/local/firefox/lib/libxul.so
/usr/local/firefox/browser/omni.ja
...

# File ownership
$ mpkg -Qo /usr/local/firefox/firefox
/usr/local/firefox/firefox is owned by firefox 121.0-1

# Update
$ mpkg -Sy                   # Sync package database
$ mpkg -Su                   # Upgrade all packages
$ mpkg -Syu                  # Sync + upgrade (most common)

# Clean cache
$ mpkg -Sc                   # Remove old cached packages
$ mpkg -Scc                  # Remove ALL cached packages

# Snapshots (Mophere-specific)
$ mpkg --snapshot create "before-upgrade"
Created snapshot: before-upgrade (ID: f47ac10b-58cc-4372-a567-0e02b2c3d479)

$ mpkg --snapshot list
ID                                    Name              Date                    
f47ac10b-58cc-4372-a567-0e02b2c3d479  before-upgrade    2026-02-08 10:00:00
8f14e45f-9834-4a34-b2c9-c1de6f2b8a90  working-system    2026-02-01 15:30:00

$ mpkg --snapshot restore f47ac10b-58cc-4372-a567-0e02b2c3d479
Restored to snapshot f47ac10b-58cc-4372-a567-0e02b2c3d479
```

---

## 8. Container Support

### 8.1 PID Segment Allocation

```rust
/// Container manager allocates PID segments
pub struct ContainerManager {
    /// Active containers
    containers: HashMap<ContainerId, Container>,
    
    /// PID segment allocator
    pid_allocator: PidSegmentAllocator,
}

pub struct PidSegmentAllocator {
    /// Available PID segments
    free_segments: Vec<PidSegment>,
    
    /// Segment size (default: 1000 PIDs)
    segment_size: u32,
}

#[repr(C)]
pub struct PidSegment {
    pub base: Pid,
    pub size: u32,
}

#[repr(C)]
pub struct Container {
    pub id: ContainerId,
    pub name: String,
    pub pid_segment: PidSegment,
    pub root_pid: Pid,  // Container init process
    pub registry_subtree: RegistryKey,  // /containers/{id}/config
}

impl ContainerManager {
    /// Create new container
    pub fn create_container(&mut self, name: String) -> Result<ContainerId, ContainerError> {
        // 1. Allocate PID segment
        let pid_segment = self.pid_allocator.allocate()?;
        
        // 2. Create container ID
        let container_id = ContainerId(uuid::Uuid::new_v4());
        
        // 3. Create M-Registry subtree for this container
        let registry_subtree = format!("/containers/{}", container_id.0);
        let registry = get_registry();
        registry.set(&registry_subtree, RegistryData::String("".to_string()))?;
        
        // 4. Fork container init process
        let root_pid = fork_container_init(pid_segment.base)?;
        
        // 5. Store container metadata
        let container = Container {
            id: container_id,
            name,
            pid_segment,
            root_pid,
            registry_subtree,
        };
        self.containers.insert(container_id, container);
        
        Ok(container_id)
    }
    
    /// Destroy container
    pub fn destroy_container(&mut self, container_id: ContainerId) -> Result<(), ContainerError> {
        let container = self.containers.remove(&container_id).ok_or(ContainerError::NotFound)?;
        
        // 1. Kill all processes in PID segment
        for pid in container.pid_segment.base..(container.pid_segment.base + container.pid_segment.size as u64) {
            if is_process_alive(pid) {
                kill_forcefully(pid).ok();
            }
        }
        
        // 2. Reclaim shadow memory
        //    All shadow PIDs in range (base | SHADOW_BASE) to ((base+size) | SHADOW_BASE)
        //    are automatically freed when processes die
        
        // 3. Delete M-Registry subtree
        let registry = get_registry();
        registry.delete(&container.registry_subtree)?;
        
        // 4. Free PID segment
        self.pid_allocator.free(container.pid_segment)?;
        
        Ok(())
    }
}

impl PidSegmentAllocator {
    pub fn allocate(&mut self) -> Result<PidSegment, AllocError> {
        self.free_segments.pop().ok_or(AllocError::NoSegments)
    }
    
    pub fn free(&mut self, segment: PidSegment) -> Result<(), AllocError> {
        self.free_segments.push(segment);
        Ok(())
    }
}

/// Fork container init process
fn fork_container_init(base_pid: Pid) -> Result<Pid, ForkError> {
    let child_pid = fork()?;
    
    if child_pid == 0 {
        // Child process
        
        // Remap PID space: container sees PID 1, but actual PID is base_pid
        set_pid_offset(base_pid)?;
        
        // Map shadow PID space: container's shadow range
        map_shadow_range(base_pid, 1000)?;
        
        // Execute container init
        exec("/usr/bin/container-init")?;
        
        unreachable!();
    } else {
        // Parent process
        Ok(child_pid)
    }
}
```

### 8.2 Container-Internal PID View

```rust
/// Inside container, PIDs are remapped
/// Container sees: PID 1, 2, 3, ...
/// Actual PIDs: base_pid, base_pid+1, base_pid+2, ...

pub fn get_container_pid_view(actual_pid: Pid, base_pid: Pid) -> Pid {
    actual_pid - base_pid + 1
}

pub fn get_actual_pid(container_pid: Pid, base_pid: Pid) -> Pid {
    container_pid - 1 + base_pid
}

/// Shadow PIDs are automatically mapped
/// Container shadow PID: container_pid | SHADOW_BASE
/// Actual shadow PID: actual_pid | SHADOW_BASE
/// 
/// Example:
/// Container: PID 5 → shadow PID 0x8000_0000_0000_0005
/// Actual:    PID 1005 → shadow PID 0x8000_0000_0000_03ED
/// These are the same physical memory!
```

### 8.3 Namespace Alternative

```rust
/// Mophere uses PID segments instead of Linux namespaces
/// Benefits:
/// 1. Faster: No namespace overhead
/// 2. Simpler: No complicated namespace hierarchy
/// 3. Zero-copy IPC: Shadow PIDs work across containers
/// 4. Density: 2^63 PID space supports massive containers

/// Traditional Linux namespaces:
/// - PID namespace (overhead: ~5%)
/// - Network namespace (overhead: ~10%)
/// - Mount namespace (overhead: ~3%)
/// Total overhead: ~18%

/// Mophere containers:
/// - PID segment isolation (overhead: <1%)
/// - M-Registry subtree (overhead: <0.1%)
/// - Total overhead: <1.1%

pub struct NamespaceAlternative {
    /// PID isolation through segments
    pid_segment: PidSegment,
    
    /// File system isolation through M-Registry subtree
    registry_subtree: RegistryKey,
    
    /// Network isolation through netstack.k service instances
    netstack_instance: ServiceId,
}

/// Example: 1000 containers
/// Linux: ~18GB overhead (18MB per container)
/// Mophere: ~1GB overhead (1MB per container)
/// Savings: 17GB = 94% reduction!
```

---

## 9. Real-Time Support

### 9.1 Audio Subsystem

#### 9.1.1 PCIe Passthrough for Audio

```rust
/// Audio driver with PCIe passthrough
pub struct AudioDriver {
    /// Service handle
    handle: ServiceHandle,
    
    /// MMIO mapping (direct hardware access)
    mmio: MmioMapping,
    
    /// DMA ring buffer
    ring_buffer: SpscRingBuffer<AudioFrame>,
    
    /// Hardware device ID
    device_id: DeviceId,
}

impl AudioDriver {
    pub fn new() -> Result<Self, DriverError> {
        // 1. Register service with phered.k
        let metadata = ServiceMetadata {
            name: "audiodriver.k".to_string(),
            signature: load_signature()?,  // S2 signature required!
            capabilities: vec![
                Capability::PciePassthrough { device_id: AUDIO_DEVICE_ID },
                Capability::Dma { regions: vec![/* DMA regions */] },
                Capability::Irq { irq_number: AUDIO_IRQ },
            ],
            is_pool: false,
            pool_config: None,
            version: Version::new(1, 0, 0),
            author: "Mophere Foundation".to_string(),
        };
        
        let phered = find_or_load_phered()?;
        let handle = phered.register_service(metadata)?;
        
        // 2. Request PCIe passthrough
        let mmio = request_pcie_passthrough(&handle, AUDIO_DEVICE_ID)?;
        
        // 3. Setup DMA ring buffer
        let ring_buffer = SpscRingBuffer::new(
            4096,  // 4K frames
            current_pid(),  // Driver is producer
            0,  // Consumer is L2 (set later)
        )?;
        
        // 4. Register IRQ handler
        let rtbhandler = find_service("rtbhandler.k")?;
        rtbhandler.register_irq_handler(
            AUDIO_IRQ,
            handle.service_id,
            Self::irq_handler,
            Priority::High
        )?;
        
        // 5. Initialize hardware
        let driver = Self {
            handle,
            mmio,
            ring_buffer,
            device_id: AUDIO_DEVICE_ID,
        };
        driver.init_hardware()?;
        
        Ok(driver)
    }
    
    /// Initialize audio hardware
    fn init_hardware(&self) -> Result<(), DriverError> {
        unsafe {
            // Direct MMIO access!
            let control_reg = (self.mmio.mmio_addr + 0x00) as *mut u32;
            let status_reg = (self.mmio.mmio_addr + 0x04) as *mut u32;
            let dma_addr_reg = (self.mmio.mmio_addr + 0x10) as *mut u64;
            
            // Reset device
            *control_reg = 0x0000;
            sleep(Duration::from_millis(10));
            
            // Configure sample rate, bit depth, etc.
            *control_reg = 0x0001 | (48000 << 8) | (24 << 20);
            
            // Setup DMA
            let ring_phys_addr = virt_to_phys(self.ring_buffer.buffer as VAddr)?;
            *dma_addr_reg = ring_phys_addr;
            
            // Enable interrupts
            *control_reg |= 0x8000;
        }
        
        Ok(())
    }
    
    /// IRQ handler (called by rtbhandler.k)
    unsafe extern "C" fn irq_handler(irq: u8) {
        // Get driver instance
        let driver = get_audio_driver_instance();
        
        // Read interrupt status
        let status_reg = (driver.mmio.mmio_addr + 0x04) as *const u32;
        let status = *status_reg;
        
        if status & 0x0001 != 0 {
            // DMA transfer complete
            driver.ring_buffer.advance_read_ptr();
        }
        
        // Clear interrupt
        let control_reg = (driver.mmio.mmio_addr + 0x00) as *mut u32;
        *control_reg |= 0x4000;
    }
    
    /// L2 application opens audio stream
    pub fn open_stream(&mut self, l2_pid: Pid) -> Result<VAddr, DriverError> {
        // Map ring buffer to L2 process's negative space
        let l2_mem = get_process_memory_mut(l2_pid)?;
        let l2_neg_addr = l2_mem.map_peer_memory(
            current_pid(),
            self.ring_buffer.buffer as VAddr,
            self.ring_buffer.capacity * size_of::<AudioFrame>(),
            Permissions { readable: true, writable: true, executable: false }
        )?;
        
        Ok(l2_neg_addr)
    }
}

#[repr(C)]
pub struct AudioFrame {
    pub left: i32,   // 24-bit audio in 32-bit container
    pub right: i32,
}

/// Example: L2 application uses audio
pub fn l2_audio_example() {
    let audiodriver = find_service("audiodriver.k").unwrap();
    
    // Open stream (get ring buffer mapping)
    let ring_buffer_addr = audiodriver.open_stream(current_pid()).unwrap();
    let ring_buffer = unsafe { &mut *(ring_buffer_addr as *mut SpscRingBuffer<AudioFrame>) };
    
    // Generate audio (e.g., sine wave)
    for i in 0..4096 {
        let sample = (i as f32 * 440.0 * 2.0 * PI / 48000.0).sin() * 8388607.0;
        let frame = AudioFrame {
            left: sample as i32,
            right: sample as i32,
        };
        
        // Zero-copy write!
        ring_buffer.push(frame).unwrap();
    }
    
    // Total latency: < 200μs
    // Linux ALSA: 1-5ms
    // Speedup: 5-25x
}
```

### 9.2 RT Priorities

```rust
/// Real-time priority scheduling
pub enum RtPriority {
    /// Highest priority (interrupt handlers)
    Interrupt = 0,
    
    /// Very high priority (audio, video DMA)
    RealTime = 1,
    
    /// Normal priority
    Normal = 2,
    
    /// Background tasks
    Background = 3,
}

pub struct RtScheduler {
    /// Per-priority run queues
    rt_queues: Vec<VecDeque<Pid>>,
    
    /// Dedicated RT worker threads
    rt_workers: Vec<WorkerThread>,
}

impl RtScheduler {
    /// Schedule process with RT priority
    pub fn schedule_rt(&mut self, pid: Pid, priority: RtPriority) {
        self.rt_queues[priority as usize].push_back(pid);
    }
    
    /// RT worker loop (never yields to normal tasks)
    pub fn rt_worker_loop(&self) {
        loop {
            // Check queues in priority order
            for queue in &self.rt_queues {
                if let Some(pid) = queue.pop_front() {
                    run_process(pid);
                }
            }
            
            // If no RT tasks, spin-wait (don't yield!)
            // This ensures RT tasks get CPU immediately
            core::hint::spin_loop();
        }
    }
}
```
---

## 10. Security Model

### 10.1 Signature Verification

#### 10.1.1 SGX-Protected Verification Logic

```rust
/// Signature verification runs in SGX enclave
/// This prevents tampering with verification code itself!
pub mod sgx_verify {
    use sgx_types::*;
    use sgx_tcrypto::*;
    
    /// Verify signature in SGX enclave
    #[no_mangle]
    pub extern "C" fn ecall_verify_signature(
        signature: &Signature,
        data: &[u8],
        public_key: &PublicKey
    ) -> sgx_status_t {
        // This code runs in SGX enclave (cannot be tampered!)
        
        // 1. Check signature format
        if !is_valid_signature_format(signature) {
            return sgx_status_t::SGX_ERROR_INVALID_PARAMETER;
        }
        
        // 2. Verify signature
        let result = match signature.algorithm {
            SignatureAlgorithm::Ed25519 => {
                verify_ed25519(signature.bytes, data, public_key)
            }
            SignatureAlgorithm::EcdsaP256 => {
                verify_ecdsa_p256(signature.bytes, data, public_key)
            }
            SignatureAlgorithm::Rsa4096 => {
                verify_rsa_4096(signature.bytes, data, public_key)
            }
        };
        
        if result {
            sgx_status_t::SGX_SUCCESS
        } else {
            sgx_status_t::SGX_ERROR_INVALID_SIGNATURE
        }
    }
    
    /// Verify certificate chain in SGX
    #[no_mangle]
    pub extern "C" fn ecall_verify_cert_chain(
        cert_chain: &[Certificate],
        root_cert: &Certificate
    ) -> sgx_status_t {
        // Verify each certificate in chain
        for i in 0..cert_chain.len() - 1 {
            let cert = &cert_chain[i];
            let issuer_cert = &cert_chain[i + 1];
            
            // Verify signature
            let data = cert.to_be_signed_data();
            let result = ecall_verify_signature(
                &cert.signature,
                &data,
                &issuer_cert.public_key
            );
            
            if result != sgx_status_t::SGX_SUCCESS {
                return result;
            }
            
            // Check validity period
            if !cert.is_valid_at(SystemTime::now()) {
                return sgx_status_t::SGX_ERROR_INVALID_STATE;
            }
        }
        
        // Verify root certificate
        let root = &cert_chain[cert_chain.len() - 1];
        if root.public_key != root_cert.public_key {
            return sgx_status_t::SGX_ERROR_INVALID_PARAMETER;
        }
        
        sgx_status_t::SGX_SUCCESS
    }
}
```

#### 10.1.2 Certificate Chain

```rust
/// Certificate for code signing
#[repr(C)]
pub struct Certificate {
    /// Serial number
    pub serial: u64,
    
    /// Subject (who this cert is for)
    pub subject: Subject,
    
    /// Issuer (who signed this cert)
    pub issuer: Subject,
    
    /// Public key
    pub public_key: PublicKey,
    
    /// Signature (from issuer)
    pub signature: Signature,
    
    /// Validity period
    pub valid_from: SystemTime,
    pub valid_until: SystemTime,
    
    /// Certificate level (S1/S2/S3/S4)
    pub sig_type: SignatureType,
    
    /// Extensions (capabilities, constraints)
    pub extensions: Vec<Extension>,
}

#[repr(C)]
pub struct Subject {
    pub common_name: String,        // e.g., "Mophere Foundation"
    pub organization: String,       // e.g., "Mophere OS Project"
    pub organizational_unit: String,
    pub country: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureType {
    S1,  // System core (internal use)
    S2,  // Drivers & infrastructure
    S3,  // Organizations
    S4,  // Individual developers
}

pub enum Extension {
    /// Allowed capabilities
    Capabilities(Vec<Capability>),
    
    /// Maximum delegation depth
    MaxPathLength(u32),
    
    /// Key usage constraints
    KeyUsage(KeyUsage),
}
```

### 10.2 Capability System  

*(Capability System content already included above in Chapter 10)*

---

## 11. Power Management

### 11.1 ACPI Integration

#### 11.1.1 acpihandler.k Service

```rust
/// ACPI handler service for power management
pub struct AcpiHandler {
    /// Service handle
    handle: ServiceHandle,
    
    /// Current power state
    power_state: Arc<AtomicU8>,
    
    /// Suspend callbacks
    suspend_callbacks: Vec<SuspendCallback>,
}

pub struct SuspendCallback {
    pub service_id: ServiceId,
    pub callback: unsafe extern "C" fn(event: PowerEvent),
}

#[derive(Debug, Clone, Copy)]
pub enum PowerEvent {
    Suspend,
    Resume,
    Hibernate,
    Shutdown,
}

impl AcpiHandler {
    /// Handle ACPI event
    pub fn handle_acpi_event(&mut self, event: AcpiEvent) {
        match event {
            AcpiEvent::PowerButton => {
                // Graceful shutdown
                self.initiate_shutdown();
            }
            AcpiEvent::SleepButton => {
                // Suspend to RAM
                self.initiate_suspend();
            }
            AcpiEvent::LidClose => {
                // Laptop lid closed: suspend
                self.initiate_suspend();
            }
            AcpiEvent::BatteryLow => {
                // Battery critical: hibernate
                self.initiate_hibernate();
            }
        }
    }
    
    /// Suspend to RAM (S3 state)
    fn initiate_suspend(&mut self) {
        log_info!("Initiating system suspend...");
        
        // 1. Notify all services
        for callback in &self.suspend_callbacks {
            unsafe { (callback.callback)(PowerEvent::Suspend) };
        }
        
        // 2. Stop all non-essential L1 services
        stop_non_essential_services();
        
        // 3. Flush disk caches
        sync_all_filesystems();
        
        // 4. Save CPU state
        save_cpu_state();
        
        // 5. Program ACPI for S3
        unsafe {
            acpi_enter_s3();
        }
        
        // (System suspends here)
        
        // 6. Resume: restore CPU state
        restore_cpu_state();
        
        // 7. Restart services
        restart_stopped_services();
        
        // 8. Notify resume
        for callback in &self.suspend_callbacks {
            unsafe { (callback.callback)(PowerEvent::Resume) };
        }
        
        log_info!("System resumed from suspend");
    }
    
    /// Hibernate to disk (S4 state)
    fn initiate_hibernate(&mut self) {
        log_info!("Initiating hibernate...");
        
        // 1. Save all memory to disk
        let hibernate_file = PathBuf::from("/var/hibernate.img");
        save_memory_to_disk(&hibernate_file);
        
        // 2. Shutdown system
        unsafe {
            acpi_shutdown();
        }
    }
}
```

### 11.2 Mobile Optimization

#### 11.2.1 Screen-Off Optimizations

```rust
/// When screen turns off, reduce power consumption
pub struct PowerOptimizer {
    /// Screen state
    screen_on: AtomicBool,
    
    /// Background app policies
    bg_policies: HashMap<Pid, BackgroundPolicy>,
}

pub enum BackgroundPolicy {
    /// Allow unrestricted (for audio, downloads, etc.)
    Unrestricted,
    
    /// Throttle to 10% CPU
    Throttled,
    
    /// Suspend until screen on
    Suspended,
}

impl PowerOptimizer {
    /// Handle screen state change
    pub fn on_screen_state_change(&mut self, screen_on: bool) {
        self.screen_on.store(screen_on, Ordering::Release);
        
        if !screen_on {
            // Screen off: apply power optimizations
            
            // 1. Reduce thread pool sizes
            reduce_thread_pools();
            
            // 2. Throttle background apps
            for (pid, policy) in &self.bg_policies {
                match policy {
                    BackgroundPolicy::Throttled => {
                        set_cpu_quota(*pid, 10);  // 10% CPU
                    }
                    BackgroundPolicy::Suspended => {
                        suspend_process(*pid);
                    }
                    BackgroundPolicy::Unrestricted => {
                        // Do nothing
                    }
                }
            }
        } else {
            // Screen on: restore full power
            
            // 1. Restore thread pools
            restore_thread_pools();
            
            // 2. Resume suspended apps
            for (pid, policy) in &self.bg_policies {
                if *policy == BackgroundPolicy::Suspended {
                    resume_process(*pid);
                }
            }
        }
    }
}
```

---

## 12. File System and VFS

### 12.1 Plan 9-Inspired Service Mounting

```rust
/// VFS is implemented through service mounting
/// Everything is a service, not just files!
pub struct VfsManager {
    /// Mount table: path → service
    mount_table: Arc<RwLock<HashMap<PathBuf, MountPoint>>>,
}

#[repr(C)]
pub struct MountPoint {
    pub service_id: ServiceId,
    pub mount_path: PathBuf,
    pub mount_type: MountType,
    pub options: MountOptions,
}

#[derive(Debug, Clone)]
pub enum MountType {
    /// Direct service call (highest performance)
    ServiceCall,
    
    /// Socket-based (for remote/network mounts)
    Socket { addr: SocketAddr },
    
    /// Pipe-based (for declarative routing)
    Pipe { port: PortId },
    
    /// IPC channel
    IpcChannel { neg_addr: VAddr },
}

impl VfsManager {
    /// Mount service to path
    pub fn mount(
        &mut self,
        path: impl Into<PathBuf>,
        service_id: ServiceId,
        mount_type: MountType,
        options: MountOptions
    ) -> Result<(), VfsError> {
        let path = path.into();
        
        // Verify service has FS capability
        let metadata = get_service_metadata(service_id)?;
        if !metadata.capabilities.iter().any(|c| matches!(c, Capability::FileSystem)) {
            return Err(VfsError::InsufficientCapability);
        }
        
        // Store mount point
        self.mount_table.write().unwrap().insert(path.clone(), MountPoint {
            service_id,
            mount_path: path,
            mount_type,
            options,
        });
        
        Ok(())
    }
    
    /// Open file through VFS
    pub fn open(&self, path: &Path, flags: OpenFlags) -> Result<FileHandle, VfsError> {
        let mount_point = self.resolve(path)?;
        let rel_path = path.strip_prefix(&mount_point.mount_path).unwrap();
        
        match &mount_point.mount_type {
            MountType::ServiceCall => {
                // Direct IPC to service (fastest!)
                let request = FsRequest::Open {
                    path: rel_path.to_path_buf(),
                    flags,
                };
                let response = call_service_sync(mount_point.service_id, &request)?;
                
                match response {
                    FsResponse::OpenSuccess { fd } => Ok(FileHandle { fd, service_id: mount_point.service_id }),
                    _ => Err(VfsError::ServiceError("Open failed".to_string())),
                }
            }
            _ => todo!("Other mount types")
        }
    }
}
```

### 12.2 Example: Complex Remote Mount

```yaml
# /etc/mophere/mounts.yaml
mounts:
  - path: /remote/company-server
    type: pipe
    port: 9000
    routing:
      - step: frp_tunnel
        service: frp.k
        config:
          remote_host: company.example.com
          remote_port: 22
      - step: ssh_forward
        service: ssh.k
        config:
          ssh_key: /root/.ssh/id_rsa
      - step: nfs_mount
        service: nfs.k
        config:
          nfs_export: /export/shared
```

---

## 13. Shell and User Interface

### 13.1 Mosh (Mophere Shell)

#### 13.1.1 Shell Architecture

```rust
/// Mosh: Native shell built on zsh codebase
pub struct Mosh {
    /// Backend service handle
    backend: MoshBackend,
    
    /// Terminal interface (TTY)
    tty: TtyInterface,
    
    /// Command history
    history: CommandHistory,
    
    /// Environment variables
    env: HashMap<String, String>,
    
    /// Current working directory
    cwd: PathBuf,
}

impl Mosh {
    pub fn new() -> Result<Self, MoshError> {
        // 1. Load mosh.k backend
        let backend = MoshBackend::attach()?;
        
        // 2. Attach to TTY
        let tty = TtyInterface::stdio()?;
        
        // 3. Mount backend's servcall interface to TTY
        backend.mount_to_tty(&tty)?;
        
        Ok(Self {
            backend,
            tty,
            history: CommandHistory::load()?,
            env: load_environment()?,
            cwd: get_home_dir_path(),
        })
    }
    
    /// Main shell loop
    pub fn run(&mut self) -> Result<(), MoshError> {
        loop {
            // 1. Display prompt
            self.display_prompt();
            
            // 2. Read command
            let cmd = self.read_command_with_editing()?;
            
            // 3. Execute
            if let Err(e) = self.execute(&cmd) {
                eprintln!("mosh: {}", e);
            }
        }
    }
    
    fn display_prompt(&self) {
        let user = self.env.get("USER").unwrap_or(&"unknown".to_string());
        let hostname = get_hostname();
        
        // Modern prompt: --> user@host:path $
        print!("\x1b[1;32m-->\x1b[0m {}@{}:\x1b[1;34m{}\x1b[0m $ ", 
               user, hostname, self.cwd.display());
        io::stdout().flush().unwrap();
    }
    
    fn execute(&mut self, cmd: &str) -> Result<(), MoshError> {
        let (program, args) = parse_command(cmd)?;
        
        // Check if builtin
        if let Some(result) = self.execute_builtin(&program, &args) {
            return result;
        }
        
        // Check if L1 service
        if let Ok(service_id) = resolve_l1_service(&program) {
            return self.backend.call_service(service_id, &args);
        }
        
        // Execute as L2 program
        self.backend.exec_l2(&program, &args)
    }
}
```

### 13.2 High-Frequency Commands as L1 Services

```rust
/// ls.k - List directory (L1 service, S1 signature)
#[no_mangle]
pub extern "C" fn ls_main(args: &[String]) -> i32 {
    let path = args.get(0).map(|s| s.as_str()).unwrap_or(".");
    
    // Direct call to fsdriver.k (zero latency!)
    let fsdriver = find_service("fsdriver.k").unwrap();
    let entries = fsdriver.list_directory(path).unwrap();
    
    for entry in entries {
        if entry.is_dir {
            println!("\x1b[1;34m{}\x1b[0m/", entry.name);
        } else {
            println!("{}", entry.name);
        }
    }
    
    0
}

/// cat.k - Concatenate files
#[no_mangle]
pub extern "C" fn cat_main(args: &[String]) -> i32 {
    let fsdriver = find_service("fsdriver.k").unwrap();
    
    for path in args {
        match fsdriver.read_file(path) {
            Ok(content) => print!("{}", content),
            Err(e) => {
                eprintln!("cat: {}: {}", path, e);
                return 1;
            }
        }
    }
    
    0
}
```

### 13.3 Coreutils.k

```rust
/// coreutils.k bundles mid/low-frequency commands
pub struct Coreutils;

impl Coreutils {
    pub fn execute(cmd: &str, args: &[String]) -> Result<i32, CoreutilsError> {
        match cmd {
            "chmod" => Self::chmod(args),
            "chown" => Self::chown(args),
            "cp" => Self::cp(args),
            "mv" => Self::mv(args),
            "rm" => Self::rm(args),
            "mkdir" => Self::mkdir(args),
            "touch" => Self::touch(args),
            _ => Err(CoreutilsError::UnknownCommand),
        }
    }
    
    fn chmod(args: &[String]) -> Result<i32, CoreutilsError> {
        let mode = u32::from_str_radix(&args[0], 8)?;
        let path = &args[1];
        
        let fsdriver = find_service("fsdriver.k")?;
        fsdriver.chmod(path, mode)?;
        
        Ok(0)
    }
}
```

---

## 14. Implementation Roadmap

### Phase 1: MVP (3-6 months)

**Goal**: Boot to shell with basic services

**Deliverables**:
- [ ] L0 kernel skeleton (~10K LOC)
  - [ ] Basic scheduler (round-robin, single-core)
  - [ ] Memory manager (buddy allocator, shadow PID space)
  - [ ] MPMC queue implementation
  - [ ] Simple IOMMU manager (software checks only)
  - [ ] Boot sequence with signature verification stub
  
- [ ] phered.k (service registry)
  - [ ] Service registration
  - [ ] HMAC key generation
  - [ ] Basic capability checking
  
- [ ] rtbhandler.k (interrupt dispatcher)
  - [ ] IRQ handler registration
  - [ ] Basic interrupt routing
  
- [ ] l2handler.k (L2 request broker)
  - [ ] Request queue
  - [ ] Simple worker pool (no auto-scaling yet)
  
- [ ] fsdriver.k (minimal file system)
  - [ ] Read-only ext4 support
  - [ ] Basic file operations (open, read, close)
  
- [ ] Minimal VFS
  - [ ] Mount table
  - [ ] Path resolution
  - [ ] Service call routing
  
- [ ] dash shell (ported)
  - [ ] Basic command execution
  - [ ] Builtins: cd, pwd, exit
  
- [ ] Hello World L2 program
  - [ ] Demonstrate L2→L1→L0 communication
  - [ ] Zero-copy IPC verification

**Success Criteria**:
- System boots to shell prompt
- Can execute basic commands (ls, cat, echo)
- IPC latency < 100ns measured
- No kernel panics during normal operation

### Phase 2: Core Services (6-12 months)

**Goal**: Production-ready core with auto-scaling

**Deliverables**:
- [ ] Complete Watchdog system
  - [ ] Multi-component watchdog
  - [ ] Watcher pool for L1 services
  - [ ] CrashLoopBackOff detection
  - [ ] Trace file generation
  
- [ ] M-Registry
  - [ ] B-Link Tree implementation
  - [ ] MVCC transaction support
  - [ ] Snapshot/restore functionality
  - [ ] Garbage collection
  
- [ ] Mpkg (package manager)
  - [ ] Pacman-compatible CLI
  - [ ] Repository management
  - [ ] Dependency resolution
  - [ ] Signature verification integration
  
- [ ] pheresock.k (socket memmap)
  - [ ] Socket→memmap attachment
  - [ ] Zero-copy send/recv
  
- [ ] Full fsdriver.k
  - [ ] Read/write ext4 support
  - [ ] Other filesystems (btrfs, xfs)
  - [ ] Mount/unmount operations
  
- [ ] NUMA-aware scheduler
  - [ ] Per-node run queues
  - [ ] Work-stealing
  - [ ] Shadow PID affinity
  
- [ ] IOMMU hot/cold path
  - [ ] Hardware rule programming
  - [ ] Dynamic promotion/demotion
  - [ ] Hysteresis thresholds
  
- [ ] Mosh shell (native)
  - [ ] Line editing
  - [ ] History
  - [ ] Auto-completion
  - [ ] Syntax highlighting
  
- [ ] High-frequency commands as L1 services
  - [ ] ls.k, cat.k, grep.k
  - [ ] Direct fsdriver.k integration

**Success Criteria**:
- Watcher successfully restarts crashed services
- M-Registry survives 1M operations without corruption
- Mpkg installs/removes packages correctly
- IOMMU hot path handles 90% of DMA requests
- Mosh provides modern shell experience

### Phase 3: Ecosystem (12-24 months)

**Goal**: Full-featured OS with ecosystem

**Deliverables**:
- [ ] POSIX compatibility layer (vfs-compat.k)
  - [ ] Standard C library port
  - [ ] POSIX syscall emulation
  - [ ] Legacy program support
  
- [ ] Container support
  - [ ] PID segment allocator
  - [ ] Container manager
  - [ ] M-Registry subtrees
  - [ ] Fast creation/destruction (<50ms)
  
- [ ] Windows compatibility layer
  - [ ] Win32 API emulation
  - [ ] PE loader
  - [ ] System-level Wine integration
  
- [ ] Audio subsystem
  - [ ] audiodriver.k with PCIe passthrough
  - [ ] SPSC ring buffers
  - [ ] <200μs latency
  
- [ ] Network stack (netstack.k)
  - [ ] TCP/IP implementation
  - [ ] Socket API
  - [ ] Zero-copy loopback
  
- [ ] GPU drivers
  - [ ] Basic 2D acceleration
  - [ ] Vulkan/OpenGL support
  - [ ] DRM/KMS integration
  
- [ ] Package repository
  - [ ] Core packages (gcc, python, nodejs, etc.)
  - [ ] Build system
  - [ ] Automated testing
  
- [ ] Desktop environment
  - [ ] Wayland compositor
  - [ ] Window manager
  - [ ] Basic applications (terminal, browser, file manager)

**Success Criteria**:
- Run 80% of Linux binaries through vfs-compat.k
- Container density: 1000+ containers per node with <1% overhead
- Audio latency competitive with professional systems
- Boot to desktop in <5 seconds (on NVMe SSD)

---

## 15. Appendices

### Appendix A: Comparison with Existing OSes

#### A.1 Architecture Comparison

| Feature | Linux | Windows | macOS | seL4 | Fuchsia | Mophere OS |
|---------|-------|---------|-------|------|---------|------------|
| **Kernel Type** | Monolithic | Hybrid | Hybrid | Microkernel | Microkernel | Three-Layer (L0/L1/L2) |
| **Kernel LOC** | ~20M | ~50M | ~15M | ~10K | ~500K | ~50K (L0 only) |
| **IPC Latency** | ~500ns | ~1μs | ~800ns | ~2μs | ~1.5μs | **~50ns** |
| **Context Switch** | ~2μs | ~3μs | ~2.5μs | ~1μs | ~1.5μs | **~100ns (shadow PID)** |
| **Driver Crash** | Kernel panic | BSOD | Kernel panic | Process restart | Component restart | **Auto-restart (Watcher)** |
| **Container Overhead** | ~5% (namespace) | ~10% (Hyper-V) | ~8% (VM) | N/A | ~3% | **<1% (PID segment)** |
| **Real-Time** | PREEMPT_RT patch | Limited | Limited | Yes (verified) | Yes | **Yes (PCIe passthrough)** |
| **File System** | VFS (inode/dentry) | NTFS/ReFS | APFS | Custom | Minfs | **Service mounting** |
| **Package Manager** | Multiple (apt/yum) | MSI/winget | pkg/brew | N/A | fx | **Mpkg (unified)** |
| **Config** | Text files (/etc) | Registry | plist | N/A | Config data | **M-Registry (MVCC)** |

#### A.2 Performance Benchmarks (Projected)

| Operation | Linux | Windows | Mophere OS | Speedup vs Linux |
|-----------|-------|---------|------------|------------------|
| **Process Creation (fork)** | 50μs | 100μs | **30μs** | 1.67x |
| **IPC (1KB message)** | 2μs | 3μs | **0.1μs** | 20x |
| **File open (cached)** | 1μs | 2μs | **0.5μs** | 2x |
| **Network send (localhost)** | 5μs | 8μs | **2μs (memmap)** | 2.5x |
| **Container startup** | 100ms | 200ms | **50ms** | 2x |
| **Audio latency (roundtrip)** | 5ms | 10ms | **0.2ms** | 25x |

### Appendix B: Glossary

- **Shadow PID**: Virtual PID in range 2^63 ~ 2^64, used for IPC memory mappings
- **Negative Address Space**: Virtual addresses < 0, representing IPC shared memory
- **Immutable Send**: IPC mode where sender transfers ownership and both ends become readonly
- **MPMC Queue**: Multi-Producer Multi-Consumer lockless queue for L1→L0 communication
- **Pool Service**: L1 service that can auto-scale (fork workers) based on load
- **Watcher**: L0 component that monitors pool services and triggers scaling/restart
- **Service Mounting**: Plan 9-style mechanism to attach services to filesystem paths
- **S1/S2/S3/S4**: Four-tier signature hierarchy for trust chain
- **L0**: Minimal kernel layer (~50K LOC)
- **L1**: Signed service mesh (Ring 3 with privileges)
- **L2**: User processes (optional signing)
- **AppEntry**: M-Registry object representing installed application
- **Ghost Process**: L2 process that syncs certificate revocation lists

### Appendix C: API Reference

#### C.1 Core Types

```rust
// src/mophere/core/types.rs

pub type Pid = u64;
pub type ServiceId = u64;
pub type VAddr = i128;
pub type PhysAddr = u64;

pub const PID_REAL_MAX: Pid = 0x7FFF_FFFF_FFFF_FFFF;
pub const PID_SHADOW_BASE: Pid = 0x8000_0000_0000_0000;
```

#### C.2 IPC API

```rust
// src/mophere/ipc/mod.rs

/// Allocate shared memory for bidirectional IPC
pub fn ipc_alloc_bidir(peer_pid: Pid, size: usize) 
    -> Result<(VAddr, VAddr), IpcError>;

/// Send data with ownership transfer
pub fn ipc_send_immutable<T>(peer_pid: Pid, data: T) 
    -> Result<IpcHandle<T>, IpcError>;

/// Create SPSC ring buffer
pub fn ipc_create_spsc<T>(
    producer_pid: Pid,
    consumer_pid: Pid,
    capacity: usize
) -> Result<SpscRingBuffer<T>, IpcError>;
```

#### C.3 Service API

```rust
// src/mophere/service/mod.rs

/// Register a service with phered.k
pub fn register_service(metadata: ServiceMetadata) 
    -> Result<ServiceHandle, RegistryError>;

/// Register a pool service with auto-scaling
pub fn register_pool_service(
    metadata: ServiceMetadata,
    config: PoolConfig
) -> Result<PoolHandle, RegistryError>;

/// Request a capability
pub fn request_capability(
    service_handle: &ServiceHandle,
    cap: Capability
) -> Result<(), CapabilityError>;
```

### Appendix D: Mono Mascot Design

**Concept**: Mono is not just a mascot - she is the personification of Mophere OS itself.

**Role**: Royal Secretary managing "petitions" (asynchronous requests)

**Visual Design**:
- Golden/honey-colored hair (symbolizing the "sphere" of Mophere)
- Bright green eyes (representing system status indicators)
- Victorian-style dress with steampunk elements
- Always holding a stack of documents (representing the request queue)
- Expressions change based on system load

**States**:
1. **Idle** (light load): Relaxed, smiling, a few documents
2. **Busy** (normal load): Focused, organizing documents efficiently
3. **Emergency** (high load): Determined expression, documents flying, urgency
4. **Overload** (critical): Flustered but not panicking, documents everywhere

**Catchphrases**:
- "Petition approved!" (when request succeeds)
- "This petition requires... consideration." (when request is complex)
- "Let me consult the registry..." (when checking M-Registry)
- "The watchdog is... watching." (when Watcher takes action)

---

**END OF TECHNICAL SPECIFICATION**

This document is living and will be updated as implementation progresses.

For questions, contributions, or feedback:
- GitHub: https://github.com/mophere-os/mophere
- Discord: https://discord.gg/mophere-os
- Email: dev@mophere.org

**Document Version**: 1.0.0-draft  
**Last Updated**: February 08, 2026  
**License**: MIT  
**Copyright**: © 2026 Mophere OS Foundation
