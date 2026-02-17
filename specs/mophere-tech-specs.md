# Mophere OS Technical Specification
**Version**: 1.0.0-draft  
**Date**: February 07, 2026  
**Status**: Pre-Implementation Specification  
**License**: MIT  

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Architecture Overview](#2-architecture-overview)
3. [Core Abstractions](#3-core-abstractions)
4. [Memory Management](#4-memory-management)
5. [Inter-Process Communication](#5-inter-process-communication)
6. [L1 Service Framework](#6-l1-service-framework)
7. [Trust and Security](#7-trust-and-security)
8. [File System and VFS](#8-file-system-and-vfs)
9. [Process Management](#9-process-management)
10. [Package Management](#10-package-management)
11. [Shell and User Interface](#11-shell-and-user-interface)
12. [Hardware Abstraction](#12-hardware-abstraction)
13. [Watchdog and Reliability](#13-watchdog-and-reliability)
14. [Performance Optimizations](#14-performance-optimizations)
15. [API Reference](#15-api-reference)
16. [Comparison with Existing OSes](#16-comparison-with-existing-oses)
17. [Implementation Roadmap](#17-implementation-roadmap)
18. [Appendices](#18-appendices)

---

## 1. Executive Summary

### 1.1 Vision

Mophere OS is a cloud-native, microservices-oriented operating system designed for the era of containerization and edge computing. It combines the performance of monolithic kernels with the security of microkernels through a novel three-layer architecture and zero-copy IPC mechanism.

### 1.2 Core Design Principles

1. **Microservices Architecture**: Every system function is an independent L1 service
2. **Zero-Copy Communication**: Shadow PID space enables pointer-based IPC
3. **Signature-Based Trust**: S1/S2/S3/S4 signature hierarchy replaces traditional privilege rings
4. **Plan 9 Inspiration**: Everything is a mountable service, not just a file
5. **Cloud-Native DNA**: Built for containers, horizontal scaling, and distributed systems

### 1.3 Key Innovations

| Innovation | Description | Benefit |
|-----------|-------------|---------|
| Shadow PID Space | PID 2^63 ~ 2^64 reserved for IPC mappings | Zero-copy IPC without page table overhead |
| MPMC Message Queue | Multi-producer, multi-consumer with HMAC | Unified L1→L0 communication channel |
| Service Mounting | VFS through service attachment | Plan 9-like flexibility + native performance |
| Pool Services | Auto-scaling L1 services with Watchers | Kubernetes-style HPA in the kernel |
| Immutable Sends | Ownership transfer with readonly marking | Safe zero-copy across trust boundaries |

### 1.4 Target Use Cases

- **Container Orchestration Nodes**: Run 1000+ containers with minimal overhead
- **Real-Time Audio/Video**: <200μs latency through PCIe passthrough
- **Edge Computing**: Secure service mesh for IoT gateways
- **Cloud Infrastructure**: Hypervisor alternative with better isolation

---

## 2. Architecture Overview

### 2.1 Three-Layer Model

```
┌────────────────────────────────────────────────────────┐
│  L2: User Processes                                    │
│  - POSIX programs (through vfs-compat.k)               │
│  - Native Mophere programs (direct service calls)      │
│  - Containers (PID segment isolation)                  │
└────────────────────────────────────────────────────────┘
                         ↕ (IPC via negative address space)
┌────────────────────────────────────────────────────────┐
│  L1: Service Mesh (Signed .k modules)                  │
│  ├─ Core Services                                      │
│  │   ├─ phered.k         (Service registry)            │
│  │   ├─ rtbhandler.k     (Interrupt dispatcher)        │
│  │   ├─ l2handler.k      (L2 request broker)           │
│  │   ├─ acpihandler.k    (Power management)            │
│  │   └─ pheresock.k      (Socket as memmap)            │
│  ├─ Storage & FS                                       │
│  │   ├─ fsdriver.k       (File system driver)          │
│  │   └─ vfs-compat.k     (POSIX VFS layer)             │
│  ├─ Network                                            │
│  │   └─ netstack.k       (Network stack)               │
│  ├─ Hardware Drivers                                   │
│  │   ├─ audiodriver.k    (Audio with PCIe passthrough) │
│  │   ├─ gpudriver.k      (GPU driver)                  │
│  │   └─ ...              (Vendor-specific: realtek.k)  │
│  ├─ System Utilities                                   │
│  │   ├─ ls.k, cat.k, grep.k (High-frequency commands)  │
│  │   ├─ coreutils.k      (Mid/low-frequency commands)  │
│  │   └─ mosh.k           (Native shell backend)        │
│  └─ Configuration                                      │
│      ├─ mpkg.k           (Package manager)             │
│      └─ ghost.k          (Certificate revocation sync) │
└────────────────────────────────────────────────────────┘
                         ↕ (MPMC queue + HMAC)
┌────────────────────────────────────────────────────────┐
│  L0: Minimal Kernel                                    │
│  ├─ Scheduler (NUMA-aware, work-stealing)              │
│  ├─ Memory Manager (Shadow PID, buddy allocator)       │
│  ├─ IOMMU Manager (Hot/cold path separation)           │
│  ├─ MPMC Router (Message queue with HMAC verification) │
│  ├─ Watchdog System (Multi-component self-healing)     │
│  └─ Boot & Init (Signature verification, TPM)          │
└────────────────────────────────────────────────────────┘
```

### 2.2 Comparison with Traditional Architectures

| Aspect | Monolithic (Linux) | Microkernel (seL4) | Mophere OS |
|--------|-------------------|-------------------|------------|
| Kernel Size | ~20M LOC | ~10K LOC | ~50K LOC (L0 only) |
| IPC Mechanism | Copy-based syscalls | Message passing | Zero-copy shadow PID |
| IPC Latency | ~500ns (syscall) | ~2μs (context switch) | ~50ns (pointer deref) |
| Driver Location | Kernel space | User space | L1 (signed user space) |
| Modularity | Low (everything linked) | High (isolated processes) | Very High (independent services) |
| Crash Isolation | No (kernel panic) | Yes (process isolation) | Yes + auto-restart (Watcher) |
| Container Support | Namespace overhead | Not optimized | Native (PID segments) |

---

## 3. Core Abstractions

### 3.1 PID Space Design

```rust
/// PID space is divided into two regions:
/// - Real PIDs: 1 ~ 2^63-1
/// - Shadow PIDs: 2^63 ~ 2^64-1 (used for IPC memory mappings)
pub type Pid = u64;

pub const PID_REAL_MAX: Pid = 0x7FFF_FFFF_FFFF_FFFF;
pub const PID_SHADOW_BASE: Pid = 0x8000_0000_0000_0000;

/// Convert real PID to shadow PID (simple bit-flip)
#[inline]
pub fn to_shadow_pid(real_pid: Pid) -> Pid {
    real_pid | PID_SHADOW_BASE
}

/// Convert shadow PID back to real PID
#[inline]
pub fn from_shadow_pid(shadow_pid: Pid) -> Pid {
    shadow_pid & PID_REAL_MAX
}

/// Check if a PID is shadow
#[inline]
pub fn is_shadow_pid(pid: Pid) -> bool {
    (pid & PID_SHADOW_BASE) != 0
}
```

### 3.2 Negative Address Space

```rust
/// Virtual addresses can be negative, representing IPC mappings
/// Negative addresses map to memory in the shadow PID space
pub type VAddr = i128;

/// Memory segment in unified address space (positive or negative)
#[repr(C)]
pub struct MemorySegment {
    /// Start address (can be negative for IPC mappings)
    pub vaddr_start: VAddr,
    /// End address (inclusive)
    pub vaddr_end: VAddr,
    /// Physical pages backing this segment
    pub phys_pages: Vec<PhysAddr>,
    /// Permissions (R/W/X)
    pub permissions: Permissions,
    /// Metadata: segment size, allocation time, etc.
    pub msize: usize,
    pub msegpos: u64,
}

#[repr(C)]
pub struct Permissions {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}
```

### 3.3 Service Identification

```rust
/// Every L1 service has a unique ID
pub type ServiceId = u64;

/// Service metadata registered with phered.k
#[repr(C)]
pub struct ServiceMetadata {
    pub id: ServiceId,
    pub name: String,          // e.g., "fsdriver.k"
    pub signature: Signature,  // S1/S2 signature
    pub hmac_key: HmacKey,     // For L1→L0 communication
    pub capabilities: Vec<Capability>,  // Requested permissions
    pub is_pool: bool,         // Whether this is a pool service
    pub pool_config: Option<PoolConfig>,
}

#[repr(C)]
pub struct PoolConfig {
    pub min_workers: u32,
    pub max_workers: u32,
    pub scale_threshold: f32,  // 0.0-1.0, queue depth percentage
    pub health_check_fn: fn() -> bool,
}
```

---

## 4. Memory Management

### 4.1 Unified Memory Descriptor

```rust
/// Each process has a unified memory descriptor
/// No separate page tables for shadow PID - it's all in one structure
#[repr(C)]
pub struct ProcessMemory {
    pub pid: Pid,
    pub shadow_pid: Pid,  // Automatically calculated: pid | PID_SHADOW_BASE
    
    /// All memory segments (positive and negative addresses mixed)
    pub segments: BTreeMap<VAddr, MemorySegment>,
    
    /// CR3 register value (page table base)
    pub cr3: PhysAddr,
}
```

### 4.2 Buddy Allocator for Negative Space

```rust
/// Negative space uses buddy allocator for large blocks
/// Small blocks (<256 bytes) use slab allocator
pub struct NegativeSpaceAllocator {
    /// Buddy allocator for blocks >= 256 bytes
    buddy: BuddyAllocator,
    
    /// Slab allocator for small blocks
    slab: SlabAllocator<256>,
}

impl NegativeSpaceAllocator {
    pub fn allocate(&mut self, size: usize) -> VAddr {
        if size < 256 {
            // Small block: use slab
            let ptr = self.slab.allocate();
            -ptr as VAddr  // Make it negative
        } else {
            // Large block: use buddy
            let ptr = self.buddy.allocate(size);
            -ptr as VAddr
        }
    }
    
    pub fn deallocate(&mut self, addr: VAddr) {
        let pos_addr = (-addr) as usize;
        if pos_addr < 256 {
            self.slab.deallocate(pos_addr);
        } else {
            self.buddy.deallocate(pos_addr);
        }
    }
}
```

### 4.3 IOMMU Hot/Cold Path

```rust
/// IOMMU rules are managed with hot/cold separation
pub struct IommuManager {
    /// Hot rules: hardware-accelerated (limited slots, e.g., 100)
    hot_rules: Vec<IommuRule>,
    
    /// Cold rules: software-checked (unlimited)
    cold_rules: HashMap<DmaAddr, IommuRule>,
    
    /// Access frequency tracker
    access_tracker: HashMap<DmaAddr, AccessStats>,
}

#[repr(C)]
pub struct IommuRule {
    pub device_id: DeviceId,
    pub allowed_regions: Vec<MemoryRange>,
}

impl IommuManager {
    /// Promote cold rule to hot if access frequency exceeds threshold
    pub fn maybe_promote(&mut self, addr: DmaAddr) {
        if let Some(stats) = self.access_tracker.get_mut(&addr) {
            stats.access_count += 1;
            
            if stats.access_count > HOT_THRESHOLD && self.hot_rules.len() < MAX_HOT_RULES {
                // Promote to hot
                if let Some(rule) = self.cold_rules.remove(&addr) {
                    self.hot_rules.push(rule);
                    // Program hardware IOMMU
                    program_iommu_rule(&rule);
                }
            }
        }
    }
    
    /// Demote hot rule to cold if access frequency drops
    pub fn maybe_demote(&mut self) {
        // Periodically check hot rules
        for (i, rule) in self.hot_rules.iter().enumerate() {
            let addr = rule.allowed_regions[0].start;
            if let Some(stats) = self.access_tracker.get(&addr) {
                if stats.access_count < COLD_THRESHOLD {
                    // Demote to cold
                    let rule = self.hot_rules.swap_remove(i);
                    self.cold_rules.insert(addr, rule);
                    // Remove from hardware IOMMU
                    unprogram_iommu_rule(&rule);
                }
            }
        }
    }
}
```

---

## 5. Inter-Process Communication

### 5.1 Three IPC Modes

```rust
/// IPC Mode 1: Bidirectional Memory Map (Both ends RW)
pub fn ipc_bidir_memmap(
    src_pid: Pid,
    dst_pid: Pid,
    size: usize
) -> Result<(VAddr, VAddr), IpcError> {
    // Allocate shared physical pages
    let phys_pages = allocate_pages(size)?;
    
    // Map to negative space of both processes (both RW)
    let src_neg_addr = map_to_negative_space(src_pid, &phys_pages, Permissions::RW)?;
    let dst_neg_addr = map_to_negative_space(dst_pid, &phys_pages, Permissions::RW)?;
    
    Ok((src_neg_addr, dst_neg_addr))
}

/// IPC Mode 2: Immutable Send (Both ends R, ownership transfer)
pub fn ipc_immutable_send<T>(
    src_pid: Pid,
    dst_pid: Pid,
    data: T
) -> Result<IpcHandle<T>, IpcError> {
    // Take ownership of data
    let ptr = Box::into_raw(Box::new(data));
    
    // Mark as readonly in source process
    mark_readonly(src_pid, ptr)?;
    
    // Map to destination's negative space (readonly)
    let dst_neg_addr = map_readonly(dst_pid, ptr)?;
    
    // Return handle that will restore ownership when dropped
    Ok(IpcHandle {
        src_pid,
        ptr,
        _phantom: PhantomData,
    })
}

pub struct IpcHandle<T> {
    src_pid: Pid,
    ptr: *mut T,
    _phantom: PhantomData<T>,
}

impl<T> Drop for IpcHandle<T> {
    fn drop(&mut self) {
        // Restore ownership to source process
        unmark_readonly(self.src_pid, self.ptr);
    }
}

/// IPC Mode 3: SPSC Ring Buffer (Producer RW, Consumer R)
pub struct SpscRingBuffer<T> {
    buffer: Vec<T>,
    read_pos: AtomicUsize,
    write_pos: AtomicUsize,
    capacity: usize,
}

impl<T: Copy> SpscRingBuffer<T> {
    pub fn new(capacity: usize, producer_pid: Pid, consumer_pid: Pid) -> Result<Self, IpcError> {
        let phys_pages = allocate_pages(capacity * size_of::<T>())?;
        
        // Producer: RW
        map_to_negative_space(producer_pid, &phys_pages, Permissions::RW)?;
        
        // Consumer: R
        map_to_negative_space(consumer_pid, &phys_pages, Permissions::R)?;
        
        Ok(Self {
            buffer: unsafe { Vec::from_raw_parts(phys_pages[0] as *mut T, 0, capacity) },
            read_pos: AtomicUsize::new(0),
            write_pos: AtomicUsize::new(0),
            capacity,
        })
    }
    
    pub fn push(&mut self, item: T) -> Result<(), IpcError> {
        let write = self.write_pos.load(Ordering::Acquire);
        let read = self.read_pos.load(Ordering::Acquire);
        
        if (write + 1) % self.capacity == read {
            return Err(IpcError::BufferFull);
        }
        
        self.buffer[write] = item;
        self.write_pos.store((write + 1) % self.capacity, Ordering::Release);
        Ok(())
    }
    
    pub fn pop(&self) -> Option<T> {
        let read = self.read_pos.load(Ordering::Acquire);
        let write = self.write_pos.load(Ordering::Acquire);
        
        if read == write {
            return None;
        }
        
        let item = self.buffer[read];
        self.read_pos.store((read + 1) % self.capacity, Ordering::Release);
        Some(item)
    }
}
```

### 5.2 MPMC Message Queue (L1→L0)

```rust
/// Unified message queue for all L1 services to communicate with L0
pub struct MpmcQueue {
    /// Lockless ring buffer (crossbeam-style)
    buffer: RingBuffer<Envelope>,
    
    /// Service registry (for HMAC key lookup)
    service_keys: HashMap<ServiceId, HmacKey>,
}

#[repr(C)]
pub struct Envelope {
    pub service_id: ServiceId,
    pub ptr: *const u8,        // Pointer to actual payload (in shared memory)
    pub size: usize,            // Size of payload
    pub hash: [u8; 32],        // BLAKE3 hash of payload
    pub hmac: [u8; 32],        // HMAC of hash (not payload!)
}

impl MpmcQueue {
    /// L1 service sends message to L0
    pub fn send(&self, service_id: ServiceId, payload: &[u8]) -> Result<(), QueueError> {
        // Allocate shared memory for payload
        let shared_ptr = allocate_shared_memory(payload.len())?;
        unsafe { core::ptr::copy_nonoverlapping(payload.as_ptr(), shared_ptr as *mut u8, payload.len()) };
        
        // Mark as readonly (immutable send)
        mark_readonly_memory(shared_ptr, payload.len())?;
        
        // Compute hash of payload
        let hash = blake3::hash(payload);
        
        // Compute HMAC of hash (much faster than HMAC of entire payload!)
        let key = self.service_keys.get(&service_id).ok_or(QueueError::UnknownService)?;
        let hmac = hmac_sha256(&hash, key);
        
        // Create envelope (only 72 bytes!)
        let envelope = Envelope {
            service_id,
            ptr: shared_ptr,
            size: payload.len(),
            hash,
            hmac,
        };
        
        // Push to lockless queue
        self.buffer.push(envelope)?;
        
        Ok(())
    }
    
    /// L0 worker receives and verifies message
    pub fn recv(&self) -> Option<VerifiedMessage> {
        let envelope = self.buffer.pop()?;
        
        // Verify HMAC
        let key = self.service_keys.get(&envelope.service_id)?;
        if !verify_hmac(&envelope.hash, &envelope.hmac, key) {
            log_security_violation(envelope.service_id);
            return None;
        }
        
        // Optionally verify hash (paranoid mode)
        // Usually not needed since memory is marked readonly
        
        // Zero-copy access to payload
        let payload = unsafe { core::slice::from_raw_parts(envelope.ptr, envelope.size) };
        
        Some(VerifiedMessage {
            service_id: envelope.service_id,
            payload,
        })
    }
}
```

---

## 6. L1 Service Framework

### 6.1 Service Registration (phered.k)

```rust
/// phered.k is the service registry
/// It can be loaded on-demand and doesn't need to be persistent
pub trait ServiceRegistry {
    /// Register a new L1 service
    fn register_service(&mut self, metadata: ServiceMetadata) -> Result<ServiceHandle, RegistryError>;
    
    /// Register a pool service (auto-scaling)
    fn register_pool_service(
        &mut self,
        metadata: ServiceMetadata,
        pool_config: PoolConfig
    ) -> Result<PoolHandle, RegistryError>;
    
    /// Unregister a service (blue-green shutdown)
    fn unregister_service(&mut self, service_id: ServiceId, force: bool) -> Result<(), RegistryError>;
}

#[repr(C)]
pub struct ServiceHandle {
    pub service_id: ServiceId,
    pub mpmc_channel: MpmcSender,  // For sending to L0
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
        self.send_to_l0(&serialize(&request))
    }
}

/// Pool service gets a watcher in L0
#[repr(C)]
pub struct PoolHandle {
    pub base: ServiceHandle,
    pub watcher_id: WatcherId,
}
```

### 6.2 Watcher System

```rust
/// Watchers monitor pool services and auto-scale them
pub struct Watcher {
    pub id: WatcherId,
    pub service_id: ServiceId,
    pub pool_config: PoolConfig,
    
    /// Shared memory for metrics (written by pool service)
    pub metrics: Arc<PoolMetrics>,
}

#[repr(C)]
pub struct PoolMetrics {
    pub current_workers: AtomicU32,
    pub queue_depth: AtomicU32,
    pub avg_latency_us: AtomicU32,
    pub crash_count: AtomicU32,
}

impl Watcher {
    /// Called periodically by L0 watchdog (every 100ms)
    pub fn check_and_scale(&mut self) -> WatcherAction {
        let metrics = &self.metrics;
        let depth = metrics.queue_depth.load(Ordering::Relaxed);
        let workers = metrics.current_workers.load(Ordering::Relaxed);
        
        let load = depth as f32 / (workers * 10) as f32;  // Assuming ~10 tasks/worker capacity
        
        if load > self.pool_config.scale_threshold && workers < self.pool_config.max_workers {
            // Scale up
            WatcherAction::ScaleUp {
                target_workers: (workers * 2).min(self.pool_config.max_workers),
            }
        } else if load < (self.pool_config.scale_threshold * 0.5) && workers > self.pool_config.min_workers {
            // Scale down
            WatcherAction::ScaleDown {
                target_workers: (workers / 2).max(self.pool_config.min_workers),
            }
        } else if metrics.crash_count.load(Ordering::Relaxed) > 3 {
            // CrashLoopBackOff
            WatcherAction::KernelPanic {
                reason: "Service crashed 3+ times",
                trace_file: format!("{}.l1.krnl.trace", self.service_id),
            }
        } else {
            WatcherAction::NoAction
        }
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

### 6.3 Core L1 Services

#### 6.3.1 rtbhandler.k (Interrupt Dispatcher)

```rust
/// Real-Time Broker Handler - dispatches hardware interrupts to L1 services
pub struct RtbHandler {
    /// Map IRQ number to handler function
    irq_handlers: HashMap<u8, Vec<IrqHandler>>,
    
    /// Worker pool for interrupt processing
    worker_pool: Vec<WorkerThread>,
}

pub struct IrqHandler {
    pub service_id: ServiceId,
    pub handler_fn: fn(irq: u8),
}

impl RtbHandler {
    pub fn register_irq_handler(&mut self, irq: u8, handler: IrqHandler) {
        self.irq_handlers.entry(irq).or_default().push(handler);
    }
    
    /// Called by L0 when hardware interrupt occurs
    pub fn on_interrupt(&self, irq: u8) {
        if let Some(handlers) = self.irq_handlers.get(&irq) {
            for handler in handlers {
                // Dispatch to appropriate service
                (handler.handler_fn)(irq);
            }
        } else {
            log_spurious_irq(irq);
        }
        
        // Send EOI to hardware
        unsafe { send_eoi(irq) };
    }
}
```

#### 6.3.2 l2handler.k (L2 Request Broker)

```rust
/// Handles requests from L2 processes
/// Can auto-scale (fork new instances when queue is deep)
pub struct L2Handler {
    /// Request queue
    queue: Arc<MpmcQueue>,
    
    /// Worker threads
    workers: Vec<WorkerThread>,
    
    /// Shared metrics for watcher
    metrics: Arc<PoolMetrics>,
}

impl L2Handler {
    /// Auto-fork when needed
    pub fn maybe_fork(&self) -> Result<(), ForkError> {
        let depth = self.metrics.queue_depth.load(Ordering::Relaxed);
        let workers = self.metrics.current_workers.load(Ordering::Relaxed);
        
        if depth > (workers * 10) {
            // Need more workers
            let child_pid = fork()?;
            if child_pid == 0 {
                // Child process: register with phered.k
                let phered = find_or_load_phered()?;
                phered.register_service(/* metadata */)?;
                
                // Start processing
                self.run();
            }
        }
        Ok(())
    }
}
```

#### 6.3.3 pheresock.k (Socket as Memmap)

```rust
/// Converts sockets into memory-mapped IPC channels
pub struct PhereSock {
    /// Active socket mappings
    mappings: HashMap<SocketFd, MemmapInfo>,
}

#[repr(C)]
pub struct MemmapInfo {
    pub local_addr: VAddr,   // Negative address in local process
    pub remote_addr: VAddr,  // Negative address in remote process
    pub size: usize,
    pub mode: IpcMode,       // Bidirectional, Immutable, SPSC
}

impl PhereSock {
    /// Attach a socket to IPC memmap
    pub fn attach(&mut self, socket_fd: SocketFd, mode: IpcMode) -> Result<VAddr, SockError> {
        // Allocate shared memory
        let size = DEFAULT_SOCKET_BUFFER_SIZE;
        let phys_pages = allocate_pages(size)?;
        
        // Map to both ends
        let (local_addr, remote_addr) = match mode {
            IpcMode::Bidirectional => {
                let local = map_to_negative_space(current_pid(), &phys_pages, Permissions::RW)?;
                let remote = map_to_negative_space(remote_pid(socket_fd)?, &phys_pages, Permissions::RW)?;
                (local, remote)
            }
            IpcMode::Immutable => {
                let local = map_to_negative_space(current_pid(), &phys_pages, Permissions::R)?;
                let remote = map_to_negative_space(remote_pid(socket_fd)?, &phys_pages, Permissions::R)?;
                (local, remote)
            }
            IpcMode::Spsc => {
                // Producer: RW, Consumer: R
                let local = map_to_negative_space(current_pid(), &phys_pages, Permissions::RW)?;
                let remote = map_to_negative_space(remote_pid(socket_fd)?, &phys_pages, Permissions::R)?;
                (local, remote)
            }
        };
        
        self.mappings.insert(socket_fd, MemmapInfo {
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
        
        // Zero-copy write to shared memory
        unsafe {
            let ptr = mapping.local_addr as *mut u8;
            core::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        }
        
        // Notify remote end (optional, for blocking sockets)
        // For non-blocking, remote polls the memory
        
        Ok(())
    }
}
```

---

## 8. File System and VFS

### 8.1 Plan 9-Inspired Service Mounting

```rust
/// VFS is implemented through service mounting, not traditional inode/dentry
pub struct VfsManager {
    /// Mount table: path → service
    mount_table: HashMap<PathBuf, MountPoint>,
}

#[repr(C)]
pub struct MountPoint {
    pub service_id: ServiceId,
    pub mount_path: PathBuf,
    pub mount_type: MountType,
    pub options: MountOptions,
}

pub enum MountType {
    /// Direct service call (high performance)
    ServiceCall,
    
    /// Socket-based (for remote/network mounts)
    Socket { addr: SocketAddr },
    
    /// Pipe-based (for declarative routing)
    Pipe { port: PortId },
}

impl VfsManager {
    /// Mount a service to a path
    pub fn mount(
        &mut self,
        path: impl Into<PathBuf>,
        service_id: ServiceId,
        mount_type: MountType
    ) -> Result<(), VfsError> {
        let path = path.into();
        
        // Verify service exists and has FS capability
        let service = get_service_metadata(service_id)?;
        if !service.capabilities.contains(&Capability::FileSystem) {
            return Err(VfsError::InsufficientCapability);
        }
        
        self.mount_table.insert(path.clone(), MountPoint {
            service_id,
            mount_path: path,
            mount_type,
            options: MountOptions::default(),
        });
        
        Ok(())
    }
    
    /// Resolve path to service
    pub fn resolve(&self, path: &Path) -> Result<&MountPoint, VfsError> {
        // Find longest matching prefix
        let mut best_match: Option<&MountPoint> = None;
        let mut best_len = 0;
        
        for (mount_path, mount_point) in &self.mount_table {
            if path.starts_with(mount_path) && mount_path.as_os_str().len() > best_len {
                best_match = Some(mount_point);
                best_len = mount_path.as_os_str().len();
            }
        }
        
        best_match.ok_or(VfsError::NoMountPoint)
    }
    
    /// Open file through service
    pub fn open(&self, path: &Path, flags: OpenFlags) -> Result<FileHandle, VfsError> {
        let mount_point = self.resolve(path)?;
        
        match &mount_point.mount_type {
            MountType::ServiceCall => {
                // Direct IPC to service
                let request = FsRequest::Open {
                    path: path.to_path_buf(),
                    flags,
                };
                let response = call_service(mount_point.service_id, &request)?;
                // ... handle response
            }
            MountType::Socket { addr } => {
                // Remote mount (e.g., NFS, FUSE over network)
                let sock = connect_socket(addr)?;
                let mapping = pheresock::attach(sock, IpcMode::Bidirectional)?;
                // ... send request through socket memmap
            }
            MountType::Pipe { port } => {
                // Declarative routing
                let pipe = get_pipe(*port)?;
                pipe.route_request(&request)?;
            }
        }
        
        // ...
        Ok(FileHandle { /* ... */ })
    }
}
```

### 8.2 Example: Complex Remote Mount

```yaml
# Declarative mount configuration
mounts:
  - path: /remote/server
    type: pipe
    port: 9000
    routing:
      - step: frp_tunnel
        config:
          remote_host: example.com
          remote_port: 22
      - step: ssh_forward
        config:
          ssh_key: /root/.ssh/id_rsa
      - step: nfs_mount
        config:
          nfs_export: /export/data
```

```rust
/// This complex mount can be achieved through declarative routing
/// User doesn't care about the intermediate steps
/// Just: "mount this remote path to /remote/server"
pub fn complex_mount_example() {
    let vfs = VfsManager::new();
    
    // Under the hood:
    // 1. Traffic hits port 9000 (local pipe)
    // 2. frp tunnels it to example.com:22
    // 3. SSH forwards to NFS server
    // 4. NFS mount provides filesystem interface
    // All transparent to user!
    
    vfs.mount(
        "/remote/server",
        NFS_SERVICE_ID,
        MountType::Pipe { port: 9000 }
    ).unwrap();
    
    // Now user can just:
    let file = vfs.open("/remote/server/file.txt", OpenFlags::READ).unwrap();
    // And it works!
}
```

---

## 10. Package Management

### 10.1 M-Registry Data Structure

```rust
/// M-Registry: B-Link Tree + MVCC for configuration management
pub struct MRegistry {
    /// Root of B-Link tree
    root: Arc<BLinkNode>,
    
    /// Current transaction ID
    current_txid: AtomicU64,
    
    /// Garbage collector for old versions
    gc: MvccGc,
}

#[repr(C)]
pub struct BLinkNode {
    /// Keys in this node (sorted)
    keys: Vec<RegistryKey>,
    
    /// Values (or child pointers if internal node)
    values: Vec<RegistryValue>,
    
    /// Link to right sibling (the "B-Link" part)
    right_link: Option<Arc<BLinkNode>>,
    
    /// High key (largest key in subtree)
    high_key: Option<RegistryKey>,
}

pub type RegistryKey = String;  // e.g., "/apps/firefox/version"

#[repr(C)]
pub struct RegistryValue {
    /// MVCC versions of this value
    versions: Vec<ValueVersion>,
}

#[repr(C)]
pub struct ValueVersion {
    pub txid: u64,
    pub data: RegistryData,
    pub is_deleted: bool,
}

pub enum RegistryData {
    /// Simple value
    String(String),
    Int(i64),
    Bool(bool),
    
    /// File pointer (for large configs)
    FilePointer { path: PathBuf },
    
    /// AppEntry (special type)
    AppEntry(AppEntry),
}

#[repr(C)]
pub struct AppEntry {
    pub app_id: String,         // e.g., "firefox"
    pub version: String,
    pub install_path: PathBuf,
    pub dependencies: Vec<String>,
    pub config_stub: RegistryKey,  // Points to config subtree
    pub signature: Signature,
}
```

### 10.2 Mpkg Interface (Pacman-style)

```rust
pub struct Mpkg {
    registry: Arc<MRegistry>,
    repo_manager: RepoManager,
}

impl Mpkg {
    /// -S: Install package
    pub fn install(&mut self, package: &str) -> Result<(), MpkgError> {
        // 1. Download package
        let pkg = self.repo_manager.download(package)?;
        
        // 2. Verify signature
        verify_signature(&pkg)?;
        
        // 3. Create AppEntry
        let app_entry = AppEntry {
            app_id: package.to_string(),
            version: pkg.version.clone(),
            install_path: PathBuf::from(format!("/usr/local/{}", package)),
            dependencies: pkg.dependencies.clone(),
            config_stub: format!("/apps/{}/config", package),
            signature: pkg.signature.clone(),
        };
        
        // 4. Register in M-Registry
        self.registry.set(
            &format!("/apps/{}", package),
            RegistryData::AppEntry(app_entry)
        )?;
        
        // 5. Extract files
        extract_package(&pkg, &app_entry.install_path)?;
        
        // 6. Activate L1 services if needed
        if let Some(l1_services) = pkg.l1_services {
            for service in l1_services {
                load_and_register_service(&service)?;
            }
        }
        
        Ok(())
    }
    
    /// -R: Remove package
    pub fn remove(&mut self, package: &str, force: bool) -> Result<(), MpkgError> {
        // 1. Get AppEntry
        let app_entry = self.registry.get(&format!("/apps/{}", package))?;
        
        // 2. Check dependencies (blue-green)
        if !force {
            let refcount = count_references(&app_entry)?;
            if refcount > 0 {
                return Err(MpkgError::StillInUse { refcount });
            }
        }
        
        // 3. Deactivate L1 services
        if let Some(services) = get_l1_services(&app_entry) {
            for service in services {
                unregister_service(service, force)?;
            }
        }
        
        // 4. Remove files
        remove_dir_all(&app_entry.install_path)?;
        
        // 5. Remove AppEntry (cascades to config_stub)
        self.registry.delete(&format!("/apps/{}", package))?;
        
        Ok(())
    }
    
    /// -Ss: Search repository
    pub fn search(&self, keyword: &str) -> Result<Vec<PackageInfo>, MpkgError> {
        self.repo_manager.search(keyword)
    }
    
    /// -Qi: Query installed package
    pub fn query_installed(&self, package: &str) -> Result<AppEntry, MpkgError> {
        self.registry.get(&format!("/apps/{}", package))
    }
    
    /// --snapshot create: Create configuration snapshot
    pub fn snapshot_create(&self, name: &str) -> Result<SnapshotId, MpkgError> {
        let snapshot = Snapshot {
            name: name.to_string(),
            txid: self.registry.current_txid.load(Ordering::Relaxed),
            timestamp: SystemTime::now(),
        };
        
        let snapshot_id = self.registry.create_snapshot(snapshot)?;
        Ok(snapshot_id)
    }
    
    /// --snapshot restore: Restore to snapshot
    pub fn snapshot_restore(&mut self, snapshot_id: SnapshotId) -> Result<(), MpkgError> {
        self.registry.restore_snapshot(snapshot_id)
    }
}
```

### 10.3 Mpkg CLI Examples

```bash
# Install packages
$ mpkg -S firefox
$ mpkg -S vim neovim emacs

# Remove packages
$ mpkg -R firefox
$ mpkg -R -f malware-package  # Force remove (for viruses/rootkits)

# Search
$ mpkg -Ss browser
$ mpkg -Qs installed-pkg

# Query
$ mpkg -Qi firefox           # Local package info
$ mpkg -Si firefox           # Remote package info

# List files
$ mpkg -Ql firefox

# File ownership
$ mpkg -Qo /usr/bin/firefox

# Update
$ mpkg -Sy                   # Sync package database
$ mpkg -Su                   # Update all packages
$ mpkg -Syu                  # Sync + update (most common)

# Clean cache
$ mpkg -Sc                   # Remove old cached packages
$ mpkg -Scc                  # Remove all cached packages

# Snapshots (Mophere-specific)
$ mpkg --snapshot create "before-upgrade"
$ mpkg --snapshot list
$ mpkg --snapshot restore snap_20260207_143022
```

---

## 11. Shell and User Interface

### 11.1 Mosh (Mophere Shell)

```rust
/// Mosh: Native shell built on top of zsh codebase
/// Backend runs as mosh.k (L1 service)
/// Frontend is the terminal UI
pub struct Mosh {
    /// Backend service handle
    backend: MoshBackend,
    
    /// Terminal interface
    tty: TtyInterface,
    
    /// Command history
    history: CommandHistory,
    
    /// Environment variables
    env: HashMap<String, String>,
}

impl Mosh {
    pub fn new() -> Result<Self, MoshError> {
        // Load mosh.k backend
        let backend = MoshBackend::attach()?;
        
        // Attach to TTY
        let tty = TtyInterface::stdio()?;
        
        // Mount servcall interface to stdio
        backend.mount_to_tty(&tty)?;
        
        Ok(Self {
            backend,
            tty,
            history: CommandHistory::load()?,
            env: load_environment()?,
        })
    }
    
    pub fn run(&mut self) -> Result<(), MoshError> {
        loop {
            // Display prompt
            self.display_prompt();
            
            // Read command
            let cmd = self.read_command()?;
            
            // Execute
            self.execute(&cmd)?;
        }
    }
    
    fn display_prompt(&self) {
        let user = self.env.get("USER").unwrap_or(&"unknown".to_string());
        let hostname = self.env.get("HOSTNAME").unwrap_or(&"mophere".to_string());
        let cwd = std::env::current_dir().unwrap_or_default();
        
        print!("--> {}@{}:{} $ ", user, hostname, cwd.display());
    }
    
    fn execute(&mut self, cmd: &str) -> Result<(), MoshError> {
        // Parse command
        let (program, args) = parse_command(cmd)?;
        
        // Check if it's a builtin
        if let Some(builtin) = self.get_builtin(&program) {
            return builtin(args);
        }
        
        // Check if it's an L1 service
        if let Ok(service_id) = resolve_l1_service(&program) {
            // Direct service call (high performance)
            return self.backend.call_service(service_id, args);
        }
        
        // Fall back to executing as L2 program
        self.backend.exec_l2(program, args)
    }
}
```

### 11.2 High-Frequency Commands as L1 Services

```rust
/// ls.k - List directory (L1 service, S1 signature)
#[no_mangle]
pub extern "C" fn ls_main(args: &[String]) -> i32 {
    let path = args.get(0).map(|s| s.as_str()).unwrap_or(".");
    
    // Direct call to fsdriver.k
    let entries = fsdriver::list_directory(path).unwrap();
    
    for entry in entries {
        println!("{}", entry.name);
    }
    
    0
}

/// cat.k - Concatenate files (L1 service, S1 signature)
#[no_mangle]
pub extern "C" fn cat_main(args: &[String]) -> i32 {
    for path in args {
        // Direct call to fsdriver.k (zero-copy!)
        let content = fsdriver::read_file(path).unwrap();
        print!("{}", content);
    }
    
    0
}

/// grep.k - Pattern matching (L1 service, S1 signature)
#[no_mangle]
pub extern "C" fn grep_main(args: &[String]) -> i32 {
    let pattern = &args[0];
    let files = &args[1..];
    
    for file in files {
        let content = fsdriver::read_file(file).unwrap();
        for line in content.lines() {
            if line.contains(pattern) {
                println!("{}:{}", file, line);
            }
        }
    }
    
    0
}
```

### 11.3 Coreutils.k (Mid/Low-Frequency Commands)

```rust
/// coreutils.k - Bundled implementation of standard Unix utilities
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
            "rmdir" => Self::rmdir(args),
            "touch" => Self::touch(args),
            "ln" => Self::ln(args),
            "stat" => Self::stat(args),
            // ... more commands
            _ => Err(CoreutilsError::UnknownCommand),
        }
    }
    
    fn chmod(args: &[String]) -> Result<i32, CoreutilsError> {
        let mode = u32::from_str_radix(&args[0], 8)?;
        let path = &args[1];
        
        fsdriver::chmod(path, mode)?;
        Ok(0)
    }
    
    // ... other implementations
}
```

---

## 16. Comparison with Existing OSes

### 16.1 Architecture Comparison

| Feature | Linux | Windows | macOS | seL4 | Fuchsia | Mophere OS |
|---------|-------|---------|-------|------|---------|------------|
| **Kernel Type** | Monolithic | Hybrid | Hybrid | Microkernel | Microkernel | Three-Layer (L0/L1/L2) |
| **L Kernel LOC** | ~20M | ~50M | ~15M | ~10K | ~500K | ~50K (L0 only) |
| **IPC Latency** | ~500ns | ~1μs | ~800ns | ~2μs | ~1.5μs | **~50ns** |
| **Context Switch** | ~2μs | ~3μs | ~2.5μs | ~1μs | ~1.5μs | **~100ns (shadow PID)** |
| **Driver Crash** | Kernel panic | BSOD | Kernel panic | Process restart | Component restart | **Auto-restart (Watcher)** |
| **Container Overhead** | ~5% (namespace) | ~10% (Hyper-V) | ~8% (VM) | N/A | ~3% | **<1% (PID segment)** |
| **Real-Time Support** | PREEMPT_RT patch | Limited | Limited | Yes (formally verified) | Yes | **Yes (PCIe passthrough)** |
| **File System** | VFS (inode/dentry) | NTFS/ReFS | APFS | Custom | Minfs | **Service mounting (Plan 9-like)** |
| **Package Manager** | Multiple (apt/yum/pacman) | MSI/winget | pkg/brew | N/A | fx | **Mpkg (unified)** |
| **Config Management** | Text files (/etc) | Registry (binary) | plist (XML/binary) | N/A | Config data | **M-Registry (B-Link+MVCC)** |
| **Signature Verification** | Optional (module signing) | Required (drivers) | Required | Built-in | Required | **Mandatory (S1/S2/S3/S4)** |
| **NUMA Support** | Yes | Yes | Yes (limited) | No | Yes | **Yes (built-in scheduler)** |

### 16.2 Performance Benchmarks (Projected)

| Operation | Linux | Windows | Mophere OS | Speedup vs Linux |
|-----------|-------|---------|------------|------------------|
| **Process Creation (fork)** | 50μs | 100μs | **30μs** | 1.67x |
| **IPC (1KB message)** | 2μs | 3μs | **0.1μs** | 20x |
| **File open (cached)** | 1μs | 2μs | **0.5μs** | 2x |
| **Network send (localhost)** | 5μs | 8μs | **2μs (memmap)** | 2.5x |
| **Container startup** | 100ms | 200ms | **50ms** | 2x |
| **Audio latency (roundtrip)** | 5ms | 10ms | **0.2ms** | 25x |

### 16.3 Security Model Comparison

| Aspect | Linux | Windows | Mophere OS |
|--------|-------|---------|------------|
| **Privilege Model** | UID/GID + capabilities | SID + ACL | **Signature hierarchy (S1/S2/S3/S4)** |
| **Driver Signing** | Optional | Required (since Vista) | **Mandatory + revocation** |
| **Rootkit Prevention** | SELinux/AppArmor | PatchGuard | **L0 Watchdog + IOMMU** |
| **Memory Protection** | ASLR + DEP | ASLR + DEP + CFG | **ASLR + DEP + Shadow PID isolation** |
| **Supply Chain** | Package signatures | Authenticode | **S1 root → S2/S3/S4 hierarchy** |

---

## 15. API Reference

### 15.1 Core Types

```rust
// src/mophere/core/types.rs

pub type Pid = u64;
pub type ServiceId = u64;
pub type VAddr = i128;
pub type PhysAddr = u64;

pub const PID_REAL_MAX: Pid = 0x7FFF_FFFF_FFFF_FFFF;
pub const PID_SHADOW_BASE: Pid = 0x8000_0000_0000_0000;
```

### 15.2 IPC API

```rust
// src/mophere/ipc/mod.rs

/// Allocate shared memory for bidirectional IPC
pub fn ipc_alloc_bidir(peer_pid: Pid, size: usize) -> Result<(VAddr, VAddr), IpcError>;

/// Send data with ownership transfer (immutable send)
pub fn ipc_send_immutable<T>(peer_pid: Pid, data: T) -> Result<IpcHandle<T>, IpcError>;

/// Create SPSC ring buffer
pub fn ipc_create_spsc<T>(
    producer_pid: Pid,
    consumer_pid: Pid,
    capacity: usize
) -> Result<SpscRingBuffer<T>, IpcError>;
```

### 15.3 Service API

```rust
// src/mophere/service/mod.rs

/// Register a service with phered.k
pub fn register_service(metadata: ServiceMetadata) -> Result<ServiceHandle, RegistryError>;

/// Register a pool service with auto-scaling
pub fn register_pool_service(
    metadata: ServiceMetadata,
    config: PoolConfig
) -> Result<PoolHandle, RegistryError>;

/// Request a capability (e.g., PCIe passthrough)
pub fn request_capability(service_handle: &ServiceHandle, cap: Capability) -> Result<(), CapabilityError>;
```

### 15.4 VFS API

```rust
// src/mophere/vfs/mod.rs

/// Mount a service to a path
pub fn vfs_mount(
    path: impl Into<PathBuf>,
    service_id: ServiceId,
    mount_type: MountType
) -> Result<(), VfsError>;

/// Open a file through VFS
pub fn vfs_open(path: &Path, flags: OpenFlags) -> Result<FileHandle, VfsError>;

/// Read from file
pub fn vfs_read(handle: &FileHandle, buf: &mut [u8]) -> Result<usize, VfsError>;

/// Write to file
pub fn vfs_write(handle: &FileHandle, buf: &[u8]) -> Result<usize, VfsError>;
```

---

## 17. Implementation Roadmap

### Phase 1: MVP (3-6 months)
- [ ] L0 kernel skeleton
  - [ ] Basic scheduler (round-robin)
  - [ ] Memory manager (buddy allocator)
  - [ ] MPMC queue
- [ ] phered.k (service registry)
- [ ] rtbhandler.k (interrupt dispatcher)
- [ ] l2handler.k (simple, no auto-scaling yet)
- [ ] Minimal VFS (mount one fsdriver.k)
- [ ] Hello World L2 program

### Phase 2: Core Services (6-12 months)
- [ ] Full Watchdog system
- [ ] M-Registry (B-Link + MVCC)
- [ ] Mpkg (package manager)
- [ ] pheresock.k (socket memmap)
- [ ] NUMA-aware scheduler
- [ ] IOMMU hot/cold path
- [ ] Mosh shell (port from zsh)

### Phase 3: Ecosystem (12-24 months)
- [ ] POSIX compatibility layer (vfs-compat.k)
- [ ] Container support (PID segments)
- [ ] Windows compatibility layer (wine-style)
- [ ] Audio subsystem (PCIe passthrough)
- [ ] Network stack
- [ ] GPU drivers
- [ ] Package repository

---

## 18. Appendices

### Appendix A: Signature Hierarchy

```
Root Key (burned in hardware or bootloader)
  ↓ signs
S1 (Internal Use - Anthropic/Mophere Foundation)
  ├─ L0 kernel
  ├─ phered.k
  ├─ rtbhandler.k
  └─ Core L1 services
  ↓ delegates to
S2 (Enterprise / Certificate Authorities)
  ├─ Sectigo
  ├─ Let's Encrypt
  └─ Hardware vendors
  ↓ delegates to
S3 (Organizations)
  ├─ Company internal tools
  └─ Open-source projects
  ↓ delegates to
S4 (Individuals)
  └─ Personal projects
```

### Appendix B: Glossary

- **Shadow PID**: Virtual PID in range 2^63 ~ 2^64, used for IPC memory mappings
- **Negative Address Space**: Virtual addresses < 0, representing IPC shared memory
- **Immutable Send**: IPC mode where sender transfers ownership and both ends become readonly
- **MPMC Queue**: Multi-Producer Multi-Consumer lockless queue for L1→L0 communication
- **Pool Service**: L1 service that can auto-scale (fork workers) based on load
- **Watcher**: L0 component that monitors pool services and triggers scaling/restart
- **Service Mounting**: Plan 9-style mechanism to attach services to filesystem paths
- **S1/S2/S3/S4**: Four-tier signature hierarchy for trust chain

---

**END OF SPECIFICATION**

This document is living and will be updated as implementation progresses.  
For questions or contributions, please visit: https://github.com/mophere-os/mophere