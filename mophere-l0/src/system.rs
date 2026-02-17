//! System State — kernel's global state combining all L0 subsystems.
//!
//! This isn't a new abstraction — it's just the combined state
//! that the boot crate initializes and passes to L1 services.

use crate::scheduler::Scheduler;
use crate::mpmc::MpmcRouter;
use crate::iommu::IommuManager;
use crate::watchdog::WatchdogSystem;
use crate::numa::NumaScheduler;
use crate::container::ContainerManager;
use crate::acpi::AcpiHandler;
use crate::security::verifier::SecurityShim;

/// Combined L0 kernel state
pub struct SystemState {
    pub scheduler: Scheduler,
    pub mpmc: MpmcRouter,
    pub iommu: IommuManager,
    pub watchdog: WatchdogSystem,
    pub numa: NumaScheduler,
    pub containers: ContainerManager,
    pub acpi: AcpiHandler,
    pub security: SecurityShim,
}
