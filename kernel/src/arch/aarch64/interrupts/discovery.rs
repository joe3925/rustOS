use acpi::sdt::madt::{Madt, MadtEntry};
use crate::machine::machine_info;
use crate::println;
use kernel_types::fdt::{compatible_node, registers};

#[derive(Clone, Copy)]
pub(super) struct GicDescription {
    pub(super) distributor: u64,
    pub(super) redistributor: u64,
    pub(super) redistributor_size: u64,
    pub(super) msi: Option<MsiControllerDescription>,
}

#[derive(Clone, Copy)]
pub(super) enum MsiControllerDescription {
    Its(u64),
    GicV2m {
        base: u64,
        spi_base: Option<u32>,
        spi_count: Option<u32>,
    },
}

pub(super) fn discover_gicv3() -> Option<GicDescription> {
    discover_gicv3_acpi().or_else(discover_gicv3_fdt)
}

fn discover_gicv3_acpi() -> Option<GicDescription> {
    let tables = machine_info().firmware().acpi_tables()?;
    let madt = tables.find_table::<Madt>()?;
    let mut distributor = None;
    let mut redistributor = None;
    let mut gicc_redistributor = None;
    let mut its = None;
    let mut gicv2m = None;
    for entry in madt.get().entries() {
        match entry {
            MadtEntry::Gicd(gicd) if gicd.gic_version == 3 || gicd.gic_version == 4 => {
                distributor = Some(gicd.physical_base_address)
            }
            MadtEntry::GicRedistributor(gicr) => {
                redistributor = Some((
                    gicr.discovery_range_base_address,
                    gicr.discovery_range_length as u64,
                ))
            }
            MadtEntry::Gicc(gicc) if gicc.gicr_base_address != 0 => {
                gicc_redistributor = Some(gicc.gicr_base_address)
            }
            MadtEntry::GicInterruptTranslationService(entry) => {
                its = Some(entry.physical_base_address)
            }
            MadtEntry::GicMsiFrame(entry) => {
                let flags = entry.flags;
                let spi_base = entry.spi_base;
                let spi_count = entry.spi_count;
                gicv2m = Some(MsiControllerDescription::GicV2m {
                    base: entry.physical_base_address,
                    spi_base: (flags & 1 != 0).then_some(spi_base as u32),
                    spi_count: (flags & 1 != 0).then_some(spi_count as u32),
                });
            }
            _ => {}
        }
    }
    let (redistributor, redistributor_size) = redistributor.or_else(|| {
        let base = gicc_redistributor?;
        let cpu_count = machine_info().cpu_topology().processors.len() as u64;
        Some((base, cpu_count * 0x2_0000))
    })?;
    Some(GicDescription {
        distributor: distributor?,
        redistributor,
        redistributor_size,
        msi: its.map(MsiControllerDescription::Its).or(gicv2m),
    })
}

fn discover_gicv3_fdt() -> Option<GicDescription> {
    let tree = machine_info().firmware().device_tree().ok()??;
    let gic = compatible_node(&tree.root, b"arm,gic-v3")?;
    let regions = registers(tree, gic).inspect_err(|error| {
        println!("[FDT] Invalid GIC registers {:?}", error);
    }).ok()?;
    let distributor = regions.first()?;
    let redistributor = regions.get(1)?;
    if distributor.length == 0 || redistributor.length == 0 {
        return None;
    }
    let controller_base = |compatible: &[u8]| {
        let node = compatible_node(gic, compatible)?;
        let regs = registers(tree, node).inspect_err(|error| {
            println!("[FDT] Invalid MSI registers for {} {:?}", node.name, error);
        }).ok()?;
        let first = regs.first()?;
        (first.length != 0).then_some(first.address)
    };
    let msi = controller_base(b"arm,gic-v3-its").map(MsiControllerDescription::Its)
        .or_else(|| controller_base(b"arm,gic-v2m-frame").map(|base| {
            MsiControllerDescription::GicV2m { base, spi_base: None, spi_count: None }
        }));
    Some(GicDescription {
        distributor: distributor.address,
        redistributor: redistributor.address,
        redistributor_size: redistributor.length,
        msi,
    })
}
