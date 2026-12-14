use alloc::sync::Arc;
use crate::aml::{AmlContext, AmlPciConfig};
use spin::{Mutex, Once, RwLock};

pub struct AcpiContext {
    pub interpreter: RwLock<AmlContext>,
    pub config: Arc<Mutex<AmlPciConfig>>,
}

#[repr(C)]
#[derive(Default)]
pub struct DevExt {
    pub ctx: Once<AcpiContext>,
}
