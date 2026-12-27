pub const USER_EXECUTOR_UPDATE_WEIGHT: u32 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserExecutorDomainCreate {
    pub weight: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserExecutorDomainUpdate {
    pub fields: u32,
    pub weight: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserExecutorDomainInfo {
    pub state: u32,
    pub reserved: u32,
    pub weight: u64,
}

pub const DOMAIN_ACTIVE: u32 = 0;
pub const DOMAIN_DRAINING: u32 = 1;
pub const DOMAIN_DEAD: u32 = 2;
