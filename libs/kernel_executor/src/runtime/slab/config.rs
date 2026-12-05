use super::constants::{
    DEFAULT_SLOTS_PER_SHARD, MAX_SLOTS_PER_SHARD, MIN_SLOTS_PER_SHARD, NUM_SHARDS,
};

#[derive(Clone, Copy)]
pub struct SlabConfig {
    pub(crate) slots_per_chunk: usize,
}

impl SlabConfig {
    pub fn new(capacity: usize) -> Self {
        Self {
            slots_per_chunk: capacity.div_ceil(NUM_SHARDS)
                .clamp(MIN_SLOTS_PER_SHARD, MAX_SLOTS_PER_SHARD),
        }
    }
}

impl Default for SlabConfig {
    fn default() -> Self {
        Self::new(DEFAULT_SLOTS_PER_SHARD * NUM_SHARDS)
    }
}
