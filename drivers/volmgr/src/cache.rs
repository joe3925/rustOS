use kernel_api::util::random_number;
use schnellru::{LruMap, Unlimited};

pub struct DefaultIndex<V> {
    inner: LruMap<u64, V, Unlimited>,
}

impl<V> DefaultIndex<V> {
    #[inline]
    pub fn new() -> Self {
        let seed = [
            random_number(),
            random_number(),
            random_number(),
            random_number(),
        ];
        Self {
            inner: LruMap::with_seed(Unlimited, seed),
        }
    }
}

impl<V> Default for DefaultIndex<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> DefaultIndex<V>
where
    V: Send,
{
    #[inline]
    pub(crate) fn reserve_or_panic(&mut self, size: usize) {
        self.inner.reserve_or_panic(size);
    }
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.inner.len()
    }

    #[inline]
    pub(crate) fn get(&mut self, key: &u64) -> Option<&mut V> {
        self.inner.get(key)
    }

    #[inline]
    pub(crate) fn peek(&self, key: &u64) -> Option<&V> {
        self.inner.peek(key)
    }

    #[inline]
    pub(crate) fn insert(&mut self, key: u64, value: V) -> bool {
        self.inner.insert(key, value)
    }

    #[inline]
    pub(crate) fn remove(&mut self, key: &u64) -> Option<V> {
        self.inner.remove(key)
    }

    #[inline]
    pub(crate) fn oldest_matching<FN>(&self, limit: usize, mut f: FN) -> Option<u64>
    where
        FN: FnMut(u64, &V) -> bool,
    {
        for (k, v) in self.inner.iter().rev().take(limit) {
            if f(*k, v) {
                return Some(*k);
            }
        }
        None
    }

    #[inline]
    pub(crate) fn for_each<FN>(&self, mut f: FN)
    where
        FN: FnMut(u64, &V),
    {
        for (k, v) in self.inner.iter() {
            f(*k, v);
        }
    }
}
