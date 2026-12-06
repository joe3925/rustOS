use alloc::collections::VecDeque;
use core::sync::atomic::Ordering;
use loom::sync::Mutex;

pub struct AtomicU128(Mutex<u128>);

impl AtomicU128 {
    pub fn new(value: u128) -> Self {
        Self(Mutex::new(value))
    }

    pub fn load(&self, ordering: Ordering) -> u128 {
        assert_eq!(ordering, Ordering::SeqCst);
        *self.0.lock().unwrap()
    }

    pub fn store(&self, value: u128, ordering: Ordering) {
        assert_eq!(ordering, Ordering::SeqCst);
        *self.0.lock().unwrap() = value;
    }

    pub fn compare_exchange_weak(
        &self, current: u128, new: u128, success: Ordering, failure: Ordering,
    ) -> Result<u128, u128> {
        assert_eq!(success, Ordering::SeqCst);
        assert_eq!(failure, Ordering::SeqCst);
        let mut value = self.0.lock().unwrap();
        let old = *value;
        if old == current {
            *value = new;
            Ok(old)
        } else {
            Err(old)
        }
    }

    pub fn fetch_sub(&self, amount: u128, ordering: Ordering) -> u128 {
        assert_eq!(ordering, Ordering::SeqCst);
        let mut value = self.0.lock().unwrap();
        let old = *value;
        *value = old.wrapping_sub(amount);
        old
    }

    pub fn get_mut(&mut self) -> &mut u128 {
        self.0.get_mut().unwrap()
    }
}

pub struct SegQueue<T>(Mutex<VecDeque<T>>);

impl<T> SegQueue<T> {
    pub fn new() -> Self {
        Self(Mutex::new(VecDeque::new()))
    }

    pub fn push(&self, value: T) {
        self.0.lock().unwrap().push_back(value);
    }

    pub fn pop(&self) -> Option<T> {
        self.0.lock().unwrap().pop_front()
    }

    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }
}
