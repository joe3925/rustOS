use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Waker;
use spin::Mutex;

pub(super) struct WritebackNotifier {
    epoch: AtomicU64,
    last_notified_id: AtomicU64,
    waiters: Mutex<Waiters>,
}

struct Waiters {
    next_id: u64,
    slots: Vec<Option<WritebackWaiter>>,
}

struct WritebackWaiter {
    id: u64,
    observed_epoch: u64,
    waker: Waker,
}

pub(super) struct WritebackRegistration<'a> {
    notifier: &'a WritebackNotifier,
    slot: Option<(usize, u64)>,
}

impl WritebackNotifier {
    pub(super) fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            last_notified_id: AtomicU64::new(0),
            waiters: Mutex::new(Waiters {
                next_id: 0,
                slots: Vec::new(),
            }),
        }
    }

    pub(super) fn registration(&self) -> WritebackRegistration<'_> {
        WritebackRegistration {
            notifier: self,
            slot: None,
        }
    }

    #[inline]
    pub(super) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(super) fn notify_all(&self) {
        let notified_epoch = self.epoch.fetch_add(1, Ordering::AcqRel);
        let mut cursor = 0;
        loop {
            let waker = {
                let mut waiters = self.waiters.lock();
                let mut found = None;
                while cursor < waiters.slots.len() {
                    let index = cursor;
                    cursor += 1;
                    if waiters.slots[index]
                        .as_ref()
                        .is_some_and(|w| w.observed_epoch <= notified_epoch)
                    {
                        let waiter = waiters.slots[index].take().unwrap();
                        self.last_notified_id.store(waiter.id, Ordering::Release);
                        found = Some(waiter.waker);
                        break;
                    }
                }
                found
            };
            match waker {
                Some(waker) => waker.wake(),
                None => break,
            }
        }
    }
}

impl WritebackRegistration<'_> {
    pub(super) fn register_if_unchanged(&mut self, observed_epoch: u64, waker: &Waker) -> bool {
        let mut waiters = self.notifier.waiters.lock();
        if self.notifier.epoch.load(Ordering::Acquire) != observed_epoch {
            return false;
        }
        if let Some((index, id)) = self.slot {
            if let Some(existing) = &mut waiters.slots[index] {
                if existing.id == id {
                    existing.observed_epoch = observed_epoch;
                    existing.waker.clone_from(waker);
                    return true;
                }
            }
        }
        let id = waiters
            .next_id
            .checked_add(1)
            .expect("writeback waiter identity exhausted");
        waiters.next_id = id;
        let index = waiters
            .slots
            .iter()
            .position(Option::is_none)
            .unwrap_or(waiters.slots.len());
        let waiter = Some(WritebackWaiter {
            id,
            observed_epoch,
            waker: waker.clone(),
        });
        if index == waiters.slots.len() {
            waiters.slots.push(waiter);
        } else {
            waiters.slots[index] = waiter;
        }
        self.slot = Some((index, id));
        true
    }
}

impl Drop for WritebackRegistration<'_> {
    fn drop(&mut self) {
        let Some((index, id)) = self.slot else {
            return;
        };
        if self.notifier.last_notified_id.load(Ordering::Acquire) == id {
            return;
        }
        let removed = {
            let mut waiters = self.notifier.waiters.lock();
            if waiters.slots[index].as_ref().is_some_and(|w| w.id == id) {
                waiters.slots[index].take()
            } else {
                None
            }
        };
        drop(removed);
    }
}
