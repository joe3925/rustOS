use crate::i8042::{ACK, AUXILIARY, DATA, ERROR, OUTPUT_FULL, RESEND, STATUS};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use kernel_api::irq::{IrqAction, IrqHandleRef, IrqMeta};
use kernel_api::kernel_types::irq::IrqFrame;
use kernel_api::kernel_types::port::Port;
use kernel_api::runtime::monotonic_ns;
use kernel_api::spin::Mutex;
use kernel_sync::queues::BoundedMpmcQueue;

pub struct ControllerByte {
    pub timestamp_ns: u64,
    pub auxiliary: bool,
    pub value: u8,
}

pub struct Receiver {
    pub bytes: BoundedMpmcQueue<ControllerByte>,
    pub overflow: AtomicBool,
    pub reply: AtomicU8,
    pub ports: Mutex<()>,
}

#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn capture(
    _id: u32,
    _cpu: u32,
    _frame: &mut IrqFrame,
    _handle: IrqHandleRef<'_>,
    context: usize,
) -> IrqAction {
    let receiver = unsafe { &*(context as *const Receiver) };
    let _ports = receiver.ports.lock();
    let mut status = Port::<u8>::new(STATUS);
    let mut data = Port::<u8>::new(DATA);
    let mut action = IrqAction::NotMine;
    for _ in 0..32 {
        let flags = unsafe { status.read() };
        if flags & OUTPUT_FULL == 0 {
            break;
        }
        let value = unsafe { data.read() };
        action = IrqAction::RunSoft;
        let auxiliary = flags & AUXILIARY != 0;
        if flags & ERROR != 0 || !auxiliary && matches!(value, 0x00 | 0xff) {
            receiver.overflow.store(true, Ordering::Release);
        } else if !auxiliary && matches!(value, ACK | RESEND) {
            receiver.reply.store(value, Ordering::Release);
        } else if !receiver.overflow.load(Ordering::Acquire) {
            let byte = ControllerByte {
                timestamp_ns: monotonic_ns(),
                auxiliary,
                value,
            };
            if receiver.bytes.try_push(byte).is_err() {
                receiver.overflow.store(true, Ordering::Release);
            }
        }
    }
    action
}

#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn notify(
    _id: u32,
    _cpu: u32,
    _count: u32,
    handle: IrqHandleRef<'_>,
    _context: usize,
) {
    handle.ensure_signal_exactly_one(IrqMeta::new());
}
