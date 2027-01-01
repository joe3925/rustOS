use super::{INPUT, Stream};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;
use kernel_api::device::DeviceObject;
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::io::DeviceControlHandler;
use kernel_api::memory::base_page_size;
use kernel_api::message::QueueTarget;
use kernel_api::pnp::DriverStep;
use kernel_api::protocol::input::InputSourceProtocol;
use kernel_api::request::DeviceControl;
use kernel_api::request_handler;
use kernel_api::shared_memory::SharedMemory;
use user_types::device::input::{
    INPUT_CAPACITY, INPUT_VERSION, IOCTL_INPUT_ACQUIRE, IOCTL_INPUT_ENUMERATE, IOCTL_INPUT_QUERY,
    IOCTL_INPUT_RELEASE, IOCTL_INPUT_SET_OUTPUT, IOCTL_INPUT_STATE, InputEvent, InputProducer,
    InputSlot,
};
use user_types::object::RawHandle;

pub struct InputControl;

impl DeviceControlHandler for InputControl {
    #[request_handler]
    async fn handler(
        _device: &Arc<DeviceObject>,
        req: &mut DeviceControl<'_>,
    ) -> Result<DriverStep, KernelError> {
        let invalid = || error(DriverErrorKind::InvalidParameter);
        let missing = || error(DriverErrorKind::NoSuchDevice);
        let bytes = req.data.take_exact::<Vec<u8>>().map_err(|_| invalid())?;
        let mut output = Vec::new();
        match req.code {
            IOCTL_INPUT_ENUMERATE if bytes.is_empty() => {
                let record = INPUT.lock().source.as_ref().map(|(info, _)| *info);
                if let Some(info) = record {
                    output.extend_from_slice(&info.to_le_bytes());
                }
            }
            IOCTL_INPUT_QUERY => {
                let id = u64::from_le_bytes(bytes.try_into().map_err(|_| invalid())?);
                let record = INPUT
                    .lock()
                    .source
                    .as_ref()
                    .filter(|(info, _)| info.id == id)
                    .map(|(info, _)| *info)
                    .ok_or_else(missing)?;
                output.extend_from_slice(&record.to_le_bytes());
            }
            IOCTL_INPUT_STATE if bytes.is_empty() => {
                let state = INPUT.lock().state;
                output.extend_from_slice(&state.to_le_bytes());
            }
            IOCTL_INPUT_SET_OUTPUT if bytes.len() == 1 && bytes[0] & !7 == 0 => {
                let source = INPUT
                    .lock()
                    .source
                    .as_ref()
                    .map(|(_, client)| client.clone())
                    .ok_or_else(missing)?;
                source.set_leds(bytes[0]).await?;
            }
            IOCTL_INPUT_ACQUIRE => {
                let pid = req.requestor_pid.ok_or_else(invalid)?;
                let handle = RawHandle::from_le_bytes(bytes.try_into().map_err(|_| invalid())?);
                let target = Arc::new(QueueTarget::open(handle, pid)?);
                let page = base_page_size() as usize;
                let memory = SharedMemory::allocate(
                    2 * page + INPUT_CAPACITY * size_of::<InputSlot>(),
                    page,
                )?;
                let mut input = INPUT.lock();
                if input
                    .stream
                    .as_ref()
                    .is_some_and(|stream| !stream.target.is_closed())
                {
                    return Err(error(DriverErrorKind::DeviceNotReady));
                }
                let producer = InputProducer {
                    published: AtomicU64::new(input.state.sequence),
                    generation: memory.id(),
                    capacity: INPUT_CAPACITY as u32,
                    event_size: InputEvent::SIZE as u32,
                    version: INPUT_VERSION,
                    live: AtomicU64::new(1),
                };
                unsafe {
                    memory
                        .as_ptr()
                        .add(page)
                        .cast::<InputProducer>()
                        .write(producer);
                }
                req.memory_export = Some(memory.id());
                let initial = input.state;
                let old = input.stream.replace(Stream {
                    memory,
                    target,
                    page,
                });
                drop(input);
                drop(old);
                output.extend_from_slice(&initial.to_le_bytes());
            }
            IOCTL_INPUT_RELEASE => {
                let pid = req.requestor_pid.ok_or_else(invalid)?;
                let generation = u64::from_le_bytes(bytes.try_into().map_err(|_| invalid())?);
                let mut input = INPUT.lock();
                let stream = input.stream.as_ref().ok_or_else(missing)?;
                if stream.target.owner_pid() != pid || stream.producer().generation != generation {
                    return Err(invalid());
                }
                let old = input.stream.take();
                drop(input);
                drop(old);
            }
            _ => return Err(invalid()),
        }
        req.set_data_t(output);
        Ok(DriverStep::Complete)
    }
}
