macro_rules! checked_protocol {
    ($protocol:ident, $vtable:ident, $id:expr, {
        $($method:ident($($arg:ident: $arg_ty:ty),*) -> $result:ty),+ $(,)?
    }) => {
        #[repr(C)]
        pub struct $vtable {
            $($method: extern "C" fn(&Arc<DeviceObject>, $($arg_ty),*) -> Result<$result, KernelError>,)+
        }

        impl $vtable {
            pub const fn new(
                $($method: extern "C" fn(&Arc<DeviceObject>, $($arg_ty),*) -> Result<$result, KernelError>),+
            ) -> Self {
                Self { $($method,)+ }
            }
        }

        pub enum $protocol {}

        unsafe impl Protocol for $protocol {
            const ID: ProtocolId = ProtocolId($id);
            type VTable = $vtable;
        }

        impl ProtocolHandle<$protocol> {
            $(pub fn $method(&self, $($arg: $arg_ty),*) -> Result<$result, KernelError> {
                let _dispatch = self.acquire()?;
                (self.vtable.$method)(&self.provider, $($arg),*)
            })+
        }
    };
}

pub mod acpi;
pub mod disk;
pub mod pci;
pub mod volmgr;
