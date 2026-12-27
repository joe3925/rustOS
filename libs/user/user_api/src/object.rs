use crate::{Error, check};
#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
use alloc::{string::String, vec::Vec};
use core::mem::forget;
use core::num::NonZeroU64;
use core::str::{SplitTerminator, from_utf8};
use user_sys::{
    sys_directory_create, sys_directory_list, sys_directory_publish, sys_directory_remove,
    sys_directory_set_access, sys_module_resolve, sys_object_acquire, sys_object_close,
    sys_object_duplicate, sys_object_query,
};
use user_types::executor::UserExecutorDomainInfo;
use user_types::io::UserPathDescriptor;
use user_types::object::{
    MAX_EXPORT_NAME, MAX_OBJECT_NAME, ObjectInformationClass, PRINCIPAL_EVERYONE, PRINCIPAL_GROUP,
    PRINCIPAL_IDENTITY, PRINCIPAL_PROCESS, UserDeviceInfo, UserHandle, UserIoBufferBackingInfo,
    UserModuleInfo, UserObjectBasicInfo, UserPrincipal, UserProgramInfo, UserQueueInfo,
};
pub use user_types::object::{ObjectRights, ObjectTag};
use user_types::security::SecurityContextInfo;

#[derive(Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Handle(NonZeroU64);

#[derive(Debug, Clone, Copy)]
pub enum Principal<'a> {
    Everyone,
    CurrentProcess,
    CurrentIdentity,
    Process(&'a Handle),
    Identity(&'a Handle),
    Group(&'a Handle),
}

impl Principal<'_> {
    fn wire(self) -> UserPrincipal {
        let (kind, handle) = match self {
            Self::Everyone => (PRINCIPAL_EVERYONE, 0),
            Self::CurrentProcess => (PRINCIPAL_PROCESS, 0),
            Self::CurrentIdentity => (PRINCIPAL_IDENTITY, 0),
            Self::Process(process) => (PRINCIPAL_PROCESS, process.as_raw()),
            Self::Identity(context) => (PRINCIPAL_IDENTITY, context.as_raw()),
            Self::Group(context) => (PRINCIPAL_GROUP, context.as_raw()),
        };
        UserPrincipal {
            kind,
            reserved: 0,
            handle,
        }
    }
}

mod private {
    pub trait Sealed {}
}

pub trait ObjectInfo: private::Sealed + Default + Copy {
    const CLASS: ObjectInformationClass;
}

macro_rules! object_info {
    ($($record:ty => $class:ident),+ $(,)?) => {
        $(
            impl private::Sealed for $record {}
            impl ObjectInfo for $record {
                const CLASS: ObjectInformationClass = ObjectInformationClass::$class;
            }
        )+
    };
}

object_info! {
    UserObjectBasicInfo => Basic,
    UserExecutorDomainInfo => ExecutorDomain,
    UserModuleInfo => Module,
    UserProgramInfo => Program,
    UserQueueInfo => Queue,
    UserIoBufferBackingInfo => IoBufferBacking,
    UserDeviceInfo => Device,
    SecurityContextInfo => SecurityContext,
}

fn child_name(name: &str) -> Result<UserPathDescriptor, Error> {
    if matches!(name, "" | "." | "..")
        || name.len() > MAX_OBJECT_NAME
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(Error::InvalidArgument);
    }
    Ok(UserPathDescriptor {
        address: name.as_ptr() as u64,
        length: name.len() as u64,
    })
}

impl Handle {
    pub unsafe fn from_raw(raw: UserHandle) -> Self {
        Self(NonZeroU64::new(raw).expect("invalid null handle"))
    }

    pub(crate) unsafe fn from_result(result: u64) -> Result<Self, Error> {
        Ok(Self(
            NonZeroU64::new(check(result)?).ok_or(Error::InvalidData)?,
        ))
    }

    pub const fn as_raw(&self) -> UserHandle {
        self.0.get()
    }

    pub fn into_raw(self) -> UserHandle {
        let raw = self.as_raw();
        forget(self);
        raw
    }

    pub fn open(path: &str, tag: ObjectTag, rights: ObjectRights) -> Result<Self, Error> {
        if !path.starts_with(['\\', '/']) || path.as_bytes().contains(&0) || rights.is_empty() {
            return Err(Error::InvalidArgument);
        }
        unsafe {
            Self::from_result(sys_object_acquire(
                path.as_ptr() as u64,
                path.len(),
                tag as u32,
                rights.bits(),
            ))
        }
    }

    pub fn duplicate(&self, rights: ObjectRights) -> Result<Self, Error> {
        if rights.is_empty() {
            return Err(Error::InvalidArgument);
        }
        unsafe { Self::from_result(sys_object_duplicate(self.as_raw(), rights.bits())) }
    }

    pub fn close(self) -> Result<(), Error> {
        check(unsafe { sys_object_close(self.into_raw()) })?;
        Ok(())
    }

    pub fn query<T: ObjectInfo>(&self) -> Result<T, Error> {
        let mut output = T::default();
        check(unsafe {
            sys_object_query(
                self.as_raw(),
                T::CLASS as u32,
                (&raw mut output).cast(),
                size_of::<T>(),
            )
        })?;
        Ok(output)
    }

    pub fn resolve(&self, name: &str) -> Result<*const (), Error> {
        if !(1..=MAX_EXPORT_NAME).contains(&name.len()) || name.as_bytes().contains(&0) {
            return Err(Error::InvalidArgument);
        }
        let address =
            check(unsafe { sys_module_resolve(self.as_raw(), name.as_ptr(), name.len()) })?;
        if address == 0 {
            return Err(Error::InvalidData);
        }
        Ok(address as *const ())
    }

    pub fn create_directory(&self, name: &str) -> Result<Self, Error> {
        let name = child_name(name)?;
        unsafe { Self::from_result(sys_directory_create(self.as_raw(), &name)) }
    }

    pub fn set_access(&self, principal: Principal<'_>, rights: ObjectRights) -> Result<(), Error> {
        check(unsafe {
            sys_directory_set_access(self.as_raw(), &principal.wire(), rights.bits())
        })?;
        Ok(())
    }

    pub fn publish(
        &self,
        name: &str,
        queue: &Handle,
        recipient: Principal<'_>,
    ) -> Result<(), Error> {
        let name = child_name(name)?;
        check(unsafe {
            sys_directory_publish(self.as_raw(), &name, queue.as_raw(), &recipient.wire())
        })?;
        Ok(())
    }

    pub fn remove(&self, name: &str) -> Result<(), Error> {
        let name = child_name(name)?;
        check(unsafe { sys_directory_remove(self.as_raw(), &name) })?;
        Ok(())
    }

    pub fn list_into<'a>(&self, buffer: &'a mut [u8]) -> Result<SplitTerminator<'a, char>, Error> {
        let size =
            check(unsafe { sys_directory_list(self.as_raw(), buffer.as_mut_ptr(), buffer.len()) })?
                as usize;
        let data = buffer.get(..size).ok_or(Error::BufferTooSmall(size))?;
        if !data.is_empty() && data.last() != Some(&0) {
            return Err(Error::InvalidData);
        }
        Ok(from_utf8(data)
            .map_err(|_| Error::InvalidData)?
            .split_terminator('\0'))
    }

    #[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
    pub fn list(&self) -> Result<Vec<String>, Error> {
        let mut buffer = Vec::new();
        let names = loop {
            let capacity = buffer.len();
            match self.list_into(&mut buffer) {
                Ok(names) => break names,
                Err(Error::BufferTooSmall(size)) if size > capacity => {
                    buffer
                        .try_reserve(size - capacity)
                        .map_err(|_| Error::Allocation)?;
                    buffer.resize(size, 0);
                }
                Err(error) => return Err(error),
            }
        };
        let mut result = Vec::new();
        for name in names {
            result.try_reserve(1).map_err(|_| Error::Allocation)?;
            let mut item = String::new();
            item.try_reserve_exact(name.len())
                .map_err(|_| Error::Allocation)?;
            item.push_str(name);
            result.push(item);
        }
        Ok(result)
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { sys_object_close(self.as_raw()) };
    }
}
