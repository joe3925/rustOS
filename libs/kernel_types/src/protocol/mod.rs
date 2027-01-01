use crate::dma::{IoBufferAccess, OwnedIoBuffer};
use kernel_sync::completion::CompletionHandle;
use crate::error::{ErrorKind, KernelError};
use crate::irq::{IrqAction, IrqIsrFn, IrqSoftFn, IrqTopFn};
use alloc::vec::Vec;
use core::any::type_name;
use core::mem::{align_of, size_of};
pub use kernel_macros::{ProtocolType, protocol};

#[derive(Clone, Copy)]
pub struct Schema(pub u128);

impl Schema {
    pub const fn of<T>() -> Self {
        Self(0x6c62272e07bb014262b821756295c58d)
            .name(type_name::<T>())
            .number(size_of::<T>() as u128)
            .number(align_of::<T>() as u128)
    }

    const fn bytes(mut self, data: &[u8]) -> Self {
        let mut index = 0;
        while index < data.len() {
            self.0 = (self.0 ^ data[index] as u128).wrapping_mul(0x1000000000000000000013b);
            index += 1;
        }
        self
    }

    pub const fn name(self, name: &str) -> Self {
        self.number(name.len() as u128).bytes(name.as_bytes())
    }

    pub const fn number(self, value: u128) -> Self {
        self.bytes(&value.to_le_bytes())
    }

    pub const fn field<T: ProtocolType + ?Sized>(self) -> Self {
        self.number(T::SCHEMA.0)
    }
}

pub unsafe trait ProtocolType {
    const SCHEMA: Schema;
}

macro_rules! scalar {
    ($($ty:ty),+) => {
        $(unsafe impl ProtocolType for $ty {
            const SCHEMA: Schema = Schema::of::<Self>();
        })+
    };
}

scalar!((), bool, u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64, IrqIsrFn, IrqSoftFn);

unsafe impl<A: IoBufferAccess> ProtocolType for OwnedIoBuffer<A> {
    const SCHEMA: Schema = Schema::of::<Self>().name(type_name::<A>()).number(3);
}

unsafe impl<T: ProtocolType> ProtocolType for CompletionHandle<T> {
    const SCHEMA: Schema = Schema::of::<Self>().field::<T>().number(1);
}

unsafe impl ProtocolType for IrqTopFn {
    const SCHEMA: Schema = Schema::of::<Self>().field::<IrqAction>();
}

unsafe impl ProtocolType for KernelError {
    const SCHEMA: Schema = Schema::of::<Self>().field::<ErrorKind>();
}

macro_rules! container {
    ($($ty:ty),+) => {
        $(unsafe impl<T: ProtocolType> ProtocolType for $ty {
            const SCHEMA: Schema = Schema::of::<Self>().field::<T>();
        })+
    };
}

container!(Option<T>, Vec<T>, &T, &mut T, &[T], &mut [T]);

unsafe impl<T: ProtocolType, const N: usize> ProtocolType for [T; N] {
    const SCHEMA: Schema = Schema::of::<Self>().number(N as u128).field::<T>();
}

unsafe impl<T: ProtocolType, E: ProtocolType> ProtocolType for Result<T, E> {
    const SCHEMA: Schema = Schema::of::<Self>().field::<T>().field::<E>();
}

unsafe impl<A: ProtocolType, B: ProtocolType> ProtocolType for (A, B) {
    const SCHEMA: Schema = Schema::of::<Self>().field::<A>().field::<B>();
}

pub mod acpi;
pub mod disk;
pub mod display;
pub mod input;
pub mod pci;
pub mod volmgr;
