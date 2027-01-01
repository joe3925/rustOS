macro_rules! device_record {
    ($name:ident { $($field:ident: $ty:ty),+ $(,)? }) => {
        #[repr(C)]
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        pub struct $name {
            $(pub $field: $ty,)+
        }

        impl $name {
            pub const SIZE: usize = 0 $(+ size_of::<$ty>())+;

            pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
                let mut bytes = [0; Self::SIZE];
                let mut tail = bytes.as_mut_slice();
                $(
                    let (field, rest) = tail.split_at_mut(size_of::<$ty>());
                    field.copy_from_slice(&self.$field.to_le_bytes());
                    tail = rest;
                )+
                debug_assert!(tail.is_empty());
                bytes
            }

            pub fn from_le_bytes(bytes: [u8; Self::SIZE]) -> Self {
                let mut tail = bytes.as_slice();
                $(
                    let (field, rest) = tail.split_first_chunk::<{ size_of::<$ty>() }>().unwrap();
                    let $field = <$ty>::from_le_bytes(*field);
                    tail = rest;
                )+
                debug_assert!(tail.is_empty());
                Self { $($field,)+ }
            }
        }
    };
}

pub mod display;
pub mod input;
pub mod storage;
