use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::type_name;
use crate::arch::VirtAddr;
use crate::device::{
    AttachedLayer, DevExtError, DevNode, DeviceInit, DeviceObject, DeviceStack, DriverObject, DriverPackage, DriverRuntime,
    DriverState, StackRole,
};
use crate::fs::Path;
use crate::memory::Module;
use crate::pnp::{BootType, DeviceIds, DriverRole};
use spin::RwLock;

#[derive(Debug, Default, PartialEq, Eq)]
struct TestExt {
    value: u32,
}

fn runtime(name: &str) -> Arc<DriverRuntime> {
    Arc::new(DriverRuntime::new(
        Arc::new(DriverPackage {
            name: name.into(),
            image_path: Path::from_string("C:/drivers/test.dll").unwrap(),
            toml_path: String::from("C:/drivers/test.toml"),
            start: BootType::Demand,
            role: DriverRole::Function,
            unload: Default::default(),
            hwids: Vec::new(),
        }),
        Arc::new(RwLock::new(Module {
            registrations_closed: false,
            title: name.into(),
            image_path: Path::from_string("C:/drivers/test.dll").unwrap(),
            parent_pid: 0,
            image_base: VirtAddr::new(0),
            image_size: 0,
            exports: Vec::new(),
            pe_info: None,
        })),
        1,
    ))
}

#[test]
fn driver_runtime_state_round_trips_through_atomic_storage() {
    let runtime = runtime("drv");

    assert_eq!(runtime.get_state(), DriverState::Loaded);
    runtime.set_state(DriverState::Started).unwrap();
    assert_eq!(runtime.get_state(), DriverState::Started);
    assert_eq!(runtime.set_state(DriverState::Loaded), Err(DriverState::Started));
    assert_eq!(runtime.get_state(), DriverState::Started);
}

#[test]
fn device_init_moves_typed_extension_into_device_object() {
    let mut init = DeviceInit::new();
    init.set_dev_ext_from(TestExt { value: 42 });

    let dev = DeviceObject::new(init);
    assert_eq!(dev.try_devext::<TestExt>().unwrap().value, 42);

    match dev.try_devext::<u64>() {
        Err(DevExtError::TypeMismatch { expected }) => {
            assert_eq!(expected, type_name::<u64>())
        }
        Ok(_) => panic!("unexpectedly read devext with the wrong type"),
        Err(other) => panic!("unexpected devext error: {other:?}"),
    }
}

#[test]
fn device_init_can_install_default_extension() {
    let mut init = DeviceInit::new();
    init.set_dev_ext_default::<TestExt>();

    let dev = DeviceObject::new(init);
    assert_eq!(*dev.try_devext::<TestExt>().unwrap(), TestExt::default());
}

#[test]
fn device_object_links_lower_and_upper_devices_once() {
    let upper = DeviceObject::new(DeviceInit::new());
    let lower = DeviceObject::new(DeviceInit::new());
    let node = DevNode::new("stack".into(), "stack".into(),
        DeviceIds { hardware: Vec::new(), compatible: Vec::new() }, None, None);
    upper.attach_devnode(&node);
    lower.attach_devnode(&node);
    {
        let mut stack = node.stack.write();
        let stack = stack.as_mut().unwrap();
        unsafe {
            stack.attach(AttachedLayer { role: StackRole::Pdo, device: lower.clone(), driver: None }).unwrap();
            stack.attach(AttachedLayer { role: StackRole::Function, device: upper.clone(), driver: None }).unwrap();
        }
    }
    assert!(Arc::ptr_eq(&upper.lower().unwrap(), &lower));
    assert!(Arc::ptr_eq(&node.stack.read().as_ref().unwrap().get_top_device_object().unwrap(), &upper));
}

#[test]
fn device_stack_prefers_upper_then_function_then_lower() {
    let runtime = runtime("stack");
    let mk_layer = |name: &str, role| AttachedLayer {
        role,
        driver: Some(DriverObject::allocate(runtime.clone(), name.into())),
        device: DeviceObject::new(DeviceInit::new()),
    };
    let mut stack = DeviceStack::new();
    assert!(stack.get_top_device_object().is_none());
    let pdo = mk_layer("pdo", StackRole::Pdo);
    let lower = mk_layer("lower", StackRole::LowerFilter);
    let function = mk_layer("function", StackRole::Function);
    let upper = mk_layer("upper", StackRole::UpperFilter);
    unsafe { stack.attach(pdo).unwrap(); }
    unsafe { stack.attach(lower.clone()).unwrap(); }
    assert!(Arc::ptr_eq(&stack.get_top_device_object().unwrap(), &lower.device));
    unsafe { stack.attach(function.clone()).unwrap(); }
    assert!(Arc::ptr_eq(&stack.get_top_device_object().unwrap(), &function.device));
    unsafe { stack.attach(upper.clone()).unwrap(); }
    assert!(Arc::ptr_eq(&stack.get_top_device_object().unwrap(), &upper.device));
}
