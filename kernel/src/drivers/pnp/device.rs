use alloc::vec;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_types::device::{AttachedLayer, DevNode, DevNodeState, DeviceObject, StackRole};
use kernel_types::pnp::DeviceIds;

pub trait DevNodeExt {
    fn new_root() -> Arc<Self>;

    fn new_child(
        name: String,
        instance_path: String,
        ids: DeviceIds,
        class: Option<String>,
        parent: &Arc<Self>,
    ) -> Arc<Self>;

    fn find_child_by_path(&self, path: &str) -> Option<Arc<Self>>;
    fn set_pdo(&self, pdo: Arc<DeviceObject>);
    fn get_pdo(&self) -> Option<Arc<DeviceObject>>;
    fn get_state(&self) -> DevNodeState;
}

impl DevNodeExt for DevNode {
    fn new_root() -> Arc<Self> {
        Self::new(
            "ROOT".into(),
            "ROOT\\0".into(),
            DeviceIds {
                hardware: vec!["ROOT\\root".into()],
                compatible: Vec::new(),
            },
            None,
            None,
        )
    }

    fn new_child(
        name: String,
        instance_path: String,
        ids: DeviceIds,
        class: Option<String>,
        parent: &Arc<Self>,
    ) -> Arc<Self> {
        Self::new(name, instance_path, ids, class, Some(parent))
    }

    fn find_child_by_path(&self, path: &str) -> Option<Arc<Self>> {
        for child in self.children.read().iter() {
            if child.instance_path == path {
                return Some(child.clone());
            }
            if let Some(found) = child.find_child_by_path(path) {
                return Some(found);
            }
        }
        None
    }

    fn set_pdo(&self, pdo: Arc<DeviceObject>) {
        let mut stack = self.stack.write();
        let stack = stack.as_mut().expect("device stack missing during PDO publication");
        unsafe {
            stack.attach(AttachedLayer { role: StackRole::Pdo, device: pdo, driver: None })
                .expect("invalid PDO publication");
        }
    }

    fn get_pdo(&self) -> Option<Arc<DeviceObject>> {
        self.stack.read().as_ref()?.snapshot().first()
            .filter(|layer| layer.role == StackRole::Pdo)
            .map(|layer| layer.device.clone())
    }

    fn get_state(&self) -> DevNodeState {
        self.state()
    }
}
