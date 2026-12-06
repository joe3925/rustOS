use alloc::vec;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_types::device::{DevNode, DevNodeState, DeviceObject};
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
        *self.pdo.write() = Some(pdo);
    }

    fn get_pdo(&self) -> Option<Arc<DeviceObject>> {
        self.pdo.read().clone()
    }

    fn get_state(&self) -> DevNodeState {
        self.state()
    }
}
