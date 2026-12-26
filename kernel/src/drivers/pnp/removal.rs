use core::sync::atomic::Ordering;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Poll, Waker};
use kernel_executor::runtime::spawn_detached;
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::device::{DevNode, DevNodeState, StackRole};
use kernel_types::error::{DriverErrorKind, KernelError};
use kernel_types::pnp::{DeviceEvent, RemovalCause, RemovalError, RemovalReport, RemovedLayer};
use spin::Mutex;
use crate::error::error_with_message;
use crate::object_manager::manager::OBJECT_MANAGER;
use crate::object_manager::namespace::{device_path, layer_path};
use crate::scheduling::runtime::KernelExecutorPlatform;
use super::{IN_DRIVER_ENTRY, PnpManager, PNP_MANAGER};
use crate::memory::dma::{DmaQuiesced, quiesce_device, query_device_state, unregister_device};

struct RemovalCompletion {
    result: Mutex<(Option<Arc<RemovalReport>>, Vec<Waker>)>,
}

struct RemovalWork {
    nodes: Vec<Arc<DevNode>>,
    mandatory: Option<RemovalCause>,
    completions: Vec<Arc<RemovalCompletion>>,
    merged: bool,
    running: bool,
    waiters: Vec<Waker>,
    quiesced: Vec<DmaQuiesced>,
    isolation_errors: BTreeMap<usize, DriverErrorKind>,
}

pub(super) struct RemovalOperation {
    work: Mutex<RemovalWork>,
}

fn merge_cause(left: Option<RemovalCause>, right: Option<RemovalCause>) -> Option<RemovalCause> {
    match (left, right) {
        (Some(RemovalCause::DeviceFault), _) | (_, Some(RemovalCause::DeviceFault)) => Some(RemovalCause::DeviceFault),
        _ => left.or(right),
    }
}

impl PnpManager {
    pub fn request_removal(
        &self,
        root: &Arc<DevNode>,
        mandatory: Option<RemovalCause>,
    ) -> AbiFuture<'static, Result<Arc<RemovalReport>, KernelError>> {
        if mandatory.is_none() && IN_DRIVER_ENTRY.get() {
            return async {
                Err(error_with_message(DriverErrorKind::DeviceNotReady, format_args!("removal during DriverEntry")))
            }.into_abi();
        }
        let completion = Arc::new(RemovalCompletion { result: Mutex::new((None, Vec::new())) });
        let mut topology = self.topology.lock();
        if root.state() == DevNodeState::Deleted {
            return async {
                Err(error_with_message(DriverErrorKind::NoSuchDevice, format_args!("device already removed")))
            }.into_abi();
        }
        let mut pending = vec![(root.clone(), false)];
        let mut visited = BTreeSet::new();
        let mut nodes = Vec::new();
        while let Some((node, expanded)) = pending.pop() {
            let key = Arc::as_ptr(&node) as usize;
            if expanded {
                nodes.push(node);
                continue;
            }
            if !visited.insert(key) { continue; }
            pending.push((node.clone(), true));
            pending.extend(node.children.read().iter().cloned().map(|child| (child, false)));
            if let Some(stack) = node.stack.read().as_ref() {
                for layer in stack.snapshot().iter() {
                    if let Some(edges) = topology.dependents.get(&(Arc::as_ptr(&layer.device) as usize)) {
                        for edge in edges.iter().filter_map(Weak::upgrade) {
                            if edge.provider_generation != layer.device.generation() { continue; }
                            if let Some(consumer) = edge.consumer.upgrade() {
                                if consumer.generation() == edge.consumer_generation {
                                    if let Some(node) = consumer.devnode() { pending.push((node, false)); }
                                }
                            }
                        }
                    }
                }
            }
        }
        if mandatory == Some(RemovalCause::DeviceFault) {
            topology.fatal_paths.extend(nodes.iter().map(|node| node.instance_path.clone()));
        }
        topology.frozen.extend(visited.iter().copied());
        let mut overlaps = Vec::new();
        for operation in &topology.removals {
            if operation.work.lock().nodes.iter().any(|node| visited.contains(&(Arc::as_ptr(node) as usize))) {
                overlaps.push(operation.clone());
            }
        }
        overlaps.sort_by_key(|operation| !operation.work.lock().running);
        let (operation, spawn) = if let Some(operation) = overlaps.first() {
            let mut work = operation.work.lock();
            for merged in overlaps.iter().skip(1) {
                let mut other = merged.work.lock();
                work.nodes.append(&mut other.nodes);
                work.completions.append(&mut other.completions);
                work.mandatory = merge_cause(work.mandatory, other.mandatory);
                work.quiesced.append(&mut other.quiesced);
                work.isolation_errors.append(&mut other.isolation_errors);
                work.waiters.append(&mut other.waiters);
                other.merged = true;
            }
            work.nodes.append(&mut nodes);
            let mut unique = BTreeSet::new();
            work.nodes.retain(|node| unique.insert(Arc::as_ptr(node) as usize));
            work.completions.push(completion.clone());
            work.mandatory = merge_cause(work.mandatory, mandatory);
            (operation.clone(), false)
        } else {
            let operation = Arc::new(RemovalOperation { work: Mutex::new(RemovalWork {
                nodes, mandatory, completions: vec![completion.clone()], merged: false, running: false, waiters: Vec::new(), quiesced: Vec::new(),
                isolation_errors: BTreeMap::new(),
            }) });
            topology.removals.push(operation.clone());
            (operation, true)
        };
        topology.removals.retain(|operation| !operation.work.lock().merged);
        {
            let mut work = operation.work.lock();
            if work.mandatory.is_some() {
                let nodes = work.nodes.clone();
                for node in nodes {
                    let snapshot = node.stack.read().as_ref().map(|stack| stack.snapshot());
                    if let Some(snapshot) = snapshot {
                        for layer in snapshot.iter() { unsafe { layer.device.close_dispatch(); } }
                        if let Some(pdo) = snapshot.first().map(|layer| &layer.device) {
                            if !work.quiesced.iter().any(|proof| proof.covers(pdo)) {
                                let key = Arc::as_ptr(&node) as usize;
                                match quiesce_device(pdo) {
                                    Ok(proof) => {
                                        work.isolation_errors.remove(&key);
                                        work.quiesced.extend(proof);
                                    }
                                    Err(kind) => {
                                        work.isolation_errors.insert(key, kind);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let waiters = core::mem::take(&mut operation.work.lock().waiters);
        drop(topology);
        for waiter in waiters { waiter.wake(); }
        if spawn {
            spawn_detached::<KernelExecutorPlatform, _>(async move {
                PNP_MANAGER.run_removal(operation).await;
            });
        }
        async move {
            poll_fn(|context| {
                let mut result = completion.result.lock();
                if let Some(report) = &result.0 { return Poll::Ready(Ok(report.clone())); }
                if !result.1.iter().any(|waker| waker.will_wake(context.waker())) {
                    result.1.push(context.waker().clone());
                }
                Poll::Pending
            }).await
        }.into_abi()
    }

    async fn run_removal(&self, operation: Arc<RemovalOperation>) {
        let _lifecycle = self.lifecycle.write().await;
        {
            let mut work = operation.work.lock();
            if work.merged { return; }
            work.running = true;
        }
        let mut report = RemovalReport::default();
        let mut visited = BTreeSet::new();
        let mut retained = BTreeSet::new();
        loop {
            let candidate = {
                let mut topology = self.topology.lock();
                let work = operation.work.lock();
                report.mandatory = work.mandatory.is_some();
                let candidate = work.nodes.iter().find(|node| {
                    if visited.contains(&(Arc::as_ptr(node) as usize)) { return false; }
                    if node.children.read().iter().any(|child| !visited.contains(&(Arc::as_ptr(child) as usize))) { return false; }
                    !node.stack.read().as_ref().is_some_and(|stack| stack.snapshot().iter().any(|layer| {
                        topology.dependents.get(&(Arc::as_ptr(&layer.device) as usize)).is_some_and(|edges| {
                            edges.iter().filter_map(Weak::upgrade).any(|edge| {
                                edge.consumer.upgrade().and_then(|consumer| consumer.devnode())
                                    .is_some_and(|consumer| !Arc::ptr_eq(&consumer, node) && !visited.contains(&(Arc::as_ptr(&consumer) as usize)))
                            })
                        })
                    }))
                }).cloned();
                if candidate.is_none() { topology.removals.retain(|active| !Arc::ptr_eq(active, &operation)); }
                candidate
            };
            let Some(node) = candidate else { break; };
            let node_key = Arc::as_ptr(&node) as usize;
            let snapshot = node.stack.read().as_ref().map(|stack| stack.snapshot());
            let Some(snapshot) = snapshot else { visited.insert(node_key); continue; };
            let blocked = {
                let topology = self.topology.lock();
                node.children.read().iter().any(|child| retained.contains(&(Arc::as_ptr(child) as usize)))
                    || snapshot.iter().any(|layer| topology.dependents.get(&(Arc::as_ptr(&layer.device) as usize)).is_some_and(|edges| {
                        edges.iter().filter_map(Weak::upgrade).any(|edge| edge.consumer.upgrade().and_then(|consumer| consumer.devnode())
                            .is_some_and(|consumer| retained.contains(&(Arc::as_ptr(&consumer) as usize))))
                    }))
            };
            if blocked {
                retained.insert(node_key);
                visited.insert(node_key);
                continue;
            }
            drop(snapshot);
            let mut failed = false;
            loop {
                let layer = node.stack.read().as_ref().and_then(|stack| stack.snapshot().last().cloned());
                let Some(layer) = layer else { break; };
                let device = &layer.device;
                unsafe { device.close_dispatch(); }
                let incident = self.errors.lock().get(&(Arc::as_ptr(device) as usize)).cloned();
                if let Some(incident) = incident {
                    poll_fn(|context| {
                        let mut waiters = incident.waiters.lock();
                        if incident.finished.load(Ordering::Acquire) { return Poll::Ready(()); }
                        if !waiters.iter().any(|waker| waker.will_wake(context.waker())) {
                            waiters.push(context.waker().clone());
                        }
                        Poll::Pending
                    }).await;
                }
                {
                    let mut idle = pin!(device.wait_dispatch_idle());
                    poll_fn(|context| {
                        let mut work = operation.work.lock();
                        if work.mandatory.is_some() { return Poll::Ready(()); }
                        if !work.waiters.iter().any(|waker| waker.will_wake(context.waker())) {
                            work.waiters.push(context.waker().clone());
                        }
                        drop(work);
                        idle.as_mut().poll(context)
                    }).await;
                }
                let mandatory = {
                    let work = operation.work.lock();
                    if let Some(&kind) = work.isolation_errors.get(&node_key) {
                        report.incomplete.push((node.instance_path.clone(), error_with_message(
                            kind, format_args!("DMA isolation failed. The device stack remains attached"),
                        )));
                        failed = true;
                        break;
                    }
                    work.mandatory
                };
                if mandatory.is_some() {
                    device.wait_protocol_idle().await;
                }
                let result = match unsafe { device.acquire_lifecycle() }.await {
                    Ok(execution) => {
                        let ops = unsafe { device.handlers() }.1;
                        let mut result = if let Some(cause) = mandatory {
                            match ops.and_then(|ops| ops.force_remove) {
                                Some(remove) => remove(device, &cause).await.map_err(RemovalError::Incomplete),
                                None => Err(RemovalError::Incomplete(error_with_message(DriverErrorKind::NotImplemented, format_args!("driver has no mandatory cleanup callback")))),
                            }
                        } else {
                            match ops.and_then(|ops| ops.remove) {
                                Some(remove) => remove(device).await,
                                None => Err(RemovalError::Refused(error_with_message(DriverErrorKind::NotImplemented, format_args!("driver has no removal callback")))),
                            }
                        };
                        let (upgraded, isolation_error) = {
                            let work = operation.work.lock();
                            (work.mandatory, work.isolation_errors.get(&node_key).copied())
                        };
                        if let Some(kind) = isolation_error {
                            result = Err(RemovalError::Incomplete(error_with_message(
                                kind, format_args!("DMA isolation failed. The device stack remains attached"),
                            )));
                        } else if mandatory.is_none() && result.is_err() {
                            if let Some(cause) = upgraded {
                                result = match ops.and_then(|ops| ops.force_remove) {
                                    Some(remove) => remove(device, &cause).await.map_err(RemovalError::Incomplete),
                                    None => Err(RemovalError::Incomplete(error_with_message(DriverErrorKind::NotImplemented, format_args!("driver has no mandatory cleanup callback")))),
                                };
                            }
                        }
                        drop(execution);
                        result
                    }
                    Err(kind) => Err(RemovalError::Incomplete(error_with_message(kind, format_args!("another lifecycle callback remains active")))),
                };
                match result {
                    Ok(()) => {
                        unsafe { device.stop_tasks(); }
                        device.wait_dispatch_idle().await;
                        device.join_tasks().await;
                        if layer.role == StackRole::Pdo && query_device_state(device).is_some() {
                            if let Err(kind) = unregister_device(device) {
                                report.incomplete.push((node.instance_path.clone(), error_with_message(kind, format_args!("DMA registration cleanup remains incomplete"))));
                                failed = true;
                                break;
                            }
                        }
                        let generation = device.generation();
                        if let Err(kind) = unsafe { device.finish_removed() } {
                            report.incomplete.push((node.instance_path.clone(), error_with_message(kind, format_args!("device still has accepted work"))));
                            failed = true;
                            break;
                        }
                        let mut topology = self.topology.lock();
                        let key = Arc::as_ptr(device) as usize;
                        if let Some(edges) = topology.providers.remove(&key) {
                            for edge in edges.iter().filter_map(Weak::upgrade) {
                                if let Some(provider) = edge.provider.upgrade() {
                                    if let Some(dependents) = topology.dependents.get_mut(&(Arc::as_ptr(&provider) as usize)) {
                                        dependents.retain(|entry| entry.upgrade().is_some_and(|other| !Arc::ptr_eq(&edge, &other)));
                                    }
                                }
                            }
                        }
                        topology.dependents.remove(&key);
                        if let Some(stack) = node.stack.write().as_mut() {
                            if let Err(kind) = unsafe { stack.detach_top(device) } {
                                report.incomplete.push((node.instance_path.clone(), error_with_message(kind, format_args!("attached stack changed during removal"))));
                                failed = true;
                                break;
                            }
                        }
                        drop(topology);
                        let _ = OBJECT_MANAGER.retire_subtree(device_path(&node.instance_path, "Top"));
                        self.class_listeners.lock().retain(|_, listener| !Arc::ptr_eq(&listener.dev, device));
                        if let Some(driver) = &layer.driver {
                            let _ = OBJECT_MANAGER.retire_subtree(layer_path(&node.instance_path, &driver.driver_name, key));
                        }
                        report.completed.push(RemovedLayer { instance_path: node.instance_path.clone(), role: layer.role, generation });
                    }
                    Err(RemovalError::Refused(error)) => {
                        if operation.work.lock().mandatory.is_some() { continue; }
                        report.refused = Some((node.instance_path.clone(), error));
                        failed = true;
                        break;
                    }
                    Err(RemovalError::Incomplete(error)) => {
                        report.incomplete.push((node.instance_path.clone(), error));
                        failed = true;
                        break;
                    }
                }
            }
            visited.insert(node_key);
            if failed {
                retained.insert(node_key);
                let mut topology = self.topology.lock();
                let work = operation.work.lock();
                if work.mandatory.is_none() {
                    if report.refused.is_some() && !report.completed.iter().any(|removed| removed.instance_path == node.instance_path) {
                        if let Some(device) = node.stack.read().as_ref().and_then(|stack| stack.get_top_device_object()) {
                            let _ = unsafe { device.reopen_dispatch() };
                        }
                    }
                    topology.removals.retain(|active| !Arc::ptr_eq(active, &operation));
                    break;
                }
                if report.refused.take().is_some() {
                    visited.remove(&node_key);
                    retained.remove(&node_key);
                }
            } else {
                let _ = OBJECT_MANAGER.retire_subtree(device_path(&node.instance_path, "Top"));
                let _ = OBJECT_MANAGER.retire_subtree(device_path(&node.instance_path, "PDO"));
                let _ = OBJECT_MANAGER.retire_subtree(device_path(&node.instance_path, "Device"));
                let _ = node.set_state(DevNodeState::Stopped);
                let _ = node.set_state(DevNodeState::Deleted);
                if let Some(parent) = node.parent.get().and_then(Weak::upgrade) {
                    parent.children.write().retain(|child| !Arc::ptr_eq(child, &node));
                }
                self.notify_class_listeners(&node, DeviceEvent::Removed);
            }
        }
        let completions = {
            let mut topology = self.topology.lock();
            let mut work = operation.work.lock();
            report.mandatory = work.mandatory.is_some();
            for node in &work.nodes {
                let key = Arc::as_ptr(node) as usize;
                if node.state() == DevNodeState::Deleted {
                    topology.frozen.remove(&key);
                } else {
                    report.retained.push(node.instance_path.clone());
                    if report.mandatory || retained.contains(&key) && report.refused.is_none() {
                        let _ = node.set_state(DevNodeState::Faulted);
                    } else if !report.completed.iter().any(|removed| removed.instance_path == node.instance_path)
                        && !topology.removals.iter().any(|active| !Arc::ptr_eq(active, &operation)
                            && active.work.lock().nodes.iter().any(|other| Arc::ptr_eq(other, node))) {
                        topology.frozen.remove(&key);
                    }
                }
            }
            topology.removals.retain(|active| !Arc::ptr_eq(active, &operation));
            core::mem::take(&mut work.completions)
        };
        let report = Arc::new(report);
        for completion in completions {
            let waiters = {
                let mut result = completion.result.lock();
                result.0 = Some(report.clone());
                core::mem::take(&mut result.1)
            };
            for waiter in waiters { waiter.wake(); }
        }
    }
}
