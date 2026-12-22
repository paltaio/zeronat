use crate::map::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{watch, Notify};
use tokio::task::{AbortHandle, JoinHandle};

/// A ready socket can keep returning packets without yielding to the executor.
#[derive(Default)]
pub(crate) struct ReceiveBatch(u8);

impl ReceiveBatch {
    pub async fn step(&mut self) {
        if self.0 == 32 {
            tokio::task::yield_now().await;
            self.0 = 0;
        }
        self.0 += 1;
    }
}

#[derive(Default)]
struct Tasks {
    next: u64,
    handles: HashMap<u64, Option<AbortHandle>>,
    aborted: bool,
}

#[derive(Default)]
struct Registry {
    tasks: Mutex<Tasks>,
    empty: Notify,
    // Cancelling serve can leave aborted tasks waiting for their last poll.
    // Each registration outlives its future and the resources it owns.
    #[cfg(unix)]
    _log: Option<Arc<crate::secret::diagnostic::ServerLogGuard>>,
}

impl Registry {
    fn lock(&self) -> MutexGuard<'_, Tasks> {
        self.tasks.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reserve(self: &Arc<Self>) -> Registration {
        let mut tasks = self.lock();
        let id = tasks.next;
        tasks.next += 1;
        tasks.handles.insert(id, None);
        Registration(self.clone(), id)
    }

    fn install(&self, id: u64, handle: &JoinHandle<()>) {
        let mut tasks = self.lock();
        if let Some(slot) = tasks.handles.get_mut(&id) {
            *slot = Some(handle.abort_handle());
            if tasks.aborted {
                drop(tasks);
                handle.abort();
            }
        }
    }
}

struct Registration(Arc<Registry>, u64);

impl Drop for Registration {
    fn drop(&mut self) {
        let mut tasks = self.0.lock();
        tasks.handles.remove(&self.1);
        if tasks.handles.is_empty() {
            self.0.empty.notify_waiters();
        }
    }
}

#[derive(Clone)]
pub(crate) struct TaskTracker {
    registry: Arc<Registry>,
    parent: Option<Arc<Registry>>,
    shutdown: watch::Sender<bool>,
}

impl Default for TaskTracker {
    fn default() -> Self {
        Self::new(Registry::default())
    }
}

impl TaskTracker {
    fn new(registry: Registry) -> Self {
        Self {
            registry: Arc::new(registry),
            parent: None,
            shutdown: watch::channel(false).0,
        }
    }

    #[cfg(unix)]
    pub fn with_log(log: Arc<crate::secret::diagnostic::ServerLogGuard>) -> Self {
        Self::new(Registry {
            _log: Some(log),
            ..Registry::default()
        })
    }

    /// Session drivers stop independently and remain joinable by the server.
    pub fn child(&self) -> Self {
        Self {
            parent: Some(self.registry.clone()),
            ..Self::default()
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) -> JoinHandle<()> {
        self.spawn_boxed(Box::pin(future))
    }

    #[inline(never)]
    fn spawn_boxed(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) -> JoinHandle<()> {
        let mut shutdown = self.subscribe();
        self.track_boxed(Box::pin(async move {
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stop| *stop) => {}
                _ = future => {}
            }
        }))
    }

    /// For tasks that drive their own shutdown and must finish asynchronous cleanup.
    pub fn track(&self, future: impl Future<Output = ()> + Send + 'static) -> JoinHandle<()> {
        self.track_boxed(Box::pin(future))
    }

    #[inline(never)]
    fn track_boxed(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) -> JoinHandle<()> {
        let outer = self.parent.as_ref().map(Registry::reserve);
        let registration = self.registry.reserve();
        let id = registration.1;
        let parent_id = outer.as_ref().map(|r| r.1);
        // A closed runtime can drop the tuple inside spawn. Drop the future
        // before either registration, with both registry locks released.
        let mut tracked = (future, registration, outer);
        let handle = crate::spawn(std::future::poll_fn(move |cx| {
            let (future, ..) = &mut tracked;
            future.as_mut().poll(cx)
        }));
        self.registry.install(id, &handle);
        if let Some((parent, id)) = self.parent.as_ref().zip(parent_id) {
            parent.install(id, &handle);
        }
        handle
    }

    pub fn stop(&self) {
        self.shutdown.send_replace(true);
    }

    pub fn abort(&self) {
        let mut tasks = self.registry.lock();
        tasks.aborted = true;
        for handle in tasks.handles.values().flatten() {
            handle.abort();
        }
    }

    pub async fn wait(&self) {
        loop {
            let empty = self.registry.empty.notified();
            if self.registry.lock().handles.is_empty() {
                return;
            }
            empty.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_runtime_drops_pending_registrations() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        drop(rt);
        let (done, completion) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _enter = handle.enter();
            let parent = TaskTracker::default();
            let child = parent.child();
            let task = child.spawn(std::future::pending());
            assert!(task.is_finished());
            assert!(parent.registry.lock().handles.is_empty());
            assert!(child.registry.lock().handles.is_empty());
            done.send(()).unwrap();
        });
        completion
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        thread.join().unwrap();
    }
}
