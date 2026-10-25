use std::sync::LazyLock;
use tokio::runtime::{Builder, Runtime};

static CLEANUP_RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    Builder::new_multi_thread().worker_threads(1).enable_all().build()
        .expect("create CUDA session cleanup runtime")
});

/// Create and drop CUDA clients/keys inside the closure, including on error paths.
pub fn with_cuda_runtime(f: impl FnOnce() -> anyhow::Result<()>) -> anyhow::Result<()> {
    // SP1 6.4.0 blocking CUDA destructors spawn tasks after SDK block_on returns.
    let _context = CLEANUP_RUNTIME.enter();
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    struct SpawnOnDrop(Option<mpsc::Sender<()>>);

    impl Drop for SpawnOnDrop {
        fn drop(&mut self) {
            let sender = self.0.take().unwrap();
            tokio::spawn(async move { sender.send(()).unwrap(); });
        }
    }

    #[test]
    fn cleanup_can_spawn_after_blocking_sdk_calls_on_success_and_error() {
        for fail in [false, true] {
            let (sender, receiver) = mpsc::channel();
            let result = with_cuda_runtime(|| {
                let _key = SpawnOnDrop(Some(sender));
                let sdk_runtime = tokio::runtime::Runtime::new().unwrap();
                assert_eq!(sdk_runtime.block_on(async { 42 }), 42);
                if fail { anyhow::bail!("expected operation failure"); }
                Ok(())
            });
            assert_eq!(result.is_err(), fail);
            receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(tokio::runtime::Handle::try_current().is_err());
        }
    }
}
