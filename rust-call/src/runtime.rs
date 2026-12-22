use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;

use tokio::runtime::Runtime;

use crate::error::CallError;

/// `None` when the runtime could not be built.
static RUNTIME: OnceLock<Option<Runtime>> = OnceLock::new();

/// The runtime of the crate. libwebrtc's futures need none, but the LiveKit room spawns tasks and timers, and Kotlin
/// calls in from threads that have no runtime.
pub(crate) fn runtime() -> Result<&'static Runtime, CallError> {
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_name("navia-call")
                .enable_all()
                .build()
                .ok()
        })
        .as_ref()
        .ok_or(CallError::Webrtc)
}

/// Runs a callback into Kotlin. UniFFI 0.28 turns an exception of the Kotlin side into a panic, which must neither
/// unwind into libwebrtc's C++ frames nor end one of our tasks; the call is lost instead.
pub(crate) fn guarded(callback: impl FnOnce()) {
    let _ = catch_unwind(AssertUnwindSafe(callback));
}

/// Runs `future` on the runtime of the crate, so it can be awaited from any executor.
pub(crate) async fn run<T: Send + 'static>(
    future: impl Future<Output = T> + Send + 'static,
) -> Result<T, CallError> {
    runtime()?
        .spawn(future)
        .await
        .map_err(|_| CallError::Webrtc)
}
