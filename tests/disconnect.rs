//! A dropped kernel connection must not end the receive loop with `Ok`:
//! a plugin returning `Ok` from main exits 0, which the supervisor reads as
//! a deliberate stop and never restarts.

use std::sync::Arc;

use tokio::net::UnixStream;
use vynkor_sdk::proto::{envelope, Envelope, PluginManifest, PluginShutdown};
use vynkor_sdk::{run_concurrent_loop, ConcurrentHandler, VynkorClient};

struct Idle;

impl ConcurrentHandler for Idle {
    fn id(&self) -> &str {
        "idle"
    }
    fn manifest(&self) -> PluginManifest {
        PluginManifest::default()
    }
}

#[tokio::test]
async fn concurrent_loop_errors_on_disconnect() {
    let (plugin, kernel) = UnixStream::pair().unwrap();
    let task = tokio::spawn(run_concurrent_loop(
        VynkorClient::from_stream(plugin, None),
        Arc::new(Idle),
    ));
    drop(kernel);
    let r = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert!(r.is_err(), "disconnect must surface as an error");
}

#[tokio::test]
async fn concurrent_loop_is_ok_on_requested_shutdown() {
    let (plugin, kernel) = UnixStream::pair().unwrap();
    let task = tokio::spawn(run_concurrent_loop(
        VynkorClient::from_stream(plugin, None),
        Arc::new(Idle),
    ));
    let mut kernel = VynkorClient::from_stream(kernel, None);
    kernel
        .send(
            "idle",
            Envelope {
                payload: Some(envelope::Payload::PluginShutdown(PluginShutdown::default())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert!(r.is_ok(), "{r:?}");
}
