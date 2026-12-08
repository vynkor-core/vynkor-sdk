//! The plugin `wire-conformance` (vynkor-wire, FND-04) checks this SDK
//! against. Contract: vynkor-wire `docs/CONFORMANCE.md`.
//!
//!     cargo build --example conformance_plugin
//!     wire-conformance -- target/debug/examples/conformance_plugin

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use vynkor_sdk::confirmation_gate::ConfirmationGate;
use vynkor_sdk::proto::{ActionRequest, ActionRisk, Envelope, Event, PluginManifest};
use vynkor_sdk::{
    response_envelope, serve_concurrent, ConcurrentHandler, VynkorClient, VynkorError,
};

struct Conformance {
    events: AtomicU64,
    gate: ConfirmationGate,
}

impl ConcurrentHandler for Conformance {
    fn id(&self) -> &str {
        "conformance-echo"
    }

    fn manifest(&self) -> PluginManifest {
        let (gate_actions, action_specs) = self.gate.manifest_entries();
        let mut actions = vec!["echo".into(), "slow".into(), "event_count".into()];
        actions.extend(gate_actions);
        PluginManifest {
            actions,
            action_specs,
            events: vec!["conformance.tick".into()],
            ..Default::default()
        }
    }

    async fn on_init(&self, client: &mut VynkorClient) -> Result<(), VynkorError> {
        client.subscribe(vec!["conformance.tick".into()]).await
    }

    async fn on_action(&self, req: ActionRequest) -> Vec<Envelope> {
        match req.action.as_str() {
            "echo" => vec![response_envelope(req.action_id, Ok(req.params_json))],
            "slow" => {
                let ms = serde_json::from_slice::<serde_json::Value>(&req.params_json)
                    .ok()
                    .and_then(|v| v["ms"].as_u64())
                    .unwrap_or(0);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                let out = serde_json::json!({ "slept": ms }).to_string().into_bytes();
                vec![response_envelope(req.action_id, Ok(out))]
            }
            "event_count" => {
                let n = self.events.load(Ordering::SeqCst);
                let out = serde_json::json!({ "count": n }).to_string().into_bytes();
                vec![response_envelope(req.action_id, Ok(out))]
            }
            _ => {
                self.gate
                    .route(req, |params| async move { Ok(params) })
                    .await
            }
        }
    }

    async fn on_event(&self, _event: Event) -> Result<Option<Envelope>, VynkorError> {
        self.events.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
}

#[tokio::main]
async fn main() -> Result<(), VynkorError> {
    let gate = ConfirmationGate::new(
        "conformance",
        "Conformance confirmation round trip",
        r#"{"type":"object"}"#,
        ActionRisk::High,
        &["conformance-confirmer"],
    )
    .map_err(VynkorError::Internal)?;
    let client = VynkorClient::connect_from_env().await?;
    let token = std::env::var("VYN_JWT_TOKEN").unwrap_or_default();
    serve_concurrent(
        client,
        &token,
        Arc::new(Conformance {
            events: AtomicU64::new(0),
            gate,
        }),
    )
    .await
}
