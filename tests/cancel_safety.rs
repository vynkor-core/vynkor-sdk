//! `recv()` raced in `tokio::select!` against a busy branch must not lose
//! bytes. Frames arrive in small chunks so a receive is often cancelled
//! mid-frame; before the buffered reader this desynced the stream ("frame
//! magic mismatch") and killed plugins under event bursts.

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use vynkor_sdk::proto::{envelope, Envelope, Event};
use vynkor_sdk::VynkorClient;

const N: usize = 500;

#[tokio::test]
async fn recv_survives_cancellation_mid_frame() {
    let (plugin, kernel) = UnixStream::pair().unwrap();
    let mut client = VynkorClient::from_stream(plugin, None);

    // Encode N frames with a scratch client writing into a socket pair, then
    // replay those exact bytes in 7-byte chunks.
    let (a, mut b) = UnixStream::pair().unwrap();
    let mut encoder = VynkorClient::from_stream(a, None);
    let writer = tokio::spawn(async move {
        for i in 0..N {
            let env = Envelope {
                payload: Some(envelope::Payload::Event(Event {
                    event_id: format!("e{i}"),
                    event_type: "plugin.mqtt.message".into(),
                    payload_json: format!(r#"{{"n":{i},"pad":"{}"}}"#, "x".repeat(i % 300))
                        .into_bytes(),
                    retry_count: 0,
                    ..Default::default()
                })),
                ..Default::default()
            };
            encoder.send("plugin", env).await.unwrap();
        }
    });
    let mut bytes = Vec::new();
    {
        use tokio::io::AsyncReadExt;
        let mut chunk = vec![0u8; 65536];
        loop {
            let n = tokio::time::timeout(Duration::from_millis(500), b.read(&mut chunk))
                .await
                .map(|r| r.unwrap())
                .unwrap_or(0);
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..n]);
        }
    }
    writer.await.unwrap();

    let mut kernel = kernel;
    tokio::spawn(async move {
        for piece in bytes.chunks(7) {
            kernel.write_all(piece).await.unwrap();
            tokio::task::yield_now().await;
        }
        // keep the socket open until the reader is done
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let mut got = 0usize;
    let mut busy = tokio::time::interval(Duration::from_micros(50));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while got < N {
        assert!(
            tokio::time::Instant::now() < deadline,
            "only {got}/{N} received"
        );
        tokio::select! {
            env = client.recv() => {
                let env = env.expect("stream desynced");
                match env.payload {
                    Some(envelope::Payload::Event(e)) => assert_eq!(e.event_id, format!("e{got}")),
                    other => panic!("unexpected {other:?}"),
                }
                got += 1;
            }
            _ = busy.tick() => {}
        }
    }
}
