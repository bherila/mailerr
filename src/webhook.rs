//! Reports events to the applications, signed as described by Standard Webhooks.

use crate::{
    store::{Claim, Event, Store, now},
    trouble, wait_for_work,
};
use anyhow::Result;
use base64::prelude::*;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;
use tracing::warn;

const TIMEOUT: Duration = Duration::from_secs(15);
const GIVE_UP_AFTER: Duration = Duration::from_secs(3 * 24 * 60 * 60);
/// Seconds before each retry. The last one repeats.
const DELAYS: [u64; 8] = [5, 30, 120, 600, 1800, 3600, 7200, 14400];

pub struct Endpoint {
    pub app: String,
    pub url: String,
    pub secret: Vec<u8>,
}

pub fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(TIMEOUT)
        // A redirect could send a customer's address somewhere the operator did not choose.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("mailerr/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

pub async fn work(
    store: Arc<Store>,
    endpoint: Arc<Endpoint>,
    client: reqwest::Client,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut changes = store.changes();
    while !*stop.borrow() {
        changes.borrow_and_update();
        let app = endpoint.app.clone();
        let event = match store.run(move |store| store.claim_event(&app)).await {
            Ok(Claim::Work(event)) => event,
            Err(err) => {
                trouble("cannot read the events", &err, &mut stop).await;
                continue;
            }
            Ok(Claim::Idle(due)) => {
                wait_for_work(&mut changes, &mut stop, due).await;
                continue;
            }
        };
        let problem = send(&client, &endpoint, &event).await.err();
        let (status, delay) = match &problem {
            None => ("delivered", Duration::ZERO),
            Some(problem) => {
                let age = now() - event.created_at;
                let dead = age >= GIVE_UP_AFTER.as_millis() as i64;
                let step = (event.attempts.max(1) as usize - 1).min(DELAYS.len() - 1);
                let app = &endpoint.app;
                warn!(event = event.id, app, dead, "webhook failed: {problem}");
                (
                    if dead { "dead" } else { "pending" },
                    Duration::from_secs(DELAYS[step]),
                )
            }
        };
        // Keep trying, or it would only be sent again after a restart.
        let id = Arc::new(event.id);
        while let Err(err) = {
            let id = id.clone();
            store
                .run(move |store| store.finish_event(&id, status, delay))
                .await
        } {
            trouble("cannot record the result of a webhook", &err, &mut stop).await;
            if *stop.borrow() {
                break;
            }
        }
    }
    Ok(())
}

async fn send(client: &reqwest::Client, endpoint: &Endpoint, event: &Event) -> Result<(), String> {
    let timestamp = now() / 1000;
    let response = client
        .post(&endpoint.url)
        .header("content-type", "application/json")
        .header("webhook-id", &event.id)
        .header("webhook-timestamp", timestamp)
        .header(
            "webhook-signature",
            sign(&endpoint.secret, &event.id, timestamp, &event.body),
        )
        .body(event.body.clone())
        .send()
        .await
        // The address may hold a token.
        .map_err(|err| err.without_url().to_string())?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {}", response.status().as_u16()))
    }
}

fn sign(secret: &[u8], id: &str, timestamp: i64, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes keys of any length");
    mac.update(format!("{id}.{timestamp}.{body}").as_bytes());
    format!("v1,{}", BASE64_STANDARD.encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example from the Standard Webhooks specification.
    #[test]
    fn signature() {
        let secret = BASE64_STANDARD
            .decode("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
            .unwrap();
        assert_eq!(
            sign(
                &secret,
                "msg_p5jXN8AQM9LWM0D4loKWxJek",
                1614265330,
                r#"{"test": 2432232314}"#
            ),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
    }
}
