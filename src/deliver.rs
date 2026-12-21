//! Hands queued mail to the relays.

use crate::{
    config::{Relay, RelayTls, read_secret},
    store::{Claim, Job, Outcome, Reply, Store},
    wait_for_work,
};
use anyhow::Result;
use mail_send::{Error, SmtpClient, SmtpClientBuilder, smtp::message::Parameters};
use smtp_proto::Response;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
    time::timeout,
};
use tracing::{error, info, warn};
use ulid::Ulid;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
// From RFC 5321, section 4.5.3.2. Giving up early on the content causes duplicates.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const CONTENT_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// How long an unused connection stays open.
const KEEP_OPEN: Duration = Duration::from_secs(10);
const LONGEST_RETRY: Duration = Duration::from_secs(4 * 60 * 60);

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

type Client = SmtpClient<Box<dyn Stream>>;

/// A relay, ready to connect to.
pub struct Route {
    name: String,
    /// Sending domains that use this relay.
    domains: Vec<String>,
    server: SmtpClientBuilder<String>,
    tls: bool,
}

impl Route {
    pub fn new(name: &str, relay: &Relay, hostname: &str, domains: Vec<String>) -> Result<Route> {
        let mut server = SmtpClientBuilder::new(relay.host.clone(), relay.port)
            .map_err(anyhow::Error::msg)?
            .implicit_tls(relay.tls == RelayTls::Implicit)
            .helo_host(hostname)
            .timeout(CONNECT_TIMEOUT);
        if let (Some(username), Some(file)) = (&relay.username, &relay.password_file) {
            server = server.credentials((username.clone(), read_secret(file)?));
        }
        Ok(Route {
            name: name.to_owned(),
            domains,
            server,
            tls: relay.tls != RelayTls::None,
        })
    }

    async fn connect(&self) -> Result<Client, Error> {
        // The library limits each step. This limits a server that is slow at every one of them.
        timeout(2 * CONNECT_TIMEOUT, async {
            Ok(if self.tls {
                boxed(self.server.connect().await?)
            } else {
                boxed(self.server.connect_plain().await?)
            })
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

fn boxed<T: Stream + 'static>(client: SmtpClient<T>) -> Client {
    SmtpClient {
        stream: Box::new(client.stream),
        timeout: COMMAND_TIMEOUT,
    }
}

/// Sends mail over one connection at a time until told to stop.
pub async fn work(
    store: Arc<Store>,
    route: Arc<Route>,
    first_retry: Duration,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut changes = store.changes();
    let mut connection: Option<Client> = None;
    while !*stop.borrow() {
        changes.borrow_and_update();
        let domains = route.clone();
        let claim = store
            .run(move |store| store.claim_message(&domains.domains))
            .await?;
        let job = match claim {
            Claim::Work(job) => job,
            Claim::Idle(due) => {
                let idle = wait_for_work(&mut changes, &mut stop, due);
                if connection.is_none() {
                    idle.await;
                } else if timeout(KEEP_OPEN, idle).await.is_err() {
                    close(connection.take()).await;
                }
                continue;
            }
        };

        let outcome = attempt(&route, &mut connection, &job, first_retry).await;
        log(&route, &job, &outcome);
        // Keep trying: the relay may have the message, and forgetting that would send it again.
        let outcome = Arc::new(outcome);
        while let Err(err) = {
            let outcome = outcome.clone();
            store
                .run(move |store| store.finish_message(job.recipient, &outcome))
                .await
        } {
            error!(message = job.message, "cannot record the result: {err:#}");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
    close(connection).await;
    Ok(())
}

async fn attempt(
    route: &Route,
    connection: &mut Option<Client>,
    job: &Job,
    first_retry: Duration,
) -> Outcome {
    let result = match connection.take() {
        Some(mut client) => match transact(&mut client, job).await {
            // The relay had closed the idle connection. It has not seen this message yet.
            Err(Failure {
                started: false,
                error,
                ..
            }) if lost(&error) => fresh(route, connection, job).await,
            result => {
                keep(connection, client, &result).await;
                result
            }
        },
        None => fresh(route, connection, job).await,
    };
    match result {
        Ok(reply) => Outcome::Relayed(reply),
        Err(failure) => {
            let reply = describe(&failure.error);
            if failure.connected && rejected(&failure.error) {
                Outcome::Failed(reply)
            } else {
                Outcome::Retry(reply, backoff(first_retry, job.attempts))
            }
        }
    }
}

struct Failure {
    error: Error,
    /// Whether the relay could have started to process this message.
    started: bool,
    connected: bool,
}

async fn fresh(
    route: &Route,
    connection: &mut Option<Client>,
    job: &Job,
) -> Result<Reply, Failure> {
    let mut client = route.connect().await.map_err(|error| Failure {
        error,
        started: false,
        connected: false,
    })?;
    let result = transact(&mut client, job).await;
    keep(connection, client, &result).await;
    result
}

/// Keeps a connection for the next message if it is still in a known state.
async fn keep(
    connection: &mut Option<Client>,
    mut client: Client,
    result: &Result<Reply, Failure>,
) {
    let usable = match result {
        Ok(_) => true,
        Err(Failure { error, .. }) => {
            !lost(error) && matches!(timeout(CONNECT_TIMEOUT, client.rset()).await, Ok(Ok(())))
        }
    };
    if usable {
        *connection = Some(client);
    }
}

async fn transact(client: &mut Client, job: &Job) -> Result<Reply, Failure> {
    let failure = |started| {
        move |error| Failure {
            error,
            started,
            connected: true,
        }
    };
    let none = Parameters::default();
    client.timeout = COMMAND_TIMEOUT;
    client
        .mail_from(&job.sender, &none)
        .await
        .map_err(failure(false))?;
    client
        .rcpt_to(&job.address, &none)
        .await
        .map_err(failure(true))?;
    client.timeout = CONTENT_TIMEOUT;
    let response = client.data(&job.raw).await.map_err(failure(true))?;
    Ok(reply(&response))
}

async fn close(connection: Option<Client>) {
    if let Some(client) = connection {
        let _ = timeout(Duration::from_secs(2), client.quit()).await;
    }
}

/// Whether the connection can no longer be used.
fn lost(error: &Error) -> bool {
    match error {
        Error::UnexpectedReply(reply) => reply.code == 421,
        _ => true,
    }
}

/// Whether the relay refused this message for good.
fn rejected(error: &Error) -> bool {
    match error {
        // 530 to 538 are about this server's login, which the operator can fix.
        Error::UnexpectedReply(reply) => {
            (500..600).contains(&reply.code) && !(530..=538).contains(&reply.code)
        }
        _ => false,
    }
}

fn describe(error: &Error) -> Reply {
    match error {
        Error::UnexpectedReply(response) | Error::AuthenticationFailed(response) => reply(response),
        other => Reply {
            code: None,
            enhanced_code: None,
            text: clean(&other.to_string()),
        },
    }
}

fn reply(response: &Response<String>) -> Reply {
    let [class, subject, detail] = response.esc;
    Reply {
        code: Some(response.code),
        enhanced_code: (class != 0).then(|| format!("{class}.{subject}.{detail}")),
        text: clean(&response.message),
    }
}

/// Another server's words, as one short line.
fn clean(text: &str) -> String {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty())
        .collect();
    words.join(" ").chars().take(500).collect()
}

/// Doubles with each attempt, and varies by a fifth so that retries spread out.
fn backoff(first: Duration, attempts: u32) -> Duration {
    let doubled = first.saturating_mul(1 << attempts.saturating_sub(1).min(20));
    let percent = 80 + (Ulid::generate().random() % 41) as u32;
    doubled.min(LONGEST_RETRY) * percent / 100
}

/// Logs the result with the recipient's domain only: the log is not a list of customers.
fn log(route: &Route, job: &Job, outcome: &Outcome) {
    let (message, relay, attempts) = (&job.message, &route.name, job.attempts);
    let domain = job.address.rsplit('@').next().unwrap_or_default();
    match outcome {
        Outcome::Relayed(_) => info!(message, relay, domain, attempts, "relayed"),
        Outcome::Failed(reply) => {
            warn!(
                message,
                relay,
                domain,
                attempts,
                code = reply.code,
                enhanced = reply.enhanced_code,
                "refused"
            );
        }
        Outcome::Retry(reply, delay) => {
            // Replies often quote the address, so only log text that came from this machine.
            let reason = reply.code.is_none().then_some(reply.text.as_str());
            let retry_in = delay.as_secs();
            warn!(
                message,
                relay,
                domain,
                attempts,
                code = reply.code,
                reason,
                retry_in,
                "deferred"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_up_to_a_limit() {
        let first = Duration::from_secs(60);
        for (attempts, seconds) in [(1, 60), (2, 120), (4, 480), (10, 14400), (u32::MAX, 14400)] {
            let delay = backoff(first, attempts).as_secs_f64();
            let expected = f64::from(seconds);
            assert!(
                (expected * 0.8..=expected * 1.2).contains(&delay),
                "{attempts}: {delay}"
            );
        }
    }

    #[test]
    fn replies_become_one_line() {
        assert_eq!(clean("5.1.1 No\r\n such\u{7}user \n"), "5.1.1 No such user");
        assert_eq!(clean(&"é".repeat(600)).chars().count(), 500);
    }
}
