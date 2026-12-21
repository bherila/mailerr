mod api;
mod config;
mod deliver;
mod inbound;
mod message;
mod smtp;
mod store;
mod systemd;
mod webhook;

use anyhow::{Context, Result, ensure};
use base64::prelude::*;
use clap::{Parser, Subcommand};
use config::Config;
use std::{path::PathBuf, sync::Arc, time::Duration};
use store::Store;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::watch,
    task::JoinSet,
};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

/// How long running deliveries get to finish. The rest resume at the next start.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);
/// Commands change the queue from another process, which this one only notices by looking.
const POLL: Duration = Duration::from_secs(5);
const WEBHOOK_WORKERS: usize = 2;

/// A connection, encrypted or not.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// Small self-hosted mail service with an HTTP API, a durable queue and signed webhooks.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Configuration file
    #[arg(short, long, default_value = "mailerr.yaml", global = true)]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (the default)
    Run,
    /// Check the configuration and secrets, then exit
    Check,
    /// Print a new API key for an app, and the hash that goes in the configuration
    GenerateKey,
    /// Print a new secret for signing an app's webhooks
    GenerateWebhookSecret,
    /// Show whether sending is paused, and how much is in the queue
    Status,
    /// List mail that has not been sent yet
    Queue,
    /// Stop sending. New mail is still accepted, and waits
    Pause,
    /// Send again after a pause
    Resume,
    /// Cancel the unsent part of a message
    Cancel { message: String },
    /// Send a webhook event again, or every event that was given up on
    ReplayEvents { event: Option<String> },
    /// List addresses that get no more mail because they do not exist
    Suppressions,
    /// Allow an app's mail to an address again
    Unsuppress { app: String, address: String },
    /// Write a copy of the queue to a new file, also while the server runs
    Backup { file: PathBuf },
    /// Put a backup in place of a lost queue. Sending starts paused
    Restore { file: PathBuf },
}

fn main() -> Result<()> {
    // Everything written here, backups included, is for the owner only.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let cli = Cli::parse();
    match cli.command {
        Some(Command::GenerateKey) => {
            let key = format!("mk_{}", BASE64_URL_SAFE_NO_PAD.encode(random()?));
            println!("API key, for the app:           {key}");
            println!("api_key_sha256, for the config: {}", api::key_hash(&key));
            return Ok(());
        }
        Some(Command::GenerateWebhookSecret) => {
            println!("whsec_{}", BASE64_STANDARD.encode(random()?));
            return Ok(());
        }
        _ => {}
    }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let config = Config::load(&cli.config)?;
    let open = || Store::open_existing(&config.data_dir);
    match cli.command.unwrap_or(Command::Run) {
        Command::Run => {
            // Two threads are plenty for a server that mostly waits, and keep memory use low.
            return tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?
                .block_on(run(config));
        }
        Command::Check => {
            routes(&config)?;
            endpoints(&config)?;
            if let Some(settings) = &config.smtp {
                smtp::tls(settings)?;
            }
            ensure!(
                config.data_dir.is_dir(),
                "{} is not a directory",
                config.data_dir.display()
            );
            println!("Configuration and secrets are OK.");
        }
        Command::Status => println!("{:#}", open()?.status()?),
        Command::Queue => {
            for line in open()?.queued()? {
                println!("{line}");
            }
        }
        Command::Pause => {
            open()?.set_paused(true)?;
            println!("Sending is paused.");
        }
        Command::Resume => {
            open()?.set_paused(false)?;
            println!("Sending has resumed.");
        }
        Command::Cancel { message } => {
            println!("Cancelled for {} recipients.", open()?.cancel(&message)?);
        }
        Command::ReplayEvents { event } => {
            let count = open()?.replay_events(event.as_deref())?;
            println!("Sending {count} events again.");
        }
        Command::Suppressions => {
            for entry in open()?.suppressions(None)? {
                println!("{entry}");
            }
        }
        Command::Unsuppress { app, address } => {
            ensure!(open()?.unsuppress(&app, &address)?, "it was not suppressed");
            println!("Mail to it is allowed again.");
        }
        Command::Backup { file } => open()?.backup(&file)?,
        Command::Restore { file } => {
            store::restore(&config.data_dir, &file)?;
            println!(
                "Restored, with sending paused. Review `mailerr queue`: it may list mail that"
            );
            println!("was sent after the backup. Cancel that, then run `mailerr resume`.");
        }
        Command::GenerateKey | Command::GenerateWebhookSecret => unreachable!("handled above"),
    }
    Ok(())
}

async fn run(config: Config) -> Result<()> {
    let routes = routes(&config)?;
    let endpoints = endpoints(&config)?;
    let options = store::Options {
        webhook_apps: endpoints.iter().map(|e| e.app.clone()).collect(),
        bounce_domains: config
            .bounce_domains()
            .map(|(domain, bounces)| (domain.to_owned(), bounces.to_owned()))
            .collect(),
        max_queued: config.limits.max_queued_per_app,
        max_queued_bytes: config
            .limits
            .max_queued_mb_per_app
            .saturating_mul(1024 * 1024),
    };
    let store = Arc::new(Store::open(&config.data_dir, options)?);
    let mail_server = match smtp::Server::new(&config, store.clone())? {
        None => None,
        Some(server) => {
            let address = config.smtp.as_ref().context("smtp settings")?.listen;
            let listener = TcpListener::bind(address)
                .await
                .with_context(|| format!("cannot listen on {address}"))?;
            Some((Arc::new(server), listener))
        }
    };
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    if !config.listen.ip().is_loopback() {
        warn!("the API is reachable from other machines without TLS; keys can be intercepted");
    }

    let (stop, stopped) = watch::channel(false);
    let mut tasks: JoinSet<Result<()>> = JoinSet::new();
    let first_retry = Duration::from_secs(config.queue.first_retry_seconds);
    for (route, connections) in routes {
        let route = Arc::new(route);
        for _ in 0..connections {
            let stopped = stopped.clone();
            tasks.spawn(deliver::work(
                store.clone(),
                route.clone(),
                first_retry,
                stopped,
            ));
        }
    }
    let client = webhook::client()?;
    for endpoint in endpoints {
        let endpoint = Arc::new(endpoint);
        for _ in 0..WEBHOOK_WORKERS {
            let (client, stopped) = (client.clone(), stopped.clone());
            tasks.spawn(webhook::work(
                store.clone(),
                endpoint.clone(),
                client,
                stopped,
            ));
        }
    }
    let retention = Duration::from_secs(config.queue.retention_days * 24 * 60 * 60);
    // Without the smtp section nothing new comes in, but what is there can still be fetched.
    let keep_days = config
        .smtp
        .as_ref()
        .map_or(config.queue.retention_days, |smtp| smtp.keep_days);
    let keep_inbound = Duration::from_secs(keep_days * 24 * 60 * 60);
    let max_inbound = config.smtp.as_ref().map_or(u64::MAX, |smtp| {
        smtp.max_stored_mb.saturating_mul(1024 * 1024)
    });
    tasks.spawn(housekeeping(
        store.clone(),
        (retention, keep_inbound, max_inbound),
        stopped.clone(),
    ));
    if let Some((server, listener)) = mail_server {
        info!(address = %listener.local_addr()?, "receiving mail");
        tasks.spawn(server.serve(listener, stopped.clone()));
    }

    info!(address = %listener.local_addr()?, "listening");
    let api = Arc::new(api::Api { config, store });
    tasks.spawn(api::serve(listener, api, stopped));
    systemd::notify("READY=1");

    let mut terminate = signal(SignalKind::terminate())?;
    let ended = tokio::select! {
        _ = terminate.recv() => None,
        _ = tokio::signal::ctrl_c() => None,
        // Every task runs until it is told to stop. Restarting is safer than limping on, but the
        // others still get to finish: a delivery that is cut off is sent again.
        Some(ended) = tasks.join_next() => Some(ended),
    };
    info!("shutting down");
    systemd::notify("STOPPING=1");
    stop.send_replace(true);
    let finish = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_GRACE, finish).await.is_err() {
        warn!("some deliveries were still running; they resume at the next start");
    }
    if let Some(ended) = ended {
        ended.context("a task crashed")??;
        anyhow::bail!("a task stopped unexpectedly");
    }
    Ok(())
}

async fn housekeeping(
    store: Arc<Store>,
    (retention, keep_inbound, max_inbound): (Duration, Duration, u64),
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut rounds: u32 = 0;
    while !*stop.borrow() {
        // Every hour, and at the start.
        let prune = rounds.is_multiple_of(360);
        let round = store.run(move |store| {
            let expired = store.expire()?;
            if prune {
                store.prune(retention, keep_inbound)?;
            }
            let dropped = store.make_room(max_inbound)?;
            if dropped > 0 {
                warn!(messages = dropped, "deleted old received mail to make room");
            }
            store.clean_log()?;
            Ok(expired)
        });
        match round.await {
            Ok(0) => {}
            Ok(expired) => warn!(recipients = expired, "mail expired before it could be sent"),
            Err(err) => error!("cannot clean up the queue: {err:#}"),
        }
        rounds = rounds.wrapping_add(1);
        // Not reached if the database or the runtime hangs. Errors count as alive: a restart does
        // not fix a full disk, and it would send again what the workers are trying to record.
        systemd::notify("WATCHDOG=1");
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = stop.changed() => {}
        }
    }
    Ok(())
}

/// Returns once the server should stop.
async fn told_to_stop(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Reports a problem with the queue, and waits a little before the next try.
async fn trouble(what: &str, err: &anyhow::Error, stop: &mut watch::Receiver<bool>) {
    error!("{what}: {err:#}");
    tokio::select! {
        _ = tokio::time::sleep(POLL) => {}
        _ = stop.changed() => {}
    }
}

/// Waits until there may be work: a change, the next retry, or a regular look.
async fn wait_for_work(
    changes: &mut watch::Receiver<()>,
    stop: &mut watch::Receiver<bool>,
    due: Option<Duration>,
) {
    tokio::select! {
        _ = changes.changed() => {}
        _ = stop.changed() => {}
        _ = tokio::time::sleep(due.unwrap_or(POLL).min(POLL)) => {}
    }
}

/// The relays that some domain uses, with their number of connections.
fn routes(config: &Config) -> Result<Vec<(deliver::Route, usize)>> {
    let mut routes = Vec::new();
    for (name, relay) in &config.relays {
        let domains: Vec<String> = config
            .domains
            .iter()
            .filter(|(_, domain)| domain.relay == *name)
            .map(|(domain, _)| domain.clone())
            .collect();
        let route = deliver::Route::new(name, relay, &config.hostname, domains.clone())
            .with_context(|| format!("relay '{name}'"))?;
        if !domains.is_empty() {
            routes.push((route, relay.max_connections));
        }
    }
    Ok(routes)
}

fn endpoints(config: &Config) -> Result<Vec<webhook::Endpoint>> {
    let mut endpoints = Vec::new();
    for (name, app) in &config.apps {
        if let Some(webhook) = &app.webhook {
            endpoints.push(webhook::Endpoint {
                app: name.clone(),
                url: webhook.url.clone(),
                secret: config::read_webhook_secret(&webhook.secret_file)
                    .with_context(|| format!("app '{name}'"))?,
            });
        }
    }
    Ok(endpoints)
}

fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|err| anyhow::anyhow!("no random numbers: {err}"))?;
    Ok(bytes)
}
