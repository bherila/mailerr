//! The queue, in one SQLite database.
//!
//! Every state change and the webhook event that reports it are written in the same transaction,
//! and `synchronous = FULL` puts each commit on disk before it returns.

use crate::message::{Draft, hex};
use anyhow::{Context, Result, anyhow, ensure};
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions, TryLockError},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use ulid::Ulid;

const DATABASE: &str = "mailerr.sqlite";
/// How long to wait for another process that uses the database.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);
/// Why a restored queue is paused. Unlike a pause by hand, this also holds webhooks.
const RESTORED: &str = "restored";
const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;
/// Each entry brings the database from one version to the next.
const MIGRATIONS: [&str; 2] = [
    "
CREATE TABLE messages (
    id TEXT PRIMARY KEY,
    app TEXT NOT NULL,
    idempotency_key TEXT,
    fingerprint TEXT NOT NULL,
    sender TEXT NOT NULL,
    sender_domain TEXT NOT NULL,
    message_id TEXT NOT NULL,
    metadata TEXT NOT NULL,
    raw BLOB,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    finished_at INTEGER
) STRICT;
CREATE UNIQUE INDEX messages_idempotency ON messages (app, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX messages_finished ON messages (finished_at) WHERE finished_at IS NOT NULL;

CREATE TABLE recipients (
    id INTEGER PRIMARY KEY,
    message TEXT NOT NULL REFERENCES messages (id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    deferred INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    last_code INTEGER,
    last_enhanced_code TEXT,
    last_text TEXT,
    updated_at INTEGER NOT NULL
) STRICT;
CREATE INDEX recipients_message ON recipients (message);
CREATE INDEX recipients_due ON recipients (next_attempt_at) WHERE status = 'queued';

CREATE TABLE events (
    id TEXT PRIMARY KEY,
    app TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX events_due ON events (app, next_attempt_at) WHERE status = 'pending';
CREATE INDEX events_created ON events (created_at);

CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
",
    "
CREATE TABLE inbound (
    id TEXT PRIMARY KEY,
    app TEXT NOT NULL,
    digest TEXT NOT NULL,
    raw BLOB NOT NULL,
    size INTEGER NOT NULL,
    details TEXT NOT NULL,
    received_at INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX inbound_digest ON inbound (app, digest);
CREATE INDEX inbound_received ON inbound (received_at, size);
ALTER TABLE events ADD COLUMN inbound TEXT REFERENCES inbound (id) ON DELETE CASCADE;
-- 0 for reports about sent mail, and 1 for received mail, which waits behind them.
ALTER TABLE events ADD COLUMN lane INTEGER NOT NULL DEFAULT 0;
DROP INDEX events_due;
CREATE INDEX events_due ON events (app, lane, next_attempt_at) WHERE status = 'pending';
CREATE INDEX events_inbound ON events (inbound) WHERE inbound IS NOT NULL;

ALTER TABLE messages ADD COLUMN size INTEGER NOT NULL DEFAULT 0;
UPDATE messages SET size = coalesce(length(raw), 0);
CREATE INDEX messages_waiting ON messages (app, size) WHERE finished_at IS NULL;
ALTER TABLE recipients ADD COLUMN app TEXT NOT NULL DEFAULT '';
UPDATE recipients SET app = (SELECT app FROM messages WHERE id = recipients.message);
DROP INDEX recipients_due;
CREATE INDEX recipients_due ON recipients (app, next_attempt_at) WHERE status = 'queued';

CREATE TABLE suppressions (
    app TEXT NOT NULL,
    address TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (app, address)
) STRICT;
",
];

pub struct Store {
    connection: Mutex<Connection>,
    dir: PathBuf,
    options: Options,
    turns: Mutex<Turns>,
    /// The space that received mail takes. Kept here because it is needed for each one.
    inbound_bytes: AtomicU64,
    /// Signs return addresses, so that nobody can make up a bounce.
    bounce_key: Vec<u8>,
    /// Signals that there may be new work.
    changes: watch::Sender<()>,
    /// Held for as long as the server runs, so that there is only ever one.
    _lock: Option<File>,
}

/// When each app was last served, so that all get their turn.
#[derive(Default)]
struct Turns {
    count: u64,
    last: HashMap<String, u64>,
}

/// What the queue needs to know from the configuration.
pub struct Options {
    /// Apps that receive events. Nothing is recorded for the others.
    pub webhook_apps: HashSet<String>,
    /// Where bounces go, by sending domain.
    pub bounce_domains: HashMap<String, String>,
    pub max_queued: u64,
    pub max_queued_bytes: u64,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            webhook_apps: HashSet::new(),
            bounce_domains: HashMap::new(),
            max_queued: u64::MAX,
            max_queued_bytes: u64::MAX,
        }
    }
}

pub enum Submission {
    Accepted(String),
    /// The same idempotency key was used before, for the same mail.
    Repeated(String),
    /// The same idempotency key was used before, for other mail.
    Conflict,
    /// The app has too much mail waiting.
    Full,
}

/// One message to one recipient, claimed for sending.
pub struct Job {
    pub recipient: i64,
    pub message: String,
    /// The return address: the sender's, or one of ours that identifies the recipient.
    pub sender: String,
    pub address: String,
    pub raw: Vec<u8>,
    pub attempts: u32,
}

/// One webhook event, claimed for sending.
pub struct Event {
    pub id: String,
    pub body: String,
    pub attempts: u32,
    pub created_at: i64,
}

pub enum Claim<T> {
    Work(T),
    /// Nothing to do. The next retry, if there is one, is due after this long.
    Idle(Option<Duration>),
}

/// What a mail server said, or why it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: Option<u16>,
    /// Such as `5.1.1`, which is more precise than the code. Not every server sends one.
    pub enhanced_code: Option<String>,
    pub text: String,
}

#[derive(Debug)]
pub enum Outcome {
    Relayed(Reply),
    Failed(Reply),
    Retry(Reply, Duration),
}

/// A message about mail that could not be delivered after the relay had accepted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bounce {
    pub kind: BounceKind,
    pub reply: Reply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceKind {
    /// Will fail again.
    Hard,
    /// The other server gave up on a temporary problem.
    Soft,
    /// Certainly a bounce, but not in a format that says why.
    Unknown,
}

/// Received mail for one app.
#[derive(Clone)]
pub struct Inbound {
    pub app: String,
    /// The same for the same mail, to notice when a sender repeats it.
    pub digest: String,
    pub raw: Vec<u8>,
    /// Goes to the app, with the ID added.
    pub details: Value,
}

impl Store {
    /// Opens the queue for the server, creating it on the first run, and recovers work that was
    /// under way when the last run ended.
    pub fn open(dir: &Path, options: Options) -> Result<Store> {
        let lock = lock(dir)?;
        let mut connection = connect(&dir.join(DATABASE), true)?;
        let check: String = connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        ensure!(
            check == "ok",
            "the queue database is damaged ({check}); restore a backup, see docs/operations.md"
        );
        migrate(&mut connection)?;

        let tx = connection.transaction()?;
        let messages = tx.execute(
            "UPDATE recipients SET status = 'queued', next_attempt_at = ?1 WHERE status = 'sending'",
            [now()],
        )?;
        let events = tx.execute(
            "UPDATE events SET status = 'pending', next_attempt_at = ?1 WHERE status = 'sending'",
            [now()],
        )?;
        tx.commit()?;
        if messages + events > 0 {
            tracing::warn!(
                messages,
                events,
                "resuming work interrupted by the last stop"
            );
        }
        Store::new(connection, dir, options, Some(lock))
    }

    /// Opens an existing queue for a command, which may run next to the server.
    pub fn open_existing(dir: &Path) -> Result<Store> {
        let connection = connect(&dir.join(DATABASE), false)?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        ensure!(
            version == SCHEMA_VERSION,
            "the queue is from another version of mailerr"
        );
        Store::new(connection, dir, Options::default(), None)
    }

    fn new(
        connection: Connection,
        dir: &Path,
        options: Options,
        lock: Option<File>,
    ) -> Result<Store> {
        let bounce_key = connection
            .query_row(
                "SELECT value FROM settings WHERE name = 'bounce_key'",
                [],
                |row| row.get::<_, String>(0),
            )
            .context("cannot read the key for return addresses")?;
        let inbound_bytes = AtomicU64::new(inbound_bytes(&connection)?);
        Ok(Store {
            connection: Mutex::new(connection),
            dir: dir.to_owned(),
            options,
            turns: Mutex::default(),
            inbound_bytes,
            bounce_key: bounce_key.into_bytes(),
            changes: watch::Sender::new(()),
            _lock: lock,
        })
    }

    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// Runs a blocking operation off the async threads.
    pub async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || operation(&store)).await?
    }

    fn transaction<T>(&self, work: impl FnOnce(&Transaction) -> Result<T>) -> Result<T> {
        // After a panic too: it rolled its transaction back.
        let mut connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Immediate, so that commands run next to the server wait instead of failing half way.
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let result = work(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    pub fn free_disk_mb(&self) -> Result<u64> {
        let stat = rustix::fs::statvfs(&self.dir)?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize) / (1024 * 1024))
    }

    pub fn submit(
        &self,
        app: &str,
        idempotency_key: Option<&str>,
        draft: &Draft,
        expires_in: Duration,
    ) -> Result<Submission> {
        let result = self.transaction(|tx| {
            if let Some(key) = idempotency_key {
                let earlier: Option<(String, String)> = tx
                    .query_row(
                        "SELECT id, fingerprint FROM messages WHERE app = ?1 AND idempotency_key = ?2",
                        [app, key],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                if let Some((id, fingerprint)) = earlier {
                    return Ok(if fingerprint == draft.fingerprint {
                        Submission::Repeated(id)
                    } else {
                        Submission::Conflict
                    });
                }
            }

            let (queued, bytes): (i64, i64) = tx.query_row(
                "SELECT (SELECT count(*) FROM recipients WHERE app = ?1 AND status = 'queued'),
                     (SELECT coalesce(sum(size), 0) FROM messages WHERE app = ?1 AND finished_at IS NULL)",
                [app],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if queued as u64 + draft.recipients.len() as u64 > self.options.max_queued
                || bytes as u64 + draft.raw.len() as u64 > self.options.max_queued_bytes
            {
                return Ok(Submission::Full);
            }

            let id = new_id("msg");
            let now = now();
            tx.execute(
                "INSERT INTO messages (id, app, idempotency_key, fingerprint, sender, sender_domain,
                     message_id, metadata, raw, size, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, length(?9), ?10, ?11)",
                params![
                    id,
                    app,
                    idempotency_key,
                    draft.fingerprint,
                    draft.sender,
                    draft.sender_domain(),
                    draft.message_id,
                    serde_json::to_string(&draft.metadata)?,
                    draft.raw,
                    now,
                    now + millis(expires_in),
                ],
            )?;
            for address in &draft.recipients {
                tx.execute(
                    "INSERT INTO recipients (message, app, address, status, next_attempt_at, updated_at)
                     VALUES (?1, ?2, ?3, 'queued', ?4, ?4)",
                    params![id, app, address, now],
                )?;
            }
            // Only once all are queued: ending the last one deletes the content.
            let suppressed: Vec<i64> = tx
                .prepare(
                    "SELECT r.id FROM recipients r
                     JOIN suppressions s ON s.app = ?1 AND s.address = lower(r.address)
                     WHERE r.message = ?2",
                )?
                .query_map([app, &id], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            for recipient in suppressed {
                self.end(tx, recipient, "suppressed", None)?;
            }
            Ok(Submission::Accepted(id))
        })?;
        self.changes.send_replace(());
        Ok(result)
    }

    /// The status of a message, if it exists and belongs to the app.
    pub fn message(&self, app: &str, id: &str) -> Result<Option<Value>> {
        self.transaction(|tx| {
            let message = tx
                .query_row(
                    "SELECT sender, message_id, metadata, created_at, expires_at FROM messages
                     WHERE id = ?1 AND app = ?2",
                    [id, app],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    },
                )
                .optional()?;
            let Some((sender, message_id, metadata, created_at, expires_at)) = message else {
                return Ok(None);
            };
            let recipients = tx
                .prepare(
                    "SELECT address, status, attempts, next_attempt_at, last_code, last_enhanced_code, last_text,
                         updated_at
                     FROM recipients WHERE message = ?1 ORDER BY id",
                )?
                .query_map([id], |row| {
                    let status: String = row.get(1)?;
                    let next = (status == "queued")
                        .then(|| row.get(3).map(timestamp))
                        .transpose()?;
                    Ok(json!({
                        "email": row.get::<_, String>(0)?,
                        "status": status,
                        "attempts": row.get::<_, u32>(2)?,
                        "next_attempt_at": next,
                        "response": response(row.get(4)?, row.get(5)?, row.get(6)?),
                        "updated_at": timestamp(row.get(7)?),
                    }))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Some(json!({
                "id": id,
                "message_id": message_id,
                "from": sender,
                "metadata": serde_json::from_str::<Value>(&metadata)?,
                "created_at": timestamp(created_at),
                "expires_at": timestamp(expires_at),
                "recipients": recipients,
            })))
        })
    }

    /// Takes the next due recipient of a message from one of these domains.
    pub fn claim_message(&self, domains: &[String]) -> Result<Claim<Job>> {
        let domains = serde_json::to_string(domains)?;
        self.transaction(|tx| {
            if paused(tx)? {
                return Ok(Claim::Idle(None));
            }
            let now = now();
            // The app that was served longest ago comes first.
            let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
            let mut apps = apps_with_mail(tx)?;
            apps.sort_by_key(|app| turns.last.get(app).copied().unwrap_or_default());
            let mut earliest: Option<i64> = None;
            let mut found = None;
            for app in apps {
                match next_job(tx, &app, &domains, now)? {
                    None => {}
                    Some((due, _)) if due > now => {
                        earliest = Some(earliest.map_or(due, |other| other.min(due)));
                    }
                    Some((_, job)) => {
                        turns.count += 1;
                        let count = turns.count;
                        turns.last.insert(app, count);
                        found = Some(job);
                        break;
                    }
                }
            }
            let Some(mut job) = found else {
                return Ok(Claim::Idle(earliest.map(|due| wait(due - now))));
            };
            job.raw = tx.query_row(
                "SELECT raw FROM messages WHERE id = ?1",
                [&job.message],
                |row| row.get(0),
            )?;
            if let Some(domain) = self.options.bounce_domains.get(domain_of(&job.sender)) {
                // The same on every attempt: greylisting servers remember the return address.
                let mac = self.bounce_mac(job.recipient, &job.message);
                job.sender = format!("b-{:x}-{mac}@{domain}", job.recipient);
            }
            tx.execute(
                "UPDATE recipients SET status = 'sending', attempts = ?2, updated_at = ?3 WHERE id = ?1",
                params![job.recipient, job.attempts, now],
            )?;
            Ok(Claim::Work(job))
        })
    }

    /// Records the result of an attempt.
    pub fn finish_message(&self, recipient: i64, outcome: &Outcome) -> Result<()> {
        self.transaction(|tx| {
            let now = now();
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM recipients WHERE id = ?1",
                    [recipient],
                    |row| row.get(0),
                )
                .optional()?;
            // A bounce can come in before the relay's answer has been noted. It is the later news.
            if status.as_deref() != Some("sending") {
                return Ok(());
            }
            match outcome {
                Outcome::Relayed(reply) => {
                    self.end(tx, recipient, "relayed", Some(reply))?;
                }
                Outcome::Failed(reply) => {
                    self.suppress(tx, recipient, reply)?;
                    self.end(tx, recipient, "failed", Some(reply))?;
                }
                Outcome::Retry(reply, delay) => {
                    let first: bool = tx.query_row(
                        "SELECT deferred = 0 FROM recipients WHERE id = ?1",
                        [recipient],
                        |row| row.get(0),
                    )?;
                    tx.execute(
                        "UPDATE recipients SET status = 'queued', deferred = 1, next_attempt_at = ?2,
                             last_code = ?3, last_enhanced_code = ?4, last_text = ?5, updated_at = ?6
                         WHERE id = ?1",
                        params![recipient, now + millis(*delay), reply.code, reply.enhanced_code, reply.text, now],
                    )?;
                    if first {
                        self.add_event(tx, recipient, "deferred", None)?;
                    }
                }
            }
            Ok(())
        })?;
        self.changes.send_replace(());
        Ok(())
    }

    /// Ends the work on a recipient, and deletes the content once nobody is left to send it to.
    fn finish(
        &self,
        tx: &Transaction,
        recipient: i64,
        status: &str,
        reply: Option<&Reply>,
    ) -> Result<()> {
        let now = now();
        tx.execute(
            "UPDATE recipients SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![recipient, status, now],
        )?;
        if let Some(reply) = reply {
            tx.execute(
                "UPDATE recipients SET last_code = ?2, last_enhanced_code = ?3, last_text = ?4 WHERE id = ?1",
                params![recipient, reply.code, reply.enhanced_code, reply.text],
            )?;
        }
        tx.execute(
            "UPDATE messages SET raw = NULL, finished_at = ?2
             WHERE id = (SELECT message FROM recipients WHERE id = ?1)
                 AND NOT EXISTS (SELECT 1 FROM recipients r
                     WHERE r.message = messages.id AND r.status IN ('queued', 'sending'))",
            params![recipient, now],
        )?;
        Ok(())
    }

    /// Ends the work on a recipient, and reports it.
    fn end(
        &self,
        tx: &Transaction,
        recipient: i64,
        status: &str,
        reply: Option<&Reply>,
    ) -> Result<()> {
        self.finish(tx, recipient, status, reply)?;
        self.add_event(tx, recipient, status, None)
    }

    /// Stops further mail to an address that does not exist. Other refusals are about the message
    /// or the sender, and say nothing about the next message.
    fn suppress(&self, tx: &Transaction, recipient: i64, reply: &Reply) -> Result<()> {
        let gone = ["5.1.1", "5.1.2", "5.1.3", "5.1.6", "5.1.10", "5.2.1"];
        if !reply
            .enhanced_code
            .as_deref()
            .is_some_and(|code| gone.contains(&code))
        {
            return Ok(());
        }
        tx.execute(
            "INSERT OR IGNORE INTO suppressions (app, address, reason, created_at)
             SELECT m.app, lower(r.address), ?2, ?3
             FROM recipients r JOIN messages m ON m.id = r.message WHERE r.id = ?1",
            params![
                recipient,
                format!(
                    "{} {}",
                    reply.enhanced_code.as_deref().unwrap_or_default(),
                    reply.text
                ),
                now()
            ],
        )?;
        Ok(())
    }

    fn bounce_mac(&self, recipient: i64, message: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.bounce_key)
            .expect("HMAC takes keys of any length");
        // The message's ID too: the database may use a recipient's number again.
        mac.update(format!("{recipient}:{message}").as_bytes());
        hex(&mac.finalize().into_bytes()[..10])
    }

    /// The recipient that a return address of ours was made for.
    pub fn bounce_recipient(&self, local: &str) -> Result<Option<i64>> {
        let local = local.to_ascii_lowercase();
        let Some((id, mac)) = local
            .strip_prefix("b-")
            .and_then(|rest| rest.split_once('-'))
        else {
            return Ok(None);
        };
        let Ok(id) = i64::from_str_radix(id, 16) else {
            return Ok(None);
        };
        let message: Option<String> = self.transaction(|tx| {
            Ok(tx
                .query_row(
                    "SELECT message FROM recipients WHERE id = ?1",
                    [id],
                    |row| row.get(0),
                )
                .optional()?)
        })?;
        Ok(message.and_then(|message| (self.bounce_mac(id, &message) == mac).then_some(id)))
    }

    /// Records a bounce. Only the first one counts.
    pub fn bounced(&self, recipient: i64, bounce: &Bounce) -> Result<()> {
        self.transaction(|tx| {
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM recipients WHERE id = ?1",
                    [recipient],
                    |row| row.get(0),
                )
                .optional()?;
            // Mail that is not out, or whose fate is known, cannot bounce.
            if !matches!(status.as_deref(), Some("sending" | "relayed")) {
                return Ok(());
            }
            if bounce.kind == BounceKind::Hard {
                self.suppress(tx, recipient, &bounce.reply)?;
            }
            self.finish(tx, recipient, "bounced", Some(&bounce.reply))?;
            let kind = match bounce.kind {
                BounceKind::Hard => "hard",
                BounceKind::Soft => "soft",
                BounceKind::Unknown => "unknown",
            };
            self.add_event(
                tx,
                recipient,
                "bounced",
                Some(("bounce", json!({ "type": kind }))),
            )
        })?;
        self.changes.send_replace(());
        Ok(())
    }

    /// Stores received mail, unless it is there already, and tells the apps.
    pub fn receive(&self, mails: &[Inbound]) -> Result<()> {
        self.transaction(|tx| {
            for mail in mails {
                let id = new_id("in");
                let mut details = mail.details.clone();
                details["id"] = json!(id);
                let details = details.to_string();
                // With something for the rows themselves, so that tiny messages count as well.
                let size = mail.raw.len() + details.len() + 1024;
                let added = tx.execute(
                    "INSERT OR IGNORE INTO inbound (id, app, digest, raw, size, details, received_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        id,
                        mail.app,
                        mail.digest,
                        mail.raw,
                        size as i64,
                        details,
                        now()
                    ],
                )?;
                if added > 0 {
                    self.inbound_bytes.fetch_add(size as u64, Ordering::Relaxed);
                    self.queue_event(tx, &mail.app, "received", None, Some(&id))?;
                }
            }
            Ok(())
        })?;
        self.changes.send_replace(());
        Ok(())
    }

    /// How much space received mail takes.
    pub fn inbound_mb(&self) -> u64 {
        self.inbound_bytes.load(Ordering::Relaxed) / (1024 * 1024)
    }

    /// Received mail as JSON.
    pub fn inbound(&self, app: &str, id: &str) -> Result<Option<Value>> {
        let details: Option<String> = self.inbound_column(app, id, "details")?;
        Ok(details
            .map(|details| serde_json::from_str(&details))
            .transpose()?)
    }

    /// Received mail as it arrived, below the headers added here.
    pub fn inbound_raw(&self, app: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.inbound_column(app, id, "raw")
    }

    fn inbound_column<T: rusqlite::types::FromSql>(
        &self,
        app: &str,
        id: &str,
        column: &'static str,
    ) -> Result<Option<T>> {
        self.transaction(|tx| {
            Ok(tx
                .query_row(
                    &format!("SELECT {column} FROM inbound WHERE app = ?1 AND id = ?2"),
                    [app, id],
                    |row| row.get(0),
                )
                .optional()?)
        })
    }

    /// Addresses that get no more mail, newest first, from one app or from all of them.
    pub fn suppressions(&self, app: Option<&str>) -> Result<Vec<Value>> {
        self.transaction(|tx| {
            let rows = tx
                .prepare(
                    "SELECT app, address, reason, created_at FROM suppressions
                     WHERE ?1 IS NULL OR app = ?1 ORDER BY created_at DESC, address LIMIT 10000",
                )?
                .query_map([app], |row| {
                    Ok(json!({
                        "app": row.get::<_, String>(0)?,
                        "email": row.get::<_, String>(1)?,
                        "reason": row.get::<_, String>(2)?,
                        "created_at": timestamp(row.get(3)?),
                    }))
                })?
                .collect::<Result<_, _>>()?;
            Ok(rows)
        })
    }

    /// Allows mail to an address again. Returns whether it was suppressed.
    pub fn unsuppress(&self, app: &str, address: &str) -> Result<bool> {
        self.transaction(|tx| {
            Ok(tx.execute(
                "DELETE FROM suppressions WHERE app = ?1 AND address = ?2",
                [app, &address.to_ascii_lowercase()],
            )? > 0)
        })
    }

    fn add_event(
        &self,
        tx: &Transaction,
        recipient: i64,
        kind: &str,
        extra: Option<(&str, Value)>,
    ) -> Result<()> {
        let (app, mut data) = tx.query_row(
            "SELECT m.app, m.id, m.message_id, m.metadata, r.address, r.attempts, r.last_code,
                 r.last_enhanced_code, r.last_text
             FROM recipients r JOIN messages m ON m.id = r.message WHERE r.id = ?1",
            [recipient],
            |row| {
                let metadata: String = row.get(3)?;
                Ok((
                    row.get::<_, String>(0)?,
                    json!({
                        "id": row.get::<_, String>(1)?,
                        "message_id": row.get::<_, String>(2)?,
                        "metadata": serde_json::from_str::<Value>(&metadata).unwrap_or_default(),
                        "recipient": row.get::<_, String>(4)?,
                        "attempts": row.get::<_, u32>(5)?,
                        "response": response(row.get(6)?, row.get(7)?, row.get(8)?),
                    }),
                ))
            },
        )?;
        if let Some((name, value)) = extra {
            data[name] = value;
        }
        self.queue_event(tx, &app, kind, Some(data), None)
    }

    /// Without data, it is added from the received mail when the event is sent.
    fn queue_event(
        &self,
        tx: &Transaction,
        app: &str,
        kind: &str,
        data: Option<Value>,
        inbound: Option<&str>,
    ) -> Result<()> {
        if !self.options.webhook_apps.contains(app) {
            return Ok(());
        }
        let id = new_id("evt");
        let now = now();
        let mut body = json!({
            "id": id,
            "type": format!("message.{kind}"),
            "occurred_at": timestamp(now),
        });
        if let Some(data) = data {
            body["data"] = data;
        }
        tx.execute(
            "INSERT INTO events (id, app, body, status, next_attempt_at, created_at, inbound, lane)
             VALUES (?1, ?2, ?3, 'pending', ?4, ?4, ?5, ?5 IS NOT NULL)",
            params![id, app, body.to_string(), now, inbound],
        )?;
        Ok(())
    }

    pub fn claim_event(&self, app: &str) -> Result<Claim<Event>> {
        self.transaction(|tx| {
            // They may report on mail that was finished after the backup was made.
            if pause_reason(tx)?.as_deref() == Some(RESTORED) {
                return Ok(Claim::Idle(None));
            }
            let now = now();
            let mut earliest: Option<i64> = None;
            for lane in 0..=1 {
                let next = tx
                    .query_row(
                        "SELECT e.next_attempt_at, e.id, e.body, e.attempts + 1, e.created_at, i.details
                         FROM events e LEFT JOIN inbound i ON i.id = e.inbound
                         WHERE e.app = ?1 AND e.lane = ?2 AND e.status = 'pending'
                         ORDER BY e.next_attempt_at, e.id LIMIT 1",
                        params![app, lane],
                        |row| {
                            let body: String = row.get(2)?;
                            let details: Option<String> = row.get(5)?;
                            Ok((
                                row.get::<_, i64>(0)?,
                                Event {
                                    id: row.get(1)?,
                                    body: match details {
                                        None => body,
                                        Some(details) => with_data(&body, &details),
                                    },
                                    attempts: row.get(3)?,
                                    created_at: row.get(4)?,
                                },
                            ))
                        },
                    )
                    .optional()?;
                match next {
                    None => {}
                    Some((due, _)) if due > now => {
                        earliest = Some(earliest.map_or(due, |other| other.min(due)));
                    }
                    Some((_, event)) => {
                        tx.execute(
                            "UPDATE events SET status = 'sending', attempts = ?2 WHERE id = ?1",
                            params![event.id, event.attempts],
                        )?;
                        return Ok(Claim::Work(event));
                    }
                }
            }
            Ok(Claim::Idle(earliest.map(|due| wait(due - now))))
        })
    }

    /// Records a webhook attempt: delivered, to be retried after a delay, or given up on.
    pub fn finish_event(&self, id: &str, status: &str, delay: Duration) -> Result<()> {
        self.transaction(|tx| {
            tx.execute(
                "UPDATE events SET status = ?2, next_attempt_at = ?3 WHERE id = ?1",
                params![id, status, now() + millis(delay)],
            )?;
            Ok(())
        })
    }

    /// Gives up on mail that has waited too long. Returns how many recipients that affected.
    pub fn expire(&self) -> Result<usize> {
        let expired = self.transaction(|tx| {
            // A restored queue can list mail that was sent long ago.
            if paused(tx)? {
                return Ok(0);
            }
            let recipients = tx
                .prepare(
                    "SELECT r.id FROM recipients r JOIN messages m ON m.id = r.message
                     WHERE r.status = 'queued' AND m.expires_at <= ?1",
                )?
                .query_map([now()], |row| row.get(0))?
                .collect::<Result<Vec<i64>, _>>()?;
            for recipient in &recipients {
                self.end(tx, *recipient, "expired", None)?;
            }
            Ok(recipients.len())
        })?;
        if expired > 0 {
            self.changes.send_replace(());
        }
        Ok(expired)
    }

    /// Deletes history older than this.
    pub fn prune(&self, retention: Duration, keep_inbound: Duration) -> Result<()> {
        let limit = now() - millis(retention);
        let inbound_limit = now() - millis(keep_inbound);
        self.transaction(|tx| {
            tx.execute("DELETE FROM messages WHERE finished_at < ?1", [limit])?;
            tx.execute("DELETE FROM events WHERE created_at < ?1", [limit])?;
            // Takes the events about it along.
            tx.execute(
                "DELETE FROM inbound WHERE received_at < ?1",
                [inbound_limit],
            )?;
            self.inbound_bytes
                .store(inbound_bytes(tx)?, Ordering::Relaxed);
            Ok(())
        })
    }

    /// Deletes the oldest received mail once it takes more than a limit, so that a flood cannot stop
    /// new mail for days. Mail that an app has not been told about stays. Returns how many.
    pub fn make_room(&self, max_bytes: u64) -> Result<usize> {
        if self.inbound_bytes.load(Ordering::Relaxed) < max_bytes {
            return Ok(0);
        }
        self.transaction(|tx| {
            // A bit more than needed, or it would be full again right away.
            let mut excess = inbound_bytes(tx)?.saturating_sub(max_bytes / 10 * 9) as i64;
            let mut oldest = tx.prepare(
                "SELECT id, size FROM inbound i WHERE NOT EXISTS (
                     SELECT 1 FROM events WHERE inbound = i.id AND status IN ('pending', 'sending')
                 ) ORDER BY received_at, id",
            )?;
            let mut rows = oldest.query([])?;
            let mut ids: Vec<String> = Vec::new();
            while excess > 0
                && let Some(row) = rows.next()?
            {
                ids.push(row.get(0)?);
                excess -= row.get::<_, i64>(1)?;
            }
            for id in &ids {
                tx.execute("DELETE FROM inbound WHERE id = ?1", [id])?;
            }
            self.inbound_bytes
                .store(inbound_bytes(tx)?, Ordering::Relaxed);
            Ok(ids.len())
        })
    }

    /// Empties the write-ahead log, which still holds content that has been deleted.
    pub fn clean_log(&self) -> Result<()> {
        let log = self.dir.join(format!("{DATABASE}-wal"));
        if std::fs::metadata(log).is_ok_and(|log| log.len() > 0) {
            let connection = self
                .connection
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // If a command is reading right now, the next round does it. Everything else waits for
            // this connection, so do not wait for the command here.
            connection.busy_timeout(Duration::ZERO)?;
            let cleaned = connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
            connection.busy_timeout(BUSY_TIMEOUT)?;
            match cleaned {
                Err(err) if err.sqlite_error_code() == Some(ErrorCode::DatabaseBusy) => {}
                result => result?,
            }
        }
        Ok(())
    }

    pub fn paused(&self) -> Result<bool> {
        self.transaction(|tx| Ok(paused(tx)?))
    }

    pub fn set_paused(&self, paused: bool) -> Result<()> {
        self.transaction(|tx| {
            // A restored queue stays marked as one until it is resumed.
            if !paused || pause_reason(tx)?.is_none() {
                set_paused(tx, paused.then_some("yes"))?;
            }
            Ok(())
        })
    }

    pub fn status(&self) -> Result<Value> {
        self.transaction(|tx| {
            let counts = |table: &str| -> Result<Value> {
                let rows = tx
                    .prepare(&format!(
                        "SELECT status, count(*) FROM {table} GROUP BY status ORDER BY status"
                    ))?
                    .query_map([], |row| Ok((row.get(0)?, row.get::<_, i64>(1)?.into())))?
                    .collect::<Result<serde_json::Map<String, Value>, _>>()?;
                Ok(rows.into())
            };
            let oldest: Option<i64> = tx.query_row(
                "SELECT min(m.created_at) FROM recipients r JOIN messages m ON m.id = r.message
                 WHERE r.status = 'queued'",
                [],
                |row| row.get(0),
            )?;
            Ok(json!({
                "paused": paused(tx)?,
                "recipients": counts("recipients")?,
                "events": counts("events")?,
                "oldest_queued": oldest.map(timestamp),
            }))
        })
    }

    /// Unfinished recipients, oldest first, one line each.
    pub fn queued(&self) -> Result<Vec<String>> {
        self.transaction(|tx| {
            let rows = tx
                .prepare(
                    "SELECT m.id, m.app, m.sender, r.address, r.status, r.attempts, m.created_at, r.last_text
                     FROM recipients r JOIN messages m ON m.id = r.message
                     WHERE r.status IN ('queued', 'sending') ORDER BY m.created_at, r.id",
                )?
                .query_map([], |row| {
                    Ok(format!(
                        "{}  {}  {}  {} -> {}  {}  attempts={}  {}",
                        row.get::<_, String>(0)?,
                        timestamp(row.get(6)?),
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, u32>(5)?,
                        row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    ))
                })?
                .collect::<Result<_, _>>()?;
            Ok(rows)
        })
    }

    /// Cancels the queued recipients of a message, without a webhook event.
    pub fn cancel(&self, message: &str) -> Result<usize> {
        self.transaction(|tx| {
            let recipients = tx
                .prepare("SELECT id FROM recipients WHERE message = ?1 AND status = 'queued'")?
                .query_map([message], |row| row.get(0))?
                .collect::<Result<Vec<i64>, _>>()?;
            for recipient in &recipients {
                self.end(tx, *recipient, "cancelled", None)?;
            }
            Ok(recipients.len())
        })
    }

    /// Sends events again: one by its ID, or every one that was given up on.
    pub fn replay_events(&self, id: Option<&str>) -> Result<usize> {
        self.transaction(|tx| {
            // A fresh creation time gives the event a full new round of retries.
            Ok(tx.execute(
                "UPDATE events SET status = 'pending', attempts = 0, next_attempt_at = ?1, created_at = ?1
                 WHERE CASE WHEN ?2 IS NULL THEN status = 'dead'
                       ELSE id = ?2 AND status IN ('dead', 'delivered') END",
                params![now(), id],
            )?)
        })
    }

    /// Writes a consistent copy of the queue, also while the server runs.
    pub fn backup(&self, target: &Path) -> Result<()> {
        // Also if it is a link that leads nowhere.
        ensure!(
            target.symlink_metadata().is_err(),
            "{} already exists",
            target.display()
        );
        let target = target.to_str().context("the path is not valid text")?;
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .execute("VACUUM INTO ?1", [target])?;
        Ok(())
    }
}

/// Puts a backup in place, paused: it may list mail as queued that was sent after it was made.
pub fn restore(dir: &Path, backup: &Path) -> Result<()> {
    let _lock = lock(dir)?;
    let database = dir.join(DATABASE);
    ensure!(
        !database.exists(),
        "{} exists; move it (and its -wal and -shm files) away first",
        database.display()
    );
    for suffix in ["-wal", "-shm"] {
        let leftover = dir.join(format!("{DATABASE}{suffix}"));
        ensure!(
            !leftover.exists(),
            "{} belongs to another database; move it away first",
            leftover.display()
        );
    }
    let partial = dir.join("restore.partial");
    // Left by a restore that failed.
    if partial.exists() {
        std::fs::remove_file(&partial)?;
    }
    let mut source =
        File::open(backup).with_context(|| format!("cannot read {}", backup.display()))?;
    let mut copy = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)?;
    std::io::copy(&mut source, &mut copy).context("cannot copy the backup")?;
    drop(copy);
    let connection = connect(&partial, false)?;
    let check: String = connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    ensure!(check == "ok", "the backup is damaged: {check}");
    connection
        .execute_batch("PRAGMA journal_mode = DELETE")
        .context("cannot prepare the backup")?;
    set_paused(&connection, Some(RESTORED)).context("this is not a mailerr backup")?;
    connection.close().map_err(|(_, err)| err)?;
    File::open(&partial)?.sync_all()?;
    std::fs::rename(&partial, &database)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn lock(dir: &Path) -> Result<File> {
    let path = dir.join("lock");
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("cannot write to {}", dir.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            Err(anyhow!("mailerr is already running in {}", dir.display()))
        }
        Err(TryLockError::Error(err)) => Err(err).context("cannot lock the data directory"),
    }
}

fn connect(path: &Path, create: bool) -> Result<Connection> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    flags.set(OpenFlags::SQLITE_OPEN_CREATE, create);
    let connection = Connection::open_with_flags(path, flags)
        .with_context(|| format!("cannot open {}", path.display()))?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    // macOS needs this for a real flush. It does nothing elsewhere.
    connection.pragma_update(None, "fullfsync", true)?;
    connection.pragma_update(None, "foreign_keys", true)?;
    // Overwrites deleted content instead of leaving it in free pages.
    connection.pragma_update(None, "secure_delete", true)?;
    Ok(connection)
}

fn migrate(connection: &mut Connection) -> Result<()> {
    let tx = connection.transaction()?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    ensure!(
        version <= SCHEMA_VERSION,
        "the queue has format {version}, made by a newer version of mailerr"
    );
    for migration in MIGRATIONS.iter().skip(version as usize) {
        tx.execute_batch(migration)?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    let mut key = [0; 32];
    getrandom::fill(&mut key).map_err(|err| anyhow!("no random numbers: {err}"))?;
    tx.execute(
        "INSERT OR IGNORE INTO settings VALUES ('bounce_key', ?1)",
        [hex(&key)],
    )?;
    tx.commit()?;
    Ok(())
}

fn paused(connection: &Connection) -> rusqlite::Result<bool> {
    Ok(pause_reason(connection)?.is_some())
}

fn pause_reason(connection: &Connection) -> rusqlite::Result<Option<String>> {
    connection
        .query_row(
            "SELECT value FROM settings WHERE name = 'paused'",
            [],
            |row| row.get(0),
        )
        .optional()
}

fn set_paused(connection: &Connection, reason: Option<&str>) -> rusqlite::Result<usize> {
    match reason {
        Some(reason) => connection.execute(
            "INSERT OR REPLACE INTO settings VALUES ('paused', ?1)",
            [reason],
        ),
        None => connection.execute("DELETE FROM settings WHERE name = 'paused'", []),
    }
}

/// Goes from one app to the next in the index, however much mail each has.
fn apps_with_mail(connection: &Connection) -> rusqlite::Result<Vec<String>> {
    connection
        .prepare_cached(
            "WITH RECURSIVE apps (app) AS (
                 SELECT min(app) FROM recipients WHERE status = 'queued'
                 UNION ALL
                 SELECT (SELECT min(app) FROM recipients WHERE status = 'queued' AND app > apps.app)
                 FROM apps WHERE app IS NOT NULL
             ) SELECT app FROM apps WHERE app IS NOT NULL",
        )?
        .query_map([], |row| row.get(0))?
        .collect()
}

/// An app's next recipient whose sender is in one of the domains (a JSON list), and when it is due.
fn next_job(
    connection: &Connection,
    app: &str,
    domains: &str,
    now: i64,
) -> rusqlite::Result<Option<(i64, Job)>> {
    connection
        .prepare_cached(
            "SELECT r.id, r.next_attempt_at, m.id, m.sender, r.address, r.attempts + 1
             FROM recipients r JOIN messages m ON m.id = r.message
             WHERE r.app = ?1 AND r.status = 'queued' AND m.expires_at > ?2
                 AND m.sender_domain IN (SELECT value FROM json_each(?3))
             ORDER BY r.next_attempt_at, r.id LIMIT 1",
        )?
        .query_row(params![app, now, domains], |row| {
            Ok((
                row.get(1)?,
                Job {
                    recipient: row.get(0)?,
                    message: row.get(2)?,
                    sender: row.get(3)?,
                    address: row.get(4)?,
                    raw: Vec::new(),
                    attempts: row.get(5)?,
                },
            ))
        })
        .optional()
}

fn inbound_bytes(connection: &Connection) -> rusqlite::Result<u64> {
    let bytes: i64 =
        connection.query_row("SELECT coalesce(sum(size), 0) FROM inbound", [], |row| {
            row.get(0)
        })?;
    Ok(bytes as u64)
}

/// Adds the data, which is JSON already, to an event without any.
fn with_data(event: &str, data: &str) -> String {
    let event = event.strip_suffix('}').unwrap_or(event);
    format!("{event},\"data\":{data}}}")
}

fn response(
    code: Option<u16>,
    enhanced_code: Option<String>,
    text: Option<String>,
) -> Option<Value> {
    text.map(|text| json!({ "code": code, "enhanced_code": enhanced_code, "text": text }))
}

fn domain_of(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, domain)| domain)
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", Ulid::generate().to_string().to_lowercase())
}

/// Milliseconds since 1970.
pub fn now() -> i64 {
    millis(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

fn millis(duration: Duration) -> i64 {
    duration.as_millis().try_into().unwrap_or(i64::MAX / 4)
}

fn wait(millis: i64) -> Duration {
    Duration::from_millis(millis.try_into().unwrap_or_default())
}

pub fn timestamp(millis: i64) -> String {
    mail_parser::DateTime::from_timestamp(millis / 1000).to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const DAY: Duration = Duration::from_secs(86400);

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Dir {
            let dir = std::env::temp_dir().join(new_id("mailerr-test"));
            std::fs::create_dir(&dir).unwrap();
            Dir(dir)
        }

        fn open(&self) -> Store {
            let options = Options {
                webhook_apps: HashSet::from(["shop".to_owned()]),
                bounce_domains: HashMap::from([(
                    "example.test".to_owned(),
                    "bounces.example.test".to_owned(),
                )]),
                ..Options::default()
            };
            Store::open(&self.0, options).unwrap()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn draft(recipients: &[&str]) -> Draft {
        Draft {
            sender: "a@example.test".into(),
            recipients: recipients.iter().map(|r| r.to_string()).collect(),
            message_id: "<1@example.test>".into(),
            metadata: BTreeMap::new(),
            raw: b"content".to_vec(),
            fingerprint: recipients.join(","),
        }
    }

    fn claim(store: &Store) -> Option<Job> {
        match store.claim_message(&["example.test".into()]).unwrap() {
            Claim::Work(job) => Some(job),
            Claim::Idle(_) => None,
        }
    }

    fn events(store: &Store) -> Vec<String> {
        let mut kinds = Vec::new();
        while let Claim::Work(event) = store.claim_event("shop").unwrap() {
            let body: Value = serde_json::from_str(&event.body).unwrap();
            kinds.push(body["type"].as_str().unwrap().to_owned());
        }
        kinds
    }

    fn content_kept(store: &Store) -> bool {
        store
            .transaction(|tx| {
                Ok(tx.query_row("SELECT raw IS NOT NULL FROM messages", [], |r| r.get(0))?)
            })
            .unwrap()
    }

    fn reply(code: u16) -> Reply {
        Reply {
            code: Some(code),
            enhanced_code: None,
            text: "text".into(),
        }
    }

    #[test]
    fn interrupted_work_resumes() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit("shop", None, &draft(&["b@example.test"]), DAY)
            .unwrap();
        let first = claim(&store).unwrap();
        assert!(claim(&store).is_none(), "one claim at a time");
        drop(store);

        let store = dir.open();
        let again = claim(&store).unwrap();
        assert_eq!((again.recipient, again.raw), (first.recipient, first.raw));
        assert_eq!(again.attempts, 2);
        store
            .finish_message(again.recipient, &Outcome::Relayed(reply(250)))
            .unwrap();
        let Claim::Work(event) = store.claim_event("shop").unwrap() else {
            panic!()
        };
        drop(store);

        let store = dir.open();
        assert!(claim(&store).is_none());
        let Claim::Work(resumed) = store.claim_event("shop").unwrap() else {
            panic!()
        };
        assert_eq!((resumed.id, resumed.body), (event.id, event.body));
    }

    #[test]
    fn only_one_server_at_a_time() {
        let dir = Dir::new();
        let _store = dir.open();
        assert!(Store::open(&dir.0, Options::default()).is_err());
        assert!(Store::open_existing(&dir.0).is_ok());
    }

    #[test]
    fn idempotency() {
        let dir = Dir::new();
        let store = dir.open();
        let submit = |app, to| store.submit(app, Some("key"), &draft(&[to]), DAY).unwrap();
        let Submission::Accepted(id) = submit("shop", "b@example.test") else {
            panic!()
        };
        let Submission::Repeated(same) = submit("shop", "b@example.test") else {
            panic!()
        };
        assert_eq!(id, same);
        assert!(matches!(
            submit("shop", "c@example.test"),
            Submission::Conflict
        ));
        assert!(matches!(
            submit("other", "b@example.test"),
            Submission::Accepted(_)
        ));
    }

    #[test]
    fn content_is_deleted_after_the_last_recipient() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit(
                "shop",
                None,
                &draft(&["b@example.test", "c@example.test"]),
                DAY,
            )
            .unwrap();
        let (one, two) = (claim(&store).unwrap(), claim(&store).unwrap());
        store
            .finish_message(one.recipient, &Outcome::Failed(reply(550)))
            .unwrap();
        assert!(content_kept(&store));
        store
            .finish_message(two.recipient, &Outcome::Relayed(reply(250)))
            .unwrap();
        assert!(!content_kept(&store));
        assert_eq!(events(&store), ["message.failed", "message.relayed"]);
    }

    #[test]
    fn retries_report_once_and_then_expire() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit(
                "shop",
                None,
                &draft(&["b@example.test"]),
                Duration::from_millis(300),
            )
            .unwrap();
        for _ in 0..2 {
            let job = claim(&store).unwrap();
            store
                .finish_message(job.recipient, &Outcome::Retry(reply(451), Duration::ZERO))
                .unwrap();
        }
        assert_eq!(store.expire().unwrap(), 0);
        std::thread::sleep(Duration::from_millis(310));
        assert!(claim(&store).is_none(), "expired mail is never sent");
        assert_eq!(store.expire().unwrap(), 1);
        assert_eq!(events(&store), ["message.deferred", "message.expired"]);
        assert!(!content_kept(&store));
    }

    #[test]
    fn pause_holds_mail() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit("shop", None, &draft(&["b@example.test"]), DAY)
            .unwrap();
        store.set_paused(true).unwrap();
        assert!(claim(&store).is_none());
        store.set_paused(false).unwrap();
        assert!(claim(&store).is_some());
    }

    #[test]
    fn restored_backups_start_paused() {
        let (dir, other) = (Dir::new(), Dir::new());
        let store = dir.open();
        store
            .submit("shop", None, &draft(&["b@example.test"]), DAY)
            .unwrap();
        let copy = other.0.join("copy");
        store.backup(&copy).unwrap();
        assert!(
            restore(&dir.0, &copy).is_err(),
            "never over a running server"
        );

        restore(&other.0, &copy).unwrap();
        assert!(
            restore(&other.0, &copy).is_err(),
            "never over an existing queue"
        );
        let restored = other.open();
        assert!(claim(&restored).is_none());
        assert_eq!(restored.queued().unwrap().len(), 1);
        restored.set_paused(false).unwrap();
        assert!(claim(&restored).is_some());
    }

    #[test]
    fn a_damaged_queue_is_not_replaced() {
        let dir = Dir::new();
        drop(dir.open());
        std::fs::write(
            dir.0.join(DATABASE),
            b"not a database, but long enough to be read",
        )
        .unwrap();
        assert!(Store::open(&dir.0, Options::default()).is_err());
    }

    #[test]
    fn pruning_keeps_unfinished_mail() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit("shop", Some("1"), &draft(&["b@example.test"]), DAY)
            .unwrap();
        let job = claim(&store).unwrap();
        store
            .finish_message(job.recipient, &Outcome::Relayed(reply(250)))
            .unwrap();
        store
            .submit("shop", Some("2"), &draft(&["c@example.test"]), DAY)
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
        store.prune(Duration::ZERO, DAY).unwrap();
        assert!(store.message("shop", &job.message).unwrap().is_none());
        assert_eq!(store.queued().unwrap().len(), 1);
    }

    #[test]
    fn events_can_be_replayed() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit("shop", None, &draft(&["b@example.test"]), DAY)
            .unwrap();
        let job = claim(&store).unwrap();
        store
            .finish_message(job.recipient, &Outcome::Relayed(reply(250)))
            .unwrap();
        let Claim::Work(event) = store.claim_event("shop").unwrap() else {
            panic!()
        };
        store
            .finish_event(&event.id, "dead", Duration::ZERO)
            .unwrap();
        assert!(events(&store).is_empty());
        assert_eq!(store.replay_events(None).unwrap(), 1);
        assert_eq!(events(&store), ["message.relayed"]);
    }

    fn relayed(store: &Store, to: &str) -> (Job, i64) {
        store.submit("shop", None, &draft(&[to]), DAY).unwrap();
        let job = claim(store).unwrap();
        store
            .finish_message(job.recipient, &Outcome::Relayed(reply(250)))
            .unwrap();
        let recipient = job.recipient;
        (job, recipient)
    }

    fn bounce(kind: BounceKind, enhanced_code: &str) -> Bounce {
        let enhanced_code = Some(enhanced_code.to_owned());
        Bounce {
            kind,
            reply: Reply {
                enhanced_code,
                ..reply(550)
            },
        }
    }

    fn local(address: &str) -> &str {
        address.split_once('@').unwrap().0
    }

    #[test]
    fn return_addresses_identify_the_recipient() {
        let dir = Dir::new();
        let store = dir.open();
        let (job, recipient) = relayed(&store, "b@example.test");
        assert!(
            job.sender.ends_with("@bounces.example.test"),
            "{}",
            job.sender
        );
        let token = local(&job.sender).to_owned();
        assert!(token.len() <= 64);
        let find = |local: &str| store.bounce_recipient(local).unwrap();
        assert_eq!(find(&token), Some(recipient));
        assert_eq!(find(&token.to_uppercase()), Some(recipient));
        let forged = token.replacen("b-1-", "b-2-", 1);
        assert_eq!(find(&forged), None);
        for bad in ["", "b-", "b-1", "b-1-", "b-zz-00", "x-1-00", "b--1-00"] {
            assert_eq!(find(bad), None, "{bad}");
        }

        // SQLite gives the next row the same number once the table is empty.
        std::thread::sleep(Duration::from_millis(5));
        store.prune(Duration::ZERO, DAY).unwrap();
        let (_, reused) = relayed(&store, "c@example.test");
        assert_eq!(reused, recipient);
        assert_eq!(
            find(&token),
            None,
            "an old address must not hit a new recipient"
        );
    }

    #[test]
    fn return_addresses_stay_the_same_between_attempts() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit("shop", None, &draft(&["b@example.test"]), DAY)
            .unwrap();
        let first = claim(&store).unwrap();
        store
            .finish_message(first.recipient, &Outcome::Retry(reply(451), Duration::ZERO))
            .unwrap();
        drop(store);
        assert_eq!(claim(&dir.open()).unwrap().sender, first.sender);
    }

    #[test]
    fn bounces_count_once_and_suppress() {
        let dir = Dir::new();
        let store = dir.open();
        let (_, recipient) = relayed(&store, "Gone@example.test");
        for _ in 0..2 {
            store
                .bounced(recipient, &bounce(BounceKind::Hard, "5.1.1"))
                .unwrap();
        }
        assert_eq!(events(&store), ["message.relayed", "message.bounced"]);

        store
            .submit("shop", None, &draft(&["gone@example.test"]), DAY)
            .unwrap();
        assert!(claim(&store).is_none());
        assert_eq!(events(&store), ["message.suppressed"]);
        store
            .submit("other", None, &draft(&["gone@example.test"]), DAY)
            .unwrap();
        assert!(claim(&store).is_some(), "each app has its own list");

        assert_eq!(store.suppressions(Some("shop")).unwrap().len(), 1);
        assert!(store.unsuppress("shop", "GONE@example.test").unwrap());
        assert!(!store.unsuppress("shop", "gone@example.test").unwrap());
        store
            .submit("shop", None, &draft(&["gone@example.test"]), DAY)
            .unwrap();
        assert!(claim(&store).is_some());
    }

    #[test]
    fn suppressed_recipients_do_not_affect_the_others() {
        let dir = Dir::new();
        let store = dir.open();
        let (_, recipient) = relayed(&store, "gone@example.test");
        store
            .bounced(recipient, &bounce(BounceKind::Hard, "5.1.1"))
            .unwrap();
        for recipients in [
            ["gone@example.test", "b@example.test"],
            ["b@example.test", "gone@example.test"],
        ] {
            store
                .submit("shop", None, &draft(&recipients), DAY)
                .unwrap();
            let job = claim(&store).unwrap();
            assert_eq!(job.address, "b@example.test");
            assert!(!job.raw.is_empty());
            assert!(claim(&store).is_none());
        }
    }

    #[test]
    fn only_missing_mailboxes_are_suppressed() {
        let dir = Dir::new();
        let store = dir.open();
        for (kind, code) in [
            (BounceKind::Hard, "5.7.1"),
            (BounceKind::Hard, "5.0.0"),
            (BounceKind::Soft, "4.2.2"),
            (BounceKind::Unknown, "5.1.1"),
        ] {
            let (_, recipient) = relayed(&store, "b@example.test");
            store.bounced(recipient, &bounce(kind, code)).unwrap();
            assert!(store.suppressions(None).unwrap().is_empty(), "{code}");
        }
    }

    #[test]
    fn a_bounce_can_overtake_the_answer() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit("shop", None, &draft(&["b@example.test"]), DAY)
            .unwrap();
        let job = claim(&store).unwrap();
        store
            .bounced(job.recipient, &bounce(BounceKind::Hard, "5.7.1"))
            .unwrap();
        store
            .finish_message(job.recipient, &Outcome::Relayed(reply(250)))
            .unwrap();
        assert_eq!(events(&store), ["message.bounced"]);
        assert!(!content_kept(&store));
    }

    #[test]
    fn received_mail_is_stored_once() {
        let dir = Dir::new();
        let store = dir.open();
        let mail = Inbound {
            app: "shop".into(),
            digest: "1".into(),
            raw: b"content".to_vec(),
            details: json!({ "subject": "Hi" }),
        };
        store.receive(std::slice::from_ref(&mail)).unwrap();
        store.receive(&[mail]).unwrap();
        let Claim::Work(event) = store.claim_event("shop").unwrap() else {
            panic!()
        };
        assert!(matches!(store.claim_event("shop").unwrap(), Claim::Idle(_)));
        let body: Value = serde_json::from_str(&event.body).unwrap();
        let id = body["data"]["id"].as_str().unwrap();
        assert_eq!(store.inbound("shop", id).unwrap().unwrap()["subject"], "Hi");
        assert_eq!(store.inbound_raw("shop", id).unwrap().unwrap(), b"content");
        assert!(store.inbound("other", id).unwrap().is_none());

        std::thread::sleep(Duration::from_millis(5));
        store.prune(DAY, Duration::ZERO).unwrap();
        assert!(store.inbound("shop", id).unwrap().is_none());
        assert_eq!(store.replay_events(Some(&event.id)).unwrap(), 0);
    }

    #[test]
    fn a_queue_from_the_first_version_is_upgraded() {
        let dir = Dir::new();
        let old = Connection::open(dir.0.join(DATABASE)).unwrap();
        old.execute_batch(MIGRATIONS[0]).unwrap();
        old.execute_batch(
            "INSERT INTO messages VALUES ('msg_1', 'shop', NULL, 'f', 'a@example.test',
                 'example.test', '<1@example.test>', '{}', X'61', 1, 9000000000000, NULL);
             INSERT INTO recipients (message, address, status, next_attempt_at, updated_at)
                 VALUES ('msg_1', 'b@example.test', 'queued', 1, 1);
             PRAGMA user_version = 1;",
        )
        .unwrap();
        drop(old);
        assert_eq!(claim(&dir.open()).unwrap().raw, b"a");
    }

    #[test]
    fn apps_take_turns() {
        let dir = Dir::new();
        let store = dir.open();
        for _ in 0..3 {
            store
                .submit("shop", None, &draft(&["many@example.test"]), DAY)
                .unwrap();
        }
        store
            .submit("other", None, &draft(&["one@example.test"]), DAY)
            .unwrap();
        let order: Vec<String> = std::iter::from_fn(|| claim(&store))
            .map(|job| job.address)
            .collect();
        assert_eq!(order.len(), 4);
        let place = order.iter().position(|to| to == "one@example.test");
        assert!(place.unwrap() <= 1, "{order:?}");
    }

    #[test]
    fn one_app_cannot_fill_the_queue() {
        let dir = Dir::new();
        let submit = |store: &Store, app, key| {
            let draft = draft(&["b@example.test", "c@example.test"]);
            store.submit(app, key, &draft, DAY).unwrap()
        };
        let options = |max_queued, max_queued_bytes| Options {
            max_queued,
            max_queued_bytes,
            ..Options::default()
        };
        let size = draft(&[]).raw.len() as u64;
        for limits in [options(3, u64::MAX), options(u64::MAX, size * 2 - 1)] {
            let store = Store::open(&dir.0, limits).unwrap();
            assert!(matches!(
                submit(&store, "shop", Some("k")),
                Submission::Accepted(_)
            ));
            assert!(matches!(submit(&store, "shop", None), Submission::Full));
            assert!(matches!(
                submit(&store, "shop", Some("k")),
                Submission::Repeated(_)
            ));
            assert!(matches!(
                submit(&store, "other", None),
                Submission::Accepted(_)
            ));
            while let Some(job) = claim(&store) {
                store
                    .finish_message(job.recipient, &Outcome::Relayed(reply(250)))
                    .unwrap();
            }
            assert!(matches!(
                submit(&store, "shop", None),
                Submission::Accepted(_)
            ));
            store
                .transaction(|tx| Ok(tx.execute("DELETE FROM messages", [])?))
                .unwrap();
        }
    }

    #[test]
    fn reports_come_before_received_mail() {
        let dir = Dir::new();
        let store = dir.open();
        for number in 0..3 {
            let mail = Inbound {
                app: "shop".into(),
                digest: number.to_string(),
                raw: Vec::new(),
                details: json!({}),
            };
            store.receive(&[mail]).unwrap();
        }
        relayed(&store, "b@example.test");
        assert_eq!(events(&store)[0], "message.relayed");
    }

    #[test]
    fn a_pause_holds_everything_that_a_backup_may_have_wrong() {
        let dir = Dir::new();
        let store = dir.open();
        relayed(&store, "a@example.test");
        store
            .submit("shop", None, &draft(&["b@example.test"]), Duration::ZERO)
            .unwrap();
        store.set_paused(true).unwrap();
        assert_eq!(store.expire().unwrap(), 0);
        let mut backup = dir.0.join("backup");
        store.backup(&backup).unwrap();
        assert_eq!(
            events(&store),
            ["message.relayed"],
            "a pause by hand holds only mail"
        );

        let other = Dir::new();
        restore(&other.0, &backup).unwrap();
        let store = other.open();
        assert_eq!(store.expire().unwrap(), 0);
        store.set_paused(true).unwrap();
        assert!(events(&store).is_empty());
        store.set_paused(false).unwrap();
        assert_eq!(store.expire().unwrap(), 1);
        assert_eq!(events(&store), ["message.relayed", "message.expired"]);

        backup.set_file_name("link");
        std::os::unix::fs::symlink(dir.0.join("nowhere"), &backup).unwrap();
        assert!(store.backup(&backup).is_err());
    }

    #[test]
    fn deleted_content_leaves_the_log() {
        let dir = Dir::new();
        let store = dir.open();
        let mut draft = draft(&["b@example.test"]);
        draft.raw = b"a very private sentence".to_vec();
        store.submit("shop", None, &draft, DAY).unwrap();
        let job = claim(&store).unwrap();
        let on_disk = || {
            ["", "-wal"].iter().any(|suffix| {
                let content = std::fs::read(dir.0.join(format!("{DATABASE}{suffix}"))).unwrap();
                content
                    .windows(draft.raw.len())
                    .any(|part| part == draft.raw)
            })
        };
        assert!(on_disk());
        store
            .finish_message(job.recipient, &Outcome::Relayed(reply(250)))
            .unwrap();
        store.clean_log().unwrap();
        assert!(!on_disk());
    }

    #[test]
    fn old_received_mail_makes_room() {
        let dir = Dir::new();
        let store = dir.open();
        let receive = |digest: &str| {
            let mail = Inbound {
                app: "shop".into(),
                digest: digest.into(),
                raw: vec![b'a'; 100_000],
                details: json!({ "digest": digest }),
            };
            store.receive(&[mail]).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        };
        receive("1");
        receive("2");
        assert_eq!(store.make_room(150_000).unwrap(), 0, "not reported yet");
        for _ in 0..2 {
            let Claim::Work(event) = store.claim_event("shop").unwrap() else {
                panic!("no event");
            };
            store
                .finish_event(&event.id, "delivered", Duration::ZERO)
                .unwrap();
        }
        receive("3");
        assert_eq!(store.make_room(1_000_000).unwrap(), 0, "enough room");
        assert_eq!(store.make_room(250_000).unwrap(), 1);
        let kept = store.transaction(|tx| {
            Ok(
                tx.query_row("SELECT group_concat(digest) FROM inbound", [], |row| {
                    row.get::<_, String>(0)
                })?,
            )
        });
        assert_eq!(kept.unwrap(), "2,3");
    }

    #[test]
    fn cleaning_the_log_does_not_wait_for_readers() {
        let dir = Dir::new();
        let store = dir.open();
        let reader = Connection::open(dir.0.join(DATABASE)).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        reader
            .query_row("SELECT count(*) FROM messages", [], |_| Ok(()))
            .unwrap();
        relayed(&store, "a@example.test");
        let start = std::time::Instant::now();
        store.clean_log().unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        let log = dir.0.join(format!("{DATABASE}-wal"));
        assert!(log.metadata().unwrap().len() > 0);
        reader.execute_batch("COMMIT").unwrap();
        store.clean_log().unwrap();
        assert_eq!(log.metadata().unwrap().len(), 0);
    }

    #[test]
    fn received_mail_counts_with_all_it_takes() {
        let dir = Dir::new();
        let store = dir.open();
        let mail = |digest: &str| Inbound {
            app: "shop".into(),
            digest: digest.into(),
            raw: vec![b'a'; 700_000],
            details: json!({ "text": "a".repeat(700_000) }),
        };
        store.receive(&[mail("1"), mail("1"), mail("2")]).unwrap();
        assert_eq!(store.inbound_mb(), 2);
        drop(store);
        let store = dir.open();
        assert_eq!(store.inbound_mb(), 2);
        std::thread::sleep(Duration::from_millis(5));
        store.prune(DAY, Duration::ZERO).unwrap();
        assert_eq!(store.inbound_mb(), 0);
    }

    #[test]
    fn bounces_cannot_stop_mail_that_is_waiting() {
        let dir = Dir::new();
        let store = dir.open();
        store
            .submit("shop", None, &draft(&["b@example.test"]), DAY)
            .unwrap();
        let job = claim(&store).unwrap();
        store
            .finish_message(job.recipient, &Outcome::Retry(reply(451), Duration::ZERO))
            .unwrap();
        store
            .bounced(job.recipient, &bounce(BounceKind::Hard, "5.1.1"))
            .unwrap();
        assert!(claim(&store).is_some());
        assert!(store.suppressions(None).unwrap().is_empty());
    }

    #[test]
    fn apps_cannot_see_each_other() {
        let dir = Dir::new();
        let store = dir.open();
        let Submission::Accepted(id) = store
            .submit("shop", None, &draft(&["b@example.test"]), DAY)
            .unwrap()
        else {
            panic!()
        };
        assert!(store.message("other", &id).unwrap().is_none());
        assert_eq!(
            store.message("shop", &id).unwrap().unwrap()["recipients"][0]["status"],
            "queued"
        );
    }
}
