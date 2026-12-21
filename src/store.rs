//! The queue, in one SQLite database.
//!
//! Every state change and the webhook event that reports it are written in the same transaction,
//! and `synchronous = FULL` puts each commit on disk before it returns.

use crate::message::Draft;
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::{File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use ulid::Ulid;

const DATABASE: &str = "mailerr.sqlite";
const SCHEMA_VERSION: i64 = 1;
const SCHEMA: &str = "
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
";

pub struct Store {
    connection: Mutex<Connection>,
    dir: PathBuf,
    /// Apps that receive events. Nothing is recorded for the others.
    webhook_apps: HashSet<String>,
    /// Signals that there may be new work.
    changes: watch::Sender<()>,
    /// Held for as long as the server runs, so that there is only ever one.
    _lock: Option<File>,
}

pub enum Submission {
    Accepted(String),
    /// The same idempotency key was used before, for the same mail.
    Repeated(String),
    /// The same idempotency key was used before, for other mail.
    Conflict,
}

/// One message to one recipient, claimed for sending.
pub struct Job {
    pub recipient: i64,
    pub message: String,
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

impl Store {
    /// Opens the queue for the server, creating it on the first run, and recovers work that was
    /// under way when the last run ended.
    pub fn open(dir: &Path, webhook_apps: HashSet<String>) -> Result<Store> {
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
        Ok(Store::new(connection, dir, webhook_apps, Some(lock)))
    }

    /// Opens an existing queue for a command, which may run next to the server.
    pub fn open_existing(dir: &Path) -> Result<Store> {
        let connection = connect(&dir.join(DATABASE), false)?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        ensure!(
            version == SCHEMA_VERSION,
            "the queue is from another version of mailerr"
        );
        Ok(Store::new(connection, dir, HashSet::new(), None))
    }

    fn new(
        connection: Connection,
        dir: &Path,
        webhook_apps: HashSet<String>,
        lock: Option<File>,
    ) -> Store {
        Store {
            connection: Mutex::new(connection),
            dir: dir.to_owned(),
            webhook_apps,
            changes: watch::Sender::new(()),
            _lock: lock,
        }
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
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("an earlier database operation panicked"))?;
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

            let id = new_id("msg");
            let now = now();
            tx.execute(
                "INSERT INTO messages (id, app, idempotency_key, fingerprint, sender, sender_domain,
                     message_id, metadata, raw, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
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
                    "INSERT INTO recipients (message, address, status, next_attempt_at, updated_at)
                     VALUES (?1, ?2, 'queued', ?3, ?3)",
                    params![id, address, now],
                )?;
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
            let next = tx
                .query_row(
                    "SELECT r.id, r.next_attempt_at, m.id, m.sender, r.address, r.attempts + 1
                     FROM recipients r JOIN messages m ON m.id = r.message
                     WHERE r.status = 'queued' AND m.expires_at > ?1
                         AND m.sender_domain IN (SELECT value FROM json_each(?2))
                     ORDER BY r.next_attempt_at, r.id LIMIT 1",
                    params![now, domains],
                    |row| {
                        Ok((
                            row.get::<_, i64>(1)?,
                            Job {
                                recipient: row.get(0)?,
                                message: row.get(2)?,
                                sender: row.get(3)?,
                                address: row.get(4)?,
                                raw: Vec::new(),
                                attempts: row.get(5)?,
                            },
                        ))
                    },
                )
                .optional()?;
            let mut job = match next {
                None => return Ok(Claim::Idle(None)),
                Some((due, _)) if due > now => return Ok(Claim::Idle(Some(wait(due - now)))),
                Some((_, job)) => job,
            };
            job.raw = tx.query_row(
                "SELECT raw FROM messages WHERE id = ?1",
                [&job.message],
                |row| row.get(0),
            )?;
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
            match outcome {
                Outcome::Relayed(reply) => {
                    self.end(tx, recipient, "relayed", Some(reply))?;
                }
                Outcome::Failed(reply) => {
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
                        self.add_event(tx, recipient, "deferred")?;
                    }
                }
            }
            Ok(())
        })?;
        self.changes.send_replace(());
        Ok(())
    }

    /// Ends the work on a recipient, and deletes the content once nobody is left to send it to.
    fn end(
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
        self.add_event(tx, recipient, status)
    }

    fn add_event(&self, tx: &Transaction, recipient: i64, kind: &str) -> Result<()> {
        let (app, data) = tx.query_row(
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
        if !self.webhook_apps.contains(&app) {
            return Ok(());
        }
        let id = new_id("evt");
        let now = now();
        let body = json!({
            "id": id,
            "type": format!("message.{kind}"),
            "occurred_at": timestamp(now),
            "data": data,
        });
        tx.execute(
            "INSERT INTO events (id, app, body, status, next_attempt_at, created_at)
             VALUES (?1, ?2, ?3, 'pending', ?4, ?4)",
            params![id, app, body.to_string(), now],
        )?;
        Ok(())
    }

    pub fn claim_event(&self, app: &str) -> Result<Claim<Event>> {
        self.transaction(|tx| {
            let now = now();
            let next = tx
                .query_row(
                    "SELECT next_attempt_at, id, body, attempts + 1, created_at FROM events
                     WHERE app = ?1 AND status = 'pending' ORDER BY next_attempt_at, id LIMIT 1",
                    [app],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            Event {
                                id: row.get(1)?,
                                body: row.get(2)?,
                                attempts: row.get(3)?,
                                created_at: row.get(4)?,
                            },
                        ))
                    },
                )
                .optional()?;
            match next {
                None => Ok(Claim::Idle(None)),
                Some((due, _)) if due > now => Ok(Claim::Idle(Some(wait(due - now)))),
                Some((_, event)) => {
                    tx.execute(
                        "UPDATE events SET status = 'sending', attempts = ?2 WHERE id = ?1",
                        params![event.id, event.attempts],
                    )?;
                    Ok(Claim::Work(event))
                }
            }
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
    pub fn prune(&self, retention: Duration) -> Result<()> {
        let limit = now() - millis(retention);
        self.transaction(|tx| {
            tx.execute("DELETE FROM messages WHERE finished_at < ?1", [limit])?;
            tx.execute("DELETE FROM events WHERE created_at < ?1", [limit])?;
            Ok(())
        })
    }

    pub fn set_paused(&self, paused: bool) -> Result<()> {
        self.transaction(|tx| {
            set_paused(tx, paused)?;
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
        ensure!(!target.exists(), "{} already exists", target.display());
        let target = target.to_str().context("the path is not valid text")?;
        self.connection
            .lock()
            .map_err(|_| anyhow!("an earlier database operation panicked"))?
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
    std::fs::copy(backup, &partial).with_context(|| format!("cannot copy {}", backup.display()))?;
    let connection = connect(&partial, false)?;
    let check: String = connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    ensure!(check == "ok", "the backup is damaged: {check}");
    connection
        .execute_batch("PRAGMA journal_mode = DELETE")
        .context("cannot prepare the backup")?;
    set_paused(&connection, true).context("this is not a mailerr backup")?;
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
    connection.busy_timeout(Duration::from_secs(10))?;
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
    match version {
        SCHEMA_VERSION => {}
        0 => {
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        other => anyhow::bail!("the queue has format {other}, made by a newer version of mailerr"),
    }
    tx.commit()?;
    Ok(())
}

fn paused(connection: &Connection) -> rusqlite::Result<bool> {
    connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM settings WHERE name = 'paused')",
        [],
        |row| row.get(0),
    )
}

fn set_paused(connection: &Connection, paused: bool) -> rusqlite::Result<usize> {
    connection.execute(
        if paused {
            "INSERT OR REPLACE INTO settings VALUES ('paused', 'yes')"
        } else {
            "DELETE FROM settings WHERE name = 'paused'"
        },
        [],
    )
}

fn response(
    code: Option<u16>,
    enhanced_code: Option<String>,
    text: Option<String>,
) -> Option<Value> {
    text.map(|text| json!({ "code": code, "enhanced_code": enhanced_code, "text": text }))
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

fn timestamp(millis: i64) -> String {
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
            Store::open(&self.0, HashSet::from(["shop".to_owned()])).unwrap()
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
        assert!(Store::open(&dir.0, HashSet::new()).is_err());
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
        assert!(Store::open(&dir.0, HashSet::new()).is_err());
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
        store.prune(Duration::ZERO).unwrap();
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
