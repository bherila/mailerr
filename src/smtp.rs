//! Receives mail on port 25.
//!
//! Anyone on the internet can talk to this. It accepts mail for the configured addresses only,
//! never passes mail on to another server, and offers no login.

use crate::{
    Stream,
    config::{Config, Route, Smtp},
    inbound::{self, Checker, Envelope},
    store::{Inbound, Store},
    told_to_stop,
};
use anyhow::{Context, Result, ensure};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use smtp_proto::Request;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, SemaphorePermit, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, crypto::aws_lc_rs},
};
use tracing::{error, info, warn};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
const DATA_TIMEOUT: Duration = Duration::from_secs(3 * 60);
/// No session lasts longer, however busy it looks.
const SESSION_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const MAX_COMMAND: usize = 2048;
/// Of a message. The standard allows 1000 bytes, which not every sender respects.
const MAX_LINE: usize = 1024 * 1024;
const MAX_RECIPIENTS: usize = 100;
/// Commands that fail, before the session ends. Limits guessing of addresses.
const MAX_ERRORS: usize = 10;
/// In one session. Real servers start a new one long before.
const MAX_COMMANDS: usize = 1000;
/// Sessions that deliver nothing for this long have to make room.
const QUIET_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// Messages that are taken apart and stored at the same time. That takes a multiple of their size.
const MAX_PROCESSING: usize = 4;
/// More of these mean that the message goes round in circles.
const MAX_RECEIVED: usize = 50;
/// Headers go to the app with the event, so they must not be huge.
const MAX_HEADER: usize = 128 * 1024;
/// Memory for all messages that are being received, in steps of `MEMORY_STEP`.
const MEMORY_STEPS: usize = 2048;
const MEMORY_STEP: usize = 64 * 1024;

pub struct Server {
    hostname: String,
    settings: Smtp,
    bounce_domains: HashSet<String>,
    tls: Option<TlsAcceptor>,
    checker: Arc<Checker>,
    store: Arc<Store>,
    min_free_disk_mb: u64,
    /// Shared by all sessions, so that many large messages cannot use up the memory.
    memory: Semaphore,
    processing: Semaphore,
    /// Open connections by client address.
    clients: Mutex<HashMap<IpAddr, usize>>,
    /// Messages by client address, since the start of the current minute.
    recent: Mutex<(Instant, HashMap<IpAddr, u32>)>,
}

impl Server {
    pub fn new(config: &Config, store: Arc<Store>) -> Result<Option<Server>> {
        let Some(settings) = config.smtp.clone() else {
            return Ok(None);
        };
        Ok(Some(Server {
            hostname: config.hostname.clone(),
            bounce_domains: config
                .bounce_domains()
                .map(|(_, bounces)| bounces.to_owned())
                .collect(),
            tls: tls(&settings)?,
            checker: Arc::new(Checker::new(&config.hostname, settings.dns_server)?),
            store,
            min_free_disk_mb: config.limits.min_free_disk_mb,
            memory: Semaphore::new(MEMORY_STEPS.max(settings.max_message_bytes / MEMORY_STEP + 1)),
            processing: Semaphore::new(MAX_PROCESSING),
            clients: Mutex::default(),
            recent: Mutex::new((Instant::now(), HashMap::new())),
            settings,
        }))
    }

    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut stop: watch::Receiver<bool>,
    ) -> Result<()> {
        let mut sessions = JoinSet::new();
        while !*stop.borrow() {
            let accepted = tokio::select! {
                accepted = listener.accept() => accepted,
                _ = stop.changed() => break,
            };
            while let Some(ended) = sessions.try_join_next() {
                report(ended);
            }
            let (stream, address) = match accepted {
                Ok(accepted) => accepted,
                Err(err) => {
                    // Usually too many open files. Trying again at once would only burn time.
                    warn!("cannot accept a connection: {err}");
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let ip = address.ip().to_canonical();
            let slot = (sessions.len() < self.settings.max_connections)
                .then(|| Slot::take(&self, ip))
                .flatten();
            let Some(slot) = slot else {
                // Does not wait for a client that may be here to fill things up.
                let _ = stream.try_write(b"421 4.7.0 Too many connections, try again later\r\n");
                continue;
            };
            let stop = stop.clone();
            sessions.spawn(async move {
                let server = slot.server.clone();
                let session = Session::new(&server, stream, ip);
                let _ = timeout(SESSION_TIMEOUT, session.run(stop)).await;
                drop(slot);
            });
        }
        // Senders repeat whatever was not acknowledged.
        while let Some(ended) = sessions.join_next().await {
            report(ended);
        }
        Ok(())
    }

    /// Where mail to an address goes, or None if it is not for us.
    async fn target(&self, address: &str) -> Result<Option<Target>> {
        let Some((local, domain)) = address.rsplit_once('@') else {
            return Ok(None);
        };
        if self.bounce_domains.contains(&domain.to_ascii_lowercase()) {
            let local = local.to_owned();
            let recipient = self
                .store
                .run(move |store| store.bounce_recipient(&local))
                .await?;
            return Ok(recipient.map(Target::Bounce));
        }
        let route = self.settings.routes.iter().find(|r| r.matches(address));
        Ok(route.map(|Route { app, .. }| Target::App(app.clone(), address.to_owned())))
    }

    /// Counts a message from an address. Returns whether it may send that many.
    fn within_rate(&self, client: IpAddr) -> bool {
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        if recent.0.elapsed() >= Duration::from_secs(60) {
            *recent = (Instant::now(), HashMap::new());
        }
        let count = recent.1.entry(client).or_default();
        *count = count.saturating_add(1);
        *count <= self.settings.max_messages_per_minute_per_address
    }

    /// Checks and stores a message. Once this returns true, it is on disk. False means that it is
    /// not a mail message.
    async fn accept(&self, envelope: Envelope, targets: Vec<Target>, raw: Vec<u8>) -> Result<bool> {
        let mut apps: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut bounced = Vec::new();
        for target in targets {
            match target {
                Target::Bounce(recipient) => bounced.push(recipient),
                Target::App(app, address) => apps.entry(app).or_default().push(address),
            }
        }
        let (raw, envelope) = (Arc::new(raw), Arc::new(envelope));
        let authentication = if apps.is_empty() {
            None
        } else {
            // Checking signatures of a large message keeps a thread busy, which must not be one
            // of those that everything else runs on.
            let (checker, raw, envelope) = (self.checker.clone(), raw.clone(), envelope.clone());
            let runtime = tokio::runtime::Handle::current();
            let check = move || runtime.block_on(checker.check(&envelope, &raw));
            Some(tokio::task::spawn_blocking(check).await?)
        };
        let _turn = self.processing.acquire().await?;
        let hostname = self.hostname.clone();
        self.store
            .run(move |store| {
                if !bounced.is_empty() {
                    match inbound::bounce(&raw, &envelope) {
                        Some(bounce) => {
                            for recipient in bounced {
                                store.bounced(recipient, &bounce)?;
                            }
                        }
                        None => info!("ignored mail to a return address that is not a bounce"),
                    }
                }
                let Some(authentication) = authentication else {
                    return Ok(true);
                };
                let mut mails = Vec::new();
                for (app, recipients) in apps {
                    let details = inbound::details(&raw, &envelope, &recipients, &authentication);
                    let Some(details) = details else {
                        return Ok(false);
                    };
                    mails.push(Inbound {
                        app,
                        digest: inbound::digest(&envelope, &recipients, &raw),
                        raw: inbound::stamp(
                            &raw,
                            &hostname,
                            &envelope,
                            &recipients,
                            &authentication,
                        ),
                        details,
                    });
                }
                store.receive(&mails)?;
                Ok(true)
            })
            .await
    }
}

fn report(ended: Result<(), tokio::task::JoinError>) {
    if let Err(err) = ended {
        // The client got no answer, so nothing was lost.
        error!("a session crashed: {err}");
    }
}

/// Loads the certificate, if there is one.
pub fn tls(settings: &Smtp) -> Result<Option<TlsAcceptor>> {
    let (Some(certificate), Some(key)) = (&settings.certificate_file, &settings.private_key_file)
    else {
        return Ok(None);
    };
    let chain = CertificateDer::pem_file_iter(certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .with_context(|| format!("cannot read {}", certificate.display()))?;
    ensure!(!chain.is_empty(), "{} is empty", certificate.display());
    let key = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("cannot read {}", key.display()))?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("smtp: the certificate and key do not work")?;
    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}

/// The address that limits apply to. One IPv6 customer usually has a whole /64.
fn client(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        ip => ip,
    }
}

/// A client's place among the open connections, given back when dropped.
struct Slot {
    server: Arc<Server>,
    client: IpAddr,
}

impl Slot {
    fn take(server: &Arc<Server>, ip: IpAddr) -> Option<Slot> {
        let client = client(ip);
        let mut clients = server
            .clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let count = clients.entry(client).or_default();
        if *count >= server.settings.max_connections_per_address {
            return None;
        }
        *count += 1;
        Some(Slot {
            server: server.clone(),
            client,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut clients = self
            .server
            .clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = clients.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.client);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    /// A return address, for this recipient of an earlier message.
    Bounce(i64),
    /// An app, and the address the mail was sent to.
    App(String, String),
}

enum Line {
    Complete,
    TooLong,
    End,
}

struct Session<'s> {
    server: &'s Server,
    stream: BufReader<Box<dyn Stream>>,
    ip: IpAddr,
    helo: Option<String>,
    tls: bool,
    sender: Option<String>,
    targets: Vec<Target>,
    errors: usize,
    commands: usize,
    /// When the session last delivered a message, or started.
    useful: Instant,
}

impl<'s> Session<'s> {
    fn new(server: &'s Server, stream: TcpStream, ip: IpAddr) -> Session<'s> {
        Session {
            server,
            stream: BufReader::new(Box::new(stream)),
            ip,
            helo: None,
            tls: false,
            sender: None,
            targets: Vec::new(),
            errors: 0,
            commands: 0,
            useful: Instant::now(),
        }
    }

    /// Talks to the client until one side ends it. Errors only mean that the connection is gone.
    async fn run(mut self, mut stop: watch::Receiver<bool>) -> std::io::Result<()> {
        let greeting = format!("220 {} ESMTP", self.server.hostname);
        self.reply(&greeting).await?;
        let mut line = Vec::new();
        loop {
            line.clear();
            let deadline = (Instant::now() + COMMAND_TIMEOUT).min(self.useful + QUIET_TIMEOUT);
            let read = tokio::select! {
                read = timeout_at(deadline, read_line(&mut self.stream, &mut line, MAX_COMMAND)) => read,
                () = told_to_stop(&mut stop) => {
                    return self.reply("421 4.3.2 Shutting down, try again later").await;
                }
            };
            let command = match read {
                Err(_) => return self.reply("421 4.4.2 Timeout").await,
                Ok(read) => match read? {
                    Line::End => return Ok(()),
                    Line::TooLong => None,
                    Line::Complete => Request::parse(&mut line.iter()).ok(),
                },
            };
            self.commands += 1;
            if self.commands > MAX_COMMANDS {
                return self.reply("421 4.7.0 Too many commands").await;
            }
            let answer = match command {
                Some(Request::Quit) => return self.reply("221 2.0.0 Bye").await,
                Some(Request::StartTls) if self.server.tls.is_some() && !self.tls => {
                    self = self.start_tls().await?;
                    continue;
                }
                Some(Request::Data) if !self.targets.is_empty() => self.data().await?,
                Some(command) => self.command(command).await,
                None => "500 5.5.2 Command not recognized".into(),
            };
            self.reply(&answer).await?;
            if answer.starts_with('5') {
                self.errors += 1;
                if self.errors >= MAX_ERRORS {
                    return self.reply("421 4.7.0 Too many errors").await;
                }
            }
        }
    }

    async fn reply(&mut self, text: &str) -> std::io::Result<()> {
        let send = async {
            let stream = self.stream.get_mut();
            stream.write_all(format!("{text}\r\n").as_bytes()).await?;
            stream.flush().await
        };
        timeout(COMMAND_TIMEOUT, send).await?
    }

    async fn start_tls(mut self) -> std::io::Result<Session<'s>> {
        // Commands sent along with STARTTLS were not protected, and could be someone else's.
        if !self.stream.buffer().is_empty() {
            self.reply("501 5.5.1 Nothing may follow STARTTLS").await?;
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        self.reply("220 2.0.0 Go ahead").await?;
        let acceptor = self.server.tls.as_ref().ok_or(std::io::ErrorKind::Other)?;
        let stream = timeout(COMMAND_TIMEOUT, acceptor.accept(self.stream.into_inner())).await??;
        // The client starts over, so nothing it said before counts.
        Ok(Session {
            stream: BufReader::new(Box::new(stream)),
            helo: None,
            tls: true,
            sender: None,
            targets: Vec::new(),
            ..self
        })
    }

    fn reset(&mut self) {
        self.sender = None;
        self.targets.clear();
    }

    async fn command(&mut self, command: Request<std::borrow::Cow<'_, str>>) -> String {
        match command {
            Request::Ehlo { host } => {
                self.reset();
                self.helo = Some(host.into_owned());
                let size = self.server.settings.max_message_bytes;
                let mut answer = format!(
                    "250-{}\r\n250-PIPELINING\r\n250-SIZE {size}\r\n250-8BITMIME\r\n",
                    self.server.hostname
                );
                if self.server.tls.is_some() && !self.tls {
                    answer += "250-STARTTLS\r\n";
                }
                answer + "250 ENHANCEDSTATUSCODES"
            }
            Request::Helo { host } => {
                self.reset();
                self.helo = Some(host.into_owned());
                format!("250 {}", self.server.hostname)
            }
            Request::Mail { from } => {
                if self.helo.is_none() {
                    return "503 5.5.1 Say EHLO first".into();
                }
                if self.sender.is_some() {
                    return "503 5.5.1 There is a sender already".into();
                }
                if from.size > self.server.settings.max_message_bytes {
                    return "552 5.3.4 Message too large".into();
                }
                if !self.server.within_rate(client(self.ip)) {
                    return "451 4.7.0 Too many messages, try again later".into();
                }
                let minimum = self.server.min_free_disk_mb;
                let room = move |store: &Store| Ok(store.free_disk_mb()? >= minimum);
                if !self.server.store.run(room).await.unwrap_or(false) {
                    warn!("refusing mail for now: not enough storage");
                    return "452 4.3.1 Not enough storage, try again later".into();
                }
                self.sender = Some(from.address.into_owned());
                "250 2.1.0 OK".into()
            }
            Request::Rcpt { to } => {
                if self.sender.is_none() {
                    return "503 5.5.1 Say MAIL first".into();
                }
                if self.targets.len() >= MAX_RECIPIENTS {
                    return "452 4.5.3 Too many recipients".into();
                }
                let full = self.server.store.inbound_mb() >= self.server.settings.max_stored_mb;
                match self.server.target(&to.address).await {
                    // Bounces are not kept, so they always have room.
                    Ok(Some(Target::App(..))) if full => {
                        warn!("refusing mail for now: max_stored_mb is reached");
                        "452 4.3.1 Not enough storage, try again later".into()
                    }
                    Ok(Some(target)) => {
                        if !self.targets.contains(&target) {
                            self.targets.push(target);
                        }
                        "250 2.1.5 OK".into()
                    }
                    Ok(None) => "550 5.1.1 No such address here".into(),
                    Err(err) => {
                        error!("cannot look up a recipient: {err:#}");
                        "451 4.3.0 Try again later".into()
                    }
                }
            }
            Request::Data => "503 5.5.1 No valid recipients".into(),
            Request::Rset => {
                self.reset();
                "250 2.0.0 OK".into()
            }
            Request::Noop { .. } => "250 2.0.0 OK".into(),
            Request::Vrfy { .. } => "252 2.5.0 Send some mail and see".into(),
            _ => "502 5.5.1 Command not available".into(),
        }
    }

    async fn data(&mut self) -> std::io::Result<String> {
        self.reply("354 End with <CRLF>.<CRLF>").await?;
        let limit = self.server.settings.max_message_bytes;
        let data = read_data(&mut self.stream, limit, &self.server.memory).await?;
        let (sender, targets) = (self.sender.take(), std::mem::take(&mut self.targets));
        // The memory is given back at the end, once the message is stored.
        let (raw, _memory) = match data {
            Data::Message(raw, memory) => (raw, memory),
            Data::TooLarge => return Ok("552 5.3.4 Message too large".into()),
            Data::NoMemory => {
                warn!("refusing mail for now: too much at once");
                return Ok("452 4.3.2 Too busy, try again later".into());
            }
        };
        let header = inbound::header(&raw);
        if header.len() > MAX_HEADER {
            return Ok("552 5.3.4 Header too large".into());
        }
        if !inbound::is_unambiguous(header) {
            return Ok("554 5.6.0 Header lines must end with CRLF".into());
        }
        if received_count(&raw) > MAX_RECEIVED {
            return Ok("554 5.4.6 Too many hops".into());
        }
        let envelope = Envelope {
            ip: self.ip,
            helo: self.helo.clone().unwrap_or_default(),
            tls: self.tls,
            from: sender.unwrap_or_default(),
        };
        let (size, recipients) = (raw.len(), targets.len());
        Ok(match self.server.accept(envelope, targets, raw).await {
            Ok(false) => "554 5.6.0 This is not a mail message".into(),
            Ok(true) => {
                self.useful = Instant::now();
                info!(ip = %self.ip, size, recipients, tls = self.tls, "received");
                "250 2.0.0 OK".into()
            }
            Err(err) => {
                error!("cannot store received mail: {err:#}");
                "451 4.3.0 Try again later".into()
            }
        })
    }
}

/// Adds a line to `output`, with its line break. Skips the rest of a line that is too long.
async fn read_line<S: AsyncBufReadExt + Unpin>(
    stream: &mut S,
    output: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<Line> {
    let mut too_long = false;
    let start = output.len();
    loop {
        let available = stream.fill_buf().await?;
        if available.is_empty() {
            return Ok(Line::End);
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let used = newline.map_or(available.len(), |at| at + 1);
        too_long |= output.len() - start + used > limit;
        if !too_long {
            output.extend_from_slice(&available[..used]);
        }
        stream.consume(used);
        if newline.is_some() {
            return Ok(if too_long {
                Line::TooLong
            } else {
                Line::Complete
            });
        }
    }
}

enum Data<'m> {
    /// Along with the memory set aside for it.
    Message(Vec<u8>, Vec<SemaphorePermit<'m>>),
    TooLarge,
    NoMemory,
}

/// Reads a message up to the line with a single dot.
///
/// Only CRLF counts as a line break here. Servers that disagree about that can be made to see two
/// messages where there is one.
async fn read_data<'m, S: AsyncBufReadExt + Unpin>(
    stream: &mut S,
    limit: usize,
    memory: &'m Semaphore,
) -> std::io::Result<Data<'m>> {
    let deadline = Instant::now() + SESSION_TIMEOUT;
    let mut message = Vec::new();
    let mut reserved: Vec<SemaphorePermit> = Vec::new();
    // Why the message cannot be used, if so. It is still read to the end.
    let mut refused: Option<Data> = None;
    // Whether the last line ended in CRLF, so that a dot here would be special.
    let mut fresh = true;
    let mut line = Vec::new();
    loop {
        line.clear();
        let next = deadline.min(Instant::now() + DATA_TIMEOUT);
        match timeout_at(next, read_line(stream, &mut line, limit.min(MAX_LINE))).await?? {
            Line::End => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            // Its end is unknown, so the message cannot be used. Go on to find where it stops.
            Line::TooLong => {
                refused = Some(Data::TooLarge);
                message = Vec::new();
                fresh = true;
                continue;
            }
            Line::Complete => {}
        }
        if fresh && line == b".\r\n" {
            return Ok(refused.unwrap_or(Data::Message(message, reserved)));
        }
        let content = if fresh && line.starts_with(b".") {
            &line[1..]
        } else {
            &line[..]
        };
        let size = message.len() + content.len();
        if refused.is_none() && size > limit {
            refused = Some(Data::TooLarge);
        }
        while refused.is_none() && size > reserved.len() * MEMORY_STEP {
            match memory.try_acquire() {
                Ok(step) => reserved.push(step),
                Err(_) => refused = Some(Data::NoMemory),
            }
        }
        if refused.is_some() {
            message = Vec::new();
            reserved = Vec::new();
        } else {
            message.extend_from_slice(content);
        }
        fresh = line.ends_with(b"\r\n");
    }
}

fn received_count(raw: &[u8]) -> usize {
    raw.split(|b| *b == b'\n')
        .take_while(|line| !line.is_empty() && *line != b"\r")
        .filter(|line| line.len() >= 9 && line[..9].eq_ignore_ascii_case(b"received:"))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read(input: &[u8], limit: usize) -> (Option<Vec<u8>>, Vec<u8>) {
        // A tiny buffer, so that every split point is met.
        let mut stream = BufReader::with_capacity(3, input);
        let memory = Semaphore::new(1);
        let message = match read_data(&mut stream, limit, &memory).await.unwrap() {
            Data::Message(message, _) => Some(message),
            _ => None,
        };
        assert_eq!(memory.available_permits(), 1, "the memory is given back");
        let mut rest = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut rest)
            .await
            .unwrap();
        (message, rest)
    }

    #[tokio::test]
    async fn the_message_ends_at_the_dot() {
        for (input, message, rest) in [
            (&b".\r\nQUIT\r\n"[..], &b""[..], &b"QUIT\r\n"[..]),
            (b"a\r\n.\r\n", b"a\r\n", b""),
            (b"..a\r\n..\r\n.b\r\n.\r\n", b".a\r\n.\r\nb\r\n", b""),
        ] {
            assert_eq!(
                read(input, 100).await,
                (Some(message.to_vec()), rest.to_vec())
            );
        }
    }

    #[tokio::test]
    async fn other_line_breaks_do_not_end_it() {
        for inner in ["\n.\r\n", "\r\n.\n", "\n.\n", "\r.\r\n", "\r\n.\r", "\r.\r"] {
            let input = format!("a{inner}MAIL FROM:<x@example.test>\r\n.\r\n");
            let (message, rest) = read(input.as_bytes(), 100).await;
            let text = String::from_utf8(message.unwrap()).unwrap();
            assert!(text.contains("MAIL FROM") && rest.is_empty(), "{inner:?}");
        }
    }

    #[tokio::test]
    async fn too_large_messages_are_read_to_the_end() {
        for input in [
            "aaaa\r\nbbbb\r\ncccc\r\n.\r\nRSET",
            "aaaaaaaaaaaaaaaaaaaaaaa\r\n.\r\nRSET",
        ] {
            assert_eq!(read(input.as_bytes(), 10).await, (None, b"RSET".to_vec()));
        }
    }

    #[tokio::test]
    async fn memory_is_limited() {
        let memory = Semaphore::new(2);
        let input = [&vec![b'a'; MEMORY_STEP][..], b"\r\n.\r\n"].concat();
        let first = read_data(&mut &input[..], usize::MAX, &memory)
            .await
            .unwrap();
        assert!(matches!(first, Data::Message(..)));
        assert_eq!(memory.available_permits(), 0);
        let second = read_data(&mut &input[..], usize::MAX, &memory)
            .await
            .unwrap();
        assert!(matches!(second, Data::NoMemory));
        drop(first);
        assert_eq!(memory.available_permits(), 2);
    }

    #[test]
    fn hops_are_counted_in_the_header_only() {
        assert_eq!(
            received_count(b"Received: a\r\nRECEIVED: b\r\nX: c\r\n\r\nReceived: d\r\n"),
            2
        );
    }
}
