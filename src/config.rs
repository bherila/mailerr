//! The YAML configuration file.

use anyhow::{Context, Result, ensure};
use base64::prelude::*;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address of the HTTP API. TLS belongs to the reverse proxy in front of it.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Name this server gives itself when it talks to other mail servers.
    pub hostname: String,
    pub data_dir: PathBuf,
    pub relays: BTreeMap<String, Relay>,
    /// Sending domains, and how mail from each one leaves.
    pub domains: BTreeMap<String, Domain>,
    pub apps: BTreeMap<String, App>,
    /// Receives mail. Without it, mailerr only sends.
    pub smtp: Option<Smtp>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub queue: Queue,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub host: String,
    #[serde(default = "default_relay_port")]
    pub port: u16,
    #[serde(default)]
    pub tls: RelayTls,
    pub username: Option<String>,
    pub password_file: Option<PathBuf>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayTls {
    /// Start in plain text and require an upgrade to TLS. Usual on port 587.
    #[default]
    Starttls,
    /// TLS from the first byte. Usual on port 465.
    Implicit,
    /// No TLS. Only for a relay on this machine.
    None,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    pub relay: String,
    /// Asks for bounces at a return address in this domain, whose MX must point to this server.
    pub bounce_domain: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smtp {
    #[serde(default = "default_smtp_listen")]
    pub listen: SocketAddr,
    /// Offers STARTTLS. Read at startup.
    pub certificate_file: Option<PathBuf>,
    pub private_key_file: Option<PathBuf>,
    /// Which app gets which mail. The first match counts, and everything else is refused.
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default = "default_inbound_bytes")]
    pub max_message_bytes: usize,
    #[serde(default = "default_smtp_connections")]
    pub max_connections: usize,
    #[serde(default = "default_address_connections")]
    pub max_connections_per_address: usize,
    #[serde(default = "default_messages_per_minute")]
    pub max_messages_per_minute_per_address: u32,
    /// How long received mail can be fetched.
    #[serde(default = "default_keep_days")]
    pub keep_days: u64,
    /// Refuses mail for now when the received mail kept takes this much space, so that strangers
    /// cannot fill the disk.
    #[serde(default = "default_stored_mb")]
    pub max_stored_mb: u64,
    /// Used to check senders, instead of the system's DNS servers.
    pub dns_server: Option<SocketAddr>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// An address, with at most one `*` before the `@`.
    pub address: String,
    pub app: String,
}

impl Route {
    pub fn matches(&self, address: &str) -> bool {
        let (Some((pattern, domain)), Some((local, to))) =
            (self.address.rsplit_once('@'), address.rsplit_once('@'))
        else {
            return false;
        };
        let (pattern, local) = (pattern.to_ascii_lowercase(), local.to_ascii_lowercase());
        domain.eq_ignore_ascii_case(to)
            && match pattern.split_once('*') {
                None => pattern == local,
                Some((start, end)) => {
                    local.len() >= start.len() + end.len()
                        && local.starts_with(start)
                        && local.ends_with(end)
                }
            }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    /// Hashes from `mailerr generate-key`. List two while replacing a key.
    pub api_key_sha256: Vec<String>,
    pub from_domains: BTreeSet<String>,
    pub webhook: Option<Webhook>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    pub url: String,
    pub secret_file: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub max_message_bytes: usize,
    pub max_recipients: usize,
    /// New mail is refused below this much free disk space.
    pub min_free_disk_mb: u64,
    /// What one app can have waiting, so that it cannot fill the queue for the others.
    pub max_queued_per_app: u64,
    pub max_queued_mb_per_app: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_message_bytes: 10 * 1024 * 1024,
            max_recipients: 50,
            min_free_disk_mb: 1024,
            max_queued_per_app: 10_000,
            max_queued_mb_per_app: 1024,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Queue {
    /// Delay before the second attempt. Each later delay doubles, up to four hours.
    pub first_retry_seconds: u64,
    pub expire_after_hours: u64,
    /// How long finished messages (without their content) and events are kept.
    pub retention_days: u64,
}

impl Default for Queue {
    fn default() -> Self {
        Queue {
            first_retry_seconds: 60,
            expire_after_hours: 48,
            retention_days: 30,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let mut config = Self::parse(&text).with_context(|| format!("in {}", path.display()))?;
        config.resolve_paths(path.parent().unwrap_or(Path::new("")));
        Ok(config)
    }

    pub fn parse(text: &str) -> Result<Config> {
        let config: Config = serde_saphyr::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Relative paths are relative to the configuration file, not to where the command was run.
    fn resolve_paths(&mut self, base: &Path) {
        self.data_dir = base.join(&self.data_dir);
        for file in self
            .relays
            .values_mut()
            .filter_map(|relay| relay.password_file.as_mut())
            .chain(
                self.apps
                    .values_mut()
                    .filter_map(|app| app.webhook.as_mut())
                    .map(|webhook| &mut webhook.secret_file),
            )
        {
            *file = base.join(&*file);
        }
        if let Some(smtp) = &mut self.smtp {
            for file in [&mut smtp.certificate_file, &mut smtp.private_key_file]
                .into_iter()
                .flatten()
            {
                *file = base.join(&*file);
            }
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            is_domain(&self.hostname),
            "hostname must be a lower-case domain name such as mail.example.test"
        );
        ensure!(!self.relays.is_empty(), "relays: add at least one");
        ensure!(!self.domains.is_empty(), "domains: add at least one");
        ensure!(!self.apps.is_empty(), "apps: add at least one");
        ensure!(
            self.limits.max_message_bytes > 0 && self.limits.max_recipients > 0,
            "limits must be above zero"
        );
        ensure!(
            self.queue.first_retry_seconds > 0 && self.queue.expire_after_hours > 0,
            "queue times must be above zero"
        );
        // Webhooks are retried for three days, and must not be deleted before that.
        ensure!(
            self.queue.retention_days >= 4,
            "queue.retention_days must be at least 4"
        );

        for (name, relay) in &self.relays {
            ensure!(!relay.host.is_empty(), "relay '{name}': host is empty");
            ensure!(
                relay.max_connections > 0,
                "relay '{name}': max_connections must be above zero"
            );
            ensure!(
                relay.username.is_some() == relay.password_file.is_some(),
                "relay '{name}': set both username and password_file, or neither"
            );
            ensure!(
                relay.tls != RelayTls::None || is_loopback(&relay.host),
                "relay '{name}': tls: none is only allowed for a relay on this machine"
            );
        }
        for (name, domain) in &self.domains {
            ensure!(
                is_domain(name),
                "domain '{name}' must be a lower-case domain name"
            );
            ensure!(
                self.relays.contains_key(&domain.relay),
                "domain '{name}': there is no relay '{}'",
                domain.relay
            );
            if let Some(bounces) = &domain.bounce_domain {
                ensure!(
                    is_domain(bounces),
                    "domain '{name}': bounce_domain must be a lower-case domain name"
                );
                ensure!(
                    self.smtp.is_some(),
                    "domain '{name}': bounce_domain needs an smtp section to receive bounces"
                );
            }
        }

        let mut hashes = BTreeSet::new();
        for (name, app) in &self.apps {
            ensure!(
                !app.api_key_sha256.is_empty(),
                "app '{name}': add a hash from `mailerr generate-key`"
            );
            for hash in &app.api_key_sha256 {
                ensure!(
                    hash.len() == 64
                        && hash
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "app '{name}': api_key_sha256 must come from `mailerr generate-key`"
                );
                ensure!(
                    hashes.insert(hash),
                    "app '{name}': the same key hash is listed twice"
                );
            }
            ensure!(
                !app.from_domains.is_empty(),
                "app '{name}': from_domains is empty"
            );
            for domain in &app.from_domains {
                ensure!(
                    self.domains.contains_key(domain),
                    "app '{name}': '{domain}' is not listed under domains"
                );
            }
            if let Some(webhook) = &app.webhook {
                let url = reqwest::Url::parse(&webhook.url)
                    .with_context(|| format!("app '{name}': bad webhook url"))?;
                ensure!(
                    url.scheme() == "https"
                        || (url.scheme() == "http" && url.host_str().is_some_and(is_loopback)),
                    "app '{name}': the webhook url must use https unless it is on this machine"
                );
            }
        }
        if let Some(smtp) = &self.smtp {
            self.validate_smtp(smtp)?;
        }
        Ok(())
    }

    fn validate_smtp(&self, smtp: &Smtp) -> Result<()> {
        ensure!(
            smtp.certificate_file.is_some() == smtp.private_key_file.is_some(),
            "smtp: set both certificate_file and private_key_file, or neither"
        );
        ensure!(
            smtp.max_message_bytes > 0
                && smtp.max_connections > 0
                && smtp.max_connections_per_address > 0
                && smtp.max_messages_per_minute_per_address > 0,
            "smtp: limits must be above zero"
        );
        // An event is retried for three days, and refers to the mail.
        ensure!(smtp.keep_days >= 4, "smtp.keep_days must be at least 4");
        let bounce_domains: BTreeSet<_> = self.bounce_domains().map(|(_, to)| to).collect();
        ensure!(
            !smtp.routes.is_empty() || !bounce_domains.is_empty(),
            "smtp: nothing to receive; add routes, or a bounce_domain to a domain"
        );
        for route in &smtp.routes {
            let address = &route.address;
            let (local, domain) = address.rsplit_once('@').unwrap_or_default();
            ensure!(
                !local.is_empty()
                    && local.bytes().all(|b| b.is_ascii_graphic() && b != b'@')
                    && local.matches('*').count() <= 1
                    && is_domain(domain),
                "smtp.routes: '{address}' must look like reply-*@in.example.test"
            );
            ensure!(
                !bounce_domains.contains(domain),
                "smtp.routes: '{address}' is in a bounce_domain, which only receives bounces"
            );
            let app = self.apps.get(&route.app).with_context(|| {
                format!("smtp.routes: '{address}': there is no app '{}'", route.app)
            })?;
            ensure!(
                app.webhook.is_some(),
                "smtp.routes: '{address}': app '{}' needs a webhook to receive mail",
                route.app
            );
        }
        Ok(())
    }

    /// Sending domains that ask for bounces, and where.
    pub fn bounce_domains(&self) -> impl Iterator<Item = (&str, &str)> {
        self.domains
            .iter()
            .filter_map(|(name, domain)| Some((name.as_str(), domain.bounce_domain.as_deref()?)))
    }
}

/// Reads a one-line secret, without its line break.
pub fn read_secret(path: &Path) -> Result<String> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let secret = text.trim_end_matches(['\r', '\n']);
    ensure!(!secret.is_empty(), "{} is empty", path.display());
    ensure!(
        !secret.contains(['\r', '\n']),
        "{} must hold a single line",
        path.display()
    );
    Ok(secret.to_owned())
}

/// Reads a webhook signing secret: `whsec_` followed by base64.
pub fn read_webhook_secret(path: &Path) -> Result<Vec<u8>> {
    let secret = read_secret(path)?;
    let key = secret
        .strip_prefix("whsec_")
        .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok())
        .with_context(|| {
            format!(
                "{} must come from `mailerr generate-webhook-secret`",
                path.display()
            )
        })?;
    ensure!(
        key.len() >= 24,
        "{}: the secret is too short",
        path.display()
    );
    Ok(key)
}

/// A lower-case DNS name with at least two labels.
pub fn is_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn default_listen() -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8025)
}

fn default_smtp_listen() -> SocketAddr {
    SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 25)
}

fn default_inbound_bytes() -> usize {
    25 * 1024 * 1024
}

fn default_smtp_connections() -> usize {
    50
}

fn default_address_connections() -> usize {
    10
}

fn default_messages_per_minute() -> u32 {
    60
}

fn default_stored_mb() -> u64 {
    2048
}

fn default_keep_days() -> u64 {
    7
}

fn default_relay_port() -> u16 {
    587
}

fn default_connections() -> usize {
    4
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../mailerr.example.yaml");

    fn error(from: &str, to: &str) -> String {
        assert!(EXAMPLE.contains(from), "the example no longer has: {from}");
        let result = Config::parse(&EXAMPLE.replacen(from, to, 1));
        format!("{:#}", result.expect_err(to))
    }

    #[test]
    fn example_is_valid() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert!(config.listen.ip().is_loopback());
    }

    #[test]
    fn mistakes_are_reported() {
        assert!(error("relay: main", "relay: other").contains("no relay 'other'"));
        assert!(error("tls: starttls", "tls: none").contains("only allowed for a relay"));
        assert!(error("https://", "http://").contains("must use https"));
        assert!(error("from_domains: [", "from_domains: [other.test, ").contains("other.test"));
        assert!(error("listen:", "lissten:").contains("lissten"));
        assert!(error("reply-*@in.", "reply-*@bounces.").contains("only receives bounces"));
        assert!(error("reply-*@in.", "re*ply-*@in.").contains("must look like"));
        assert!(error("      app: shop", "      app: other").contains("no app 'other'"));
    }

    #[test]
    fn loopback_may_skip_tls() {
        Config::parse(&EXAMPLE.replacen("https://shop.example.test", "http://127.0.0.1:9", 1))
            .unwrap();
        assert!(is_loopback("[::1]") && !is_loopback("127.0.0.1.example.test"));
    }

    #[test]
    fn routes() {
        let matches = |pattern: &str, address| {
            let (address_, app) = (pattern.into(), "shop".into());
            Route {
                address: address_,
                app,
            }
            .matches(address)
        };
        assert!(matches("r-*@in.example.test", "R-Abc@IN.example.test"));
        assert!(matches("*@in.example.test", "anything@in.example.test"));
        assert!(matches("help@in.example.test", "help@in.example.test"));
        assert!(!matches("r-*@in.example.test", "x-r-a@in.example.test"));
        assert!(!matches("r-*@in.example.test", "r-a@example.test"));
        assert!(!matches("ab*ba@in.example.test", "aba@in.example.test"));
        assert!(!matches("help@in.example.test", "help"));
    }

    #[test]
    fn domains() {
        assert!(is_domain("a-b.example.test"));
        for bad in [
            "",
            "localhost",
            "Example.test",
            "a..test",
            "-a.test",
            "a_b.test",
            "a.test.",
        ] {
            assert!(!is_domain(bad), "{bad}");
        }
    }
}
