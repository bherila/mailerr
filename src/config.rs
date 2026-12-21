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
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_message_bytes: 10 * 1024 * 1024,
            max_recipients: 50,
            min_free_disk_mb: 1024,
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
        Ok(())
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
    }

    #[test]
    fn loopback_may_skip_tls() {
        Config::parse(&EXAMPLE.replacen("https://shop.example.test", "http://127.0.0.1:9", 1))
            .unwrap();
        assert!(is_loopback("[::1]") && !is_loopback("127.0.0.1.example.test"));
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
