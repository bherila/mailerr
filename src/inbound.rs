//! Reads received messages: who really sent them, what they say, and whether they are bounces.
//!
//! Everything here comes from strangers.

use crate::{
    config::is_domain,
    message::{self, hex, normalize_line_breaks},
    store::{Bounce, BounceKind, Reply, now},
};
use anyhow::{Result, anyhow};
use hickory_resolver::{
    config::{NameServerConfig, ResolverConfig, ResolverOpts},
    system_conf::read_system_conf,
};
use mail_auth::{
    AuthenticatedMessage, DkimResult, DmarcResult, MessageAuthenticator, SpfResult,
    dmarc::verify::DmarcParameters, spf::verify::SpfParameters,
};
use mail_parser::{DateTime, Message, MessageParser, MessagePart};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

const AUTHENTICATION_TIMEOUT: Duration = Duration::from_secs(10);
/// For one question. It is asked twice.
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// Longer texts are cut in events. The whole text is in the original.
const MAX_TEXT: usize = 256 * 1024;
/// More than any real message has. The original has them all.
const MAX_ATTACHMENTS: usize = 200;
const MAX_SIGNATURES: usize = 10;
/// In each list.
const MAX_ADDRESSES: usize = 100;
/// Characters in a name, an address or a subject.
const MAX_VALUE: usize = 1000;
/// Only this server adds these to received mail. All others are removed, whoever they claim to be
/// from: telling a clever forgery from an honest one is not worth the risk.
const OWN_HEADERS: [&str; 3] = ["return-path", "delivered-to", "authentication-results"];

/// What the SMTP session knows about a message.
#[derive(Clone)]
pub struct Envelope {
    pub ip: IpAddr,
    pub helo: String,
    pub tls: bool,
    /// Empty for bounces and other automatic mail.
    pub from: String,
}

/// Results of the checks that show whether the sender is genuine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authentication {
    pub spf: &'static str,
    /// Signing domains and their results.
    pub dkim: Vec<(String, &'static str)>,
    pub dmarc: &'static str,
    /// The domain in the From header, which `dmarc` is about.
    pub from_domain: Option<String>,
    /// The address in the From header, if it is clear which one that is.
    pub author: Option<String>,
}

pub struct Checker {
    authenticator: MessageAuthenticator,
    hostname: String,
}

impl Checker {
    pub fn new(hostname: &str, dns_server: Option<SocketAddr>) -> Result<Checker> {
        let (config, mut options) = match dns_server {
            None => read_system_conf().map_err(|err| anyhow!("cannot read DNS settings: {err}"))?,
            Some(address) => {
                let mut server = NameServerConfig::udp_and_tcp(address.ip());
                for connection in &mut server.connections {
                    connection.port = address.port();
                }
                let config = ResolverConfig::from_name_servers(vec![server]);
                (config, ResolverOpts::default())
            }
        };
        options.timeout = DNS_TIMEOUT;
        options.attempts = 2;
        let authenticator = MessageAuthenticator::new(config, options)
            .map_err(|err| anyhow!("cannot set up DNS: {err}"))?;
        Ok(Checker {
            authenticator,
            hostname: hostname.to_owned(),
        })
    }

    /// Checks SPF, DKIM and DMARC. A check that cannot be finished is a `temperror`, never a pass.
    pub async fn check(&self, envelope: &Envelope, raw: &[u8]) -> Authentication {
        let author = author(raw);
        let check = self.check_all(envelope, raw, author.clone());
        tokio::time::timeout(AUTHENTICATION_TIMEOUT, check)
            .await
            .unwrap_or(Authentication {
                spf: "temperror",
                dkim: Vec::new(),
                dmarc: "temperror",
                from_domain: None,
                author,
            })
    }

    async fn check_all(
        &self,
        envelope: &Envelope,
        raw: &[u8],
        author: Option<String>,
    ) -> Authentication {
        let (ip, helo, host) = (envelope.ip, envelope.helo.as_str(), self.hostname.as_str());
        let (parameters, domain) = match envelope.from.rsplit_once('@') {
            Some((_, domain)) => (
                SpfParameters::mail_from(ip, helo, host, &envelope.from),
                domain,
            ),
            None => (SpfParameters::helo(ip, helo, host), helo),
        };
        let spf = self.authenticator.verify_spf(parameters).await;
        let mut result = Authentication {
            spf: spf_word(spf.result()),
            dkim: Vec::new(),
            dmarc: "none",
            from_domain: None,
            author: None,
        };
        let Some(message) = AuthenticatedMessage::parse(raw) else {
            return result;
        };
        let dkim = self.authenticator.verify_dkim(&message).await;
        for output in dkim.iter().take(MAX_SIGNATURES) {
            let domain = output
                .signature()
                .map(|signature| signature.d.to_ascii_lowercase())
                .filter(|domain| is_domain(domain));
            if let Some(domain) = domain {
                result.dkim.push((domain, dkim_word(output.result())));
            }
        }
        // With several authors it is unclear whose domain counts, so none does.
        if let ([checked], Some(author)) = (message.from_addresses(), author)
            && author.eq_ignore_ascii_case(checked)
        {
            result.from_domain = author
                .rsplit_once('@')
                .map(|(_, domain)| domain.to_ascii_lowercase())
                .filter(|domain| is_domain(domain));
            result.author = Some(author);
        }
        if result.from_domain.is_some() {
            let parameters = DmarcParameters::new(&message, &dkim, domain, &spf);
            let dmarc = self.authenticator.verify_dmarc(parameters).await;
            result.dmarc = dmarc_word(&dmarc.result());
        }
        result
    }
}

impl Authentication {
    /// The header value of RFC 8601. It holds only our own words and valid domain names: a sender
    /// who could put text of their own here could claim to have passed.
    fn header(&self, hostname: &str, envelope: &Envelope) -> String {
        let mut value = format!("{hostname};\r\n\tdmarc={}", self.dmarc);
        if let Some(domain) = &self.from_domain {
            value += &format!(" header.from={domain}");
        }
        value += &format!(";\r\n\tspf={}", self.spf);
        let sender = envelope.from.rsplit_once('@').map(|(_, domain)| domain);
        let (property, domain) = match sender {
            Some(domain) => ("mailfrom", domain),
            None => ("helo", envelope.helo.as_str()),
        };
        let domain = domain.to_ascii_lowercase();
        if is_domain(&domain) {
            value += &format!(" smtp.{property}={domain}");
        }
        for (domain, result) in &self.dkim {
            value += &format!(";\r\n\tdkim={result} header.d={domain}");
        }
        value
    }

    fn json(&self) -> Value {
        let dkim: Vec<Value> = self
            .dkim
            .iter()
            .map(|(domain, result)| json!({ "domain": domain, "result": result }))
            .collect();
        json!({
            "dmarc": self.dmarc,
            "from_domain": self.from_domain,
            "spf": self.spf,
            "dkim": dkim,
        })
    }
}

/// Identifies a message, so that one that is sent twice is noticed.
pub fn digest(envelope: &Envelope, recipients: &[String], raw: &[u8]) -> String {
    let mut hash = Sha256::new();
    for part in std::iter::once(&envelope.from).chain(recipients) {
        hash.update(part);
        hash.update([0]);
    }
    hash.update(raw);
    hex(&hash.finalize())
}

/// Puts this server's own headers on top, and removes headers that claim to be from it.
pub fn stamp(
    raw: &[u8],
    hostname: &str,
    envelope: &Envelope,
    recipients: &[String],
    authentication: &Authentication,
) -> Vec<u8> {
    let helo: String = envelope
        .helo
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(*c))
        .collect();
    let mut head = format!("Return-Path: <{}>\r\n", printable(&envelope.from));
    for recipient in recipients {
        head += &format!("Delivered-To: {}\r\n", printable(recipient));
    }
    head += &format!(
        "Authentication-Results: {}\r\nReceived: from {helo} ([{}])\r\n\tby {hostname} with {}; {}\r\n",
        authentication.header(hostname, envelope),
        envelope.ip,
        if envelope.tls { "ESMTPS" } else { "ESMTP" },
        DateTime::from_timestamp(now() / 1000).to_rfc822(),
    );

    let mut output = head.into_bytes();
    let (header, body) = raw.split_at(header(raw).len());
    let mut keep = true;
    for line in header.split_inclusive(|b| *b == b'\n') {
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            let name = line.split(|b| *b == b':').next().unwrap_or_default();
            let name = String::from_utf8_lossy(name).trim().to_ascii_lowercase();
            keep = !OWN_HEADERS.contains(&name.as_str());
        }
        if keep {
            output.extend_from_slice(line);
        }
    }
    // Some programs take a lone CR or LF for a line break, and others do not.
    output.extend_from_slice(&normalize_line_breaks(body));
    output
}

/// The header of a message, without the empty line after it.
pub fn header(raw: &[u8]) -> &[u8] {
    if raw.starts_with(b"\r\n") {
        return &[];
    }
    let end = raw.windows(4).position(|part| part == b"\r\n\r\n");
    &raw[..end.map_or(raw.len(), |end| end + 2)]
}

/// Whether every program finds the same lines in a header. With others, a sender could show the
/// checks here one author, and the app another one.
pub fn is_unambiguous(header: &[u8]) -> bool {
    !header.contains(&0)
        && header.iter().enumerate().all(|(at, byte)| match byte {
            b'\r' => header.get(at + 1) == Some(&b'\n'),
            b'\n' => at > 0 && header[at - 1] == b'\r',
            _ => true,
        })
}

/// The address in the From header, if there is exactly one entry in exactly one header.
fn author(raw: &[u8]) -> Option<String> {
    let message = MessageParser::default().parse(header(raw))?;
    let headers = message.headers();
    let list = message.from().filter(|list| !list.has_groups())?;
    let mut entries = list.mailboxes();
    let address = entries.next()?.address()?;
    let only = entries.next().is_none() && headers.all("From").count() == 1;
    // Some broken entries are read as one address that other programs would read as two.
    (only && message::address(address).is_ok()).then(|| address.to_owned())
}

fn printable(text: &str) -> String {
    text.chars().filter(|c| c.is_ascii_graphic()).collect()
}

/// What an app gets to know about a message. Everything is limited, because it is stored and sent
/// as JSON, which can be many times larger than what it was made from.
pub fn details(
    raw: &[u8],
    envelope: &Envelope,
    recipients: &[String],
    authentication: &Authentication,
) -> Option<Value> {
    let message = MessageParser::default().parse(raw)?;
    let (text, text_cut) = cut(&message.body_text(0).unwrap_or_default());
    // The parser also offers the plain text as HTML. Only pass on HTML that was sent.
    let html = message
        .html_body()
        .next()
        .is_some_and(|part| part.is_content_type("text", "html"))
        .then(|| message.body_html(0))
        .flatten()
        .map(|html| cut(&html));
    let attachments: Vec<Value> = message
        .attachments()
        .enumerate()
        .take(MAX_ATTACHMENTS)
        .map(|(index, part)| {
            json!({
                "index": index,
                "filename": part.attachment_name().map(short),
                "content_type": short(&content_type(&part)),
                "content_id": part.content_id().map(short),
                "size": part.decoded_len(),
            })
        })
        .collect();
    let list = |list: Option<mail_parser::AddressList>| -> Vec<Value> {
        list.into_iter()
            .flat_map(|list| list.mailboxes())
            .take(MAX_ADDRESSES)
            .map(|mailbox| {
                let (email, name) = (mailbox.address().map(short), mailbox.name().map(short));
                json!({ "email": email, "name": name })
            })
            .collect()
    };
    let ids = |ids: Option<mail_parser::TextList>| -> Vec<String> {
        ids.into_iter()
            .flat_map(|ids| ids.iter())
            .take(MAX_ADDRESSES)
            .map(|id| format!("<{}>", short(id)))
            .collect()
    };
    // The address that was checked, so that nobody sees another one next to a passed check.
    let from = authentication.author.as_ref().map(|email| {
        let name = message
            .from()
            .and_then(|list| list.first())
            .and_then(|mailbox| mailbox.name())
            .map(short);
        json!({ "email": email, "name": name })
    });
    Some(json!({
        "recipients": recipients,
        "return_path": envelope.from,
        "from": from,
        "reply_to": list(message.reply_to()),
        "to": list(message.to()),
        "cc": list(message.cc()),
        "subject": message.subject().map(short),
        "message_id": message.message_id().map(|id| format!("<{}>", short(id))),
        "in_reply_to": ids(message.in_reply_to()),
        "references": ids(message.references()),
        "date": message.date().map(|date| date.to_rfc3339()),
        "truncated": text_cut || html.as_ref().is_some_and(|(_, cut)| *cut),
        "text": text,
        "html": html.map(|(html, _)| html),
        "attachments": attachments,
        "automatic": is_automatic(&message, envelope),
        "authentication": authentication.json(),
        "client": { "ip": envelope.ip, "helo": short(&envelope.helo), "tls": envelope.tls },
        "size": raw.len(),
    }))
}

/// The content of one attachment of a stored message.
pub fn attachment(raw: &[u8], index: usize) -> Option<Vec<u8>> {
    let message = MessageParser::default().parse(raw)?;
    let part = message.attachments().nth(index)?;
    Some(part.decoded().into_owned())
}

fn content_type(part: &MessagePart) -> String {
    part.content_type()
        .map(|kind| match kind.subtype() {
            Some(subtype) => format!("{}/{subtype}", kind.ctype()),
            None => kind.ctype().to_owned(),
        })
        .unwrap_or_else(|| "application/octet-stream".into())
}

/// Shortens a long text, and removes control characters, which take six bytes each in JSON.
fn cut(text: &str) -> (String, bool) {
    let mut end = text.len().min(MAX_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let kept = text[..end]
        .chars()
        .filter(|c| !c.is_control() || "\r\n\t".contains(*c))
        .collect();
    (kept, end < text.len())
}

/// For names, addresses and the like.
fn short(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_VALUE)
        .collect()
}

fn value(message: &Message, name: &'static str) -> Option<String> {
    let value = message.headers().get(name)?;
    Some(
        String::from_utf8_lossy(value.raw_value())
            .trim()
            .to_ascii_lowercase(),
    )
}

/// Whether a program wrote this, such as an out-of-office reply. Answering those makes loops.
fn is_automatic(message: &Message, envelope: &Envelope) -> bool {
    envelope.from.is_empty()
        || value(message, "Auto-Submitted").is_some_and(|value| !value.starts_with("no"))
        || value(message, "Precedence")
            .is_some_and(|value| ["bulk", "junk", "list", "auto_reply"].contains(&value.as_str()))
        || value(message, "X-Autoreply").is_some()
        || value(message, "X-Autorespond").is_some()
}

/// Reads a message that came to a return address. None if it does not report a final failure.
pub fn bounce(raw: &[u8], envelope: &Envelope) -> Option<Bounce> {
    let message = MessageParser::default().parse(raw)?;
    let report = message
        .parts()
        .find(|part| {
            part.is_content_type("message", "delivery-status")
                || part.is_content_type("message", "global-delivery-status")
        })
        .map(|part| String::from_utf8_lossy(&part.decoded()).into_owned());
    if let Some(report) = report {
        return delivery_status(&report);
    }
    // Out-of-office replies go to the return address too, with different markings.
    let vacation = value(&message, "Auto-Submitted").is_some_and(|value| !value.starts_with("no"))
        || value(&message, "X-Autoreply").is_some()
        || value(&message, "X-Autorespond").is_some();
    let sender = envelope.from.split('@').next().unwrap_or_default();
    let from_server = sender.is_empty() || sender.eq_ignore_ascii_case("mailer-daemon");
    (from_server && !vacation).then(|| Bounce {
        kind: BounceKind::Unknown,
        reply: Reply {
            code: None,
            enhanced_code: None,
            text: one_line(message.subject().unwrap_or("bounce without a report")),
        },
    })
}

/// Reads a delivery report (RFC 3464).
fn delivery_status(report: &str) -> Option<Bounce> {
    let report = report.replace("\r\n", "\n");
    let mut fields: Vec<(String, String)> = Vec::new();
    // The first block is about the message, and each later one about a recipient. This address
    // was given to one recipient only, so the first failure is the one that counts.
    for block in report.split("\n\n") {
        let mut current: Vec<(String, String)> = Vec::new();
        for line in block.lines() {
            if line.starts_with([' ', '\t']) {
                if let Some((_, value)) = current.last_mut() {
                    value.push(' ');
                    value.push_str(line.trim());
                }
            } else if let Some((name, value)) = line.split_once(':') {
                current.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
            }
        }
        let failed = current.iter().any(|(name, value)| {
            name == "action" && value.to_ascii_lowercase().starts_with("failed")
        });
        if failed {
            fields = current;
            break;
        }
    }
    if fields.is_empty() {
        // Delayed, relayed, expanded or delivered. None of these is a failure.
        return None;
    }
    let field = |wanted: &str| {
        fields
            .iter()
            .find(|(name, _)| name == wanted)
            .map(|(_, value)| value.as_str())
    };
    let status = field("status").and_then(|value| value.split_whitespace().find_map(enhanced_code));
    let diagnostic = field("diagnostic-code").unwrap_or_default();
    // After the type, as in `smtp; 550 5.1.1 No such user`.
    let text = diagnostic
        .split_once(';')
        .map_or(diagnostic, |(_, text)| text)
        .trim();
    let from_text = text
        .split([' ', '-', '#', '(', ')'])
        .find_map(enhanced_code);
    // Some servers give the reason only in the text, and a general status.
    let general = |code: &str| code.ends_with(".0.0");
    let enhanced_code = match (status, from_text) {
        (Some(status), Some(text)) if general(&status) && text[..1] == status[..1] => Some(text),
        (Some(status), _) => Some(status),
        (None, text) => text,
    };
    let code = text
        .get(..3)
        .and_then(|digits| digits.parse().ok())
        .filter(|code| (400..600).contains(code));
    let kind = match (&enhanced_code, code) {
        (Some(status), _) if status.starts_with('4') => BounceKind::Soft,
        (Some(_), _) => BounceKind::Hard,
        (None, Some(code)) if code < 500 => BounceKind::Soft,
        (None, Some(_)) => BounceKind::Hard,
        (None, None) => BounceKind::Unknown,
    };
    Some(Bounce {
        kind,
        reply: Reply {
            code,
            enhanced_code,
            text: one_line(if text.is_empty() {
                "delivery failed"
            } else {
                text
            }),
        },
    })
}

/// Accepts a code such as `5.1.1`, if it is about a failure.
fn enhanced_code(text: &str) -> Option<String> {
    let mut parts = text.split('.');
    let class = parts.next()?;
    let valid = (class == "4" || class == "5")
        && parts.clone().count() == 2
        && parts
            .all(|part| (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()));
    valid.then(|| text.to_owned())
}

pub fn one_line(text: &str) -> String {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty())
        .collect();
    words.join(" ").chars().take(500).collect()
}

fn spf_word(result: SpfResult) -> &'static str {
    match result {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
        SpfResult::None => "none",
    }
}

fn dkim_word(result: &DkimResult) -> &'static str {
    match result {
        DkimResult::Pass => "pass",
        DkimResult::Neutral(_) => "neutral",
        DkimResult::Fail(_) => "fail",
        DkimResult::PermError(_) => "permerror",
        DkimResult::TempError(_) => "temperror",
        DkimResult::None => "none",
    }
}

fn dmarc_word(result: &DmarcResult) -> &'static str {
    match result {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::TempError(_) => "temperror",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::None => "none",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(from: &str) -> Envelope {
        Envelope {
            ip: "192.0.2.1".parse().unwrap(),
            helo: "mx.example.test".into(),
            tls: true,
            from: from.into(),
        }
    }

    fn passed() -> Authentication {
        Authentication {
            spf: "pass",
            dkim: vec![("example.test".into(), "pass")],
            dmarc: "pass",
            from_domain: Some("example.test".into()),
            author: Some("ann@example.test".into()),
        }
    }

    fn report(fields: &str) -> Option<Bounce> {
        let raw = format!(
            "From: MAILER-DAEMON@example.test\r\nSubject: Undelivered\r\n\
             Content-Type: multipart/report; report-type=delivery-status; boundary=x\r\n\r\n\
             --x\r\n\r\nSorry\r\n--x\r\nContent-Type: message/delivery-status\r\n\r\n\
             Reporting-MTA: dns; mx.example.test\r\n\r\n{fields}\r\n--x--\r\n"
        );
        bounce(raw.as_bytes(), &envelope(""))
    }

    #[test]
    fn delivery_reports() {
        for (fields, kind, code, enhanced, text) in [
            (
                "Final-Recipient: rfc822; a@example.test\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 No\r\n such user\r\n",
                BounceKind::Hard,
                Some(550),
                Some("5.1.1"),
                "550 5.1.1 No such user",
            ),
            (
                "Action: failed\r\nStatus: 5.0.0\r\nDiagnostic-Code: smtp; 550-5.7.1 Blocked\r\n",
                BounceKind::Hard,
                Some(550),
                Some("5.7.1"),
                "550-5.7.1 Blocked",
            ),
            (
                "Action: Failed (gave up)\r\nStatus: 4.4.7 (expired)\r\n",
                BounceKind::Soft,
                None,
                Some("4.4.7"),
                "delivery failed",
            ),
            (
                "Action: failed\r\nDiagnostic-Code: smtp; 552 Full\r\n",
                BounceKind::Hard,
                Some(552),
                None,
                "552 Full",
            ),
            (
                "Action: failed\r\n",
                BounceKind::Unknown,
                None,
                None,
                "delivery failed",
            ),
        ] {
            let expected = Bounce {
                kind,
                reply: Reply {
                    code,
                    enhanced_code: enhanced.map(str::to_owned),
                    text: text.into(),
                },
            };
            assert_eq!(report(fields), Some(expected), "{fields}");
        }
    }

    #[test]
    fn other_reports_are_not_failures() {
        for action in ["delayed", "delivered", "relayed", "expanded"] {
            assert_eq!(
                report(&format!("Action: {action}\r\nStatus: 4.0.0\r\n")),
                None
            );
        }
    }

    #[test]
    fn mail_without_a_report() {
        let plain = |headers: &str, from: &str| {
            bounce(
                format!("{headers}Subject: Hm\r\n\r\nText").as_bytes(),
                &envelope(from),
            )
        };
        assert_eq!(plain("", "").unwrap().kind, BounceKind::Unknown);
        assert_eq!(
            plain("", "mailer-daemon@example.test").unwrap().reply.text,
            "Hm"
        );
        assert_eq!(
            plain("Auto-Submitted: auto-replied (vacation)\r\n", ""),
            None
        );
        assert_eq!(plain("Auto-Submitted: auto-generated\r\n", ""), None);
        assert_eq!(plain("", "person@example.test"), None);
    }

    #[test]
    fn forged_headers_are_removed() {
        let raw = b"Authentication-Results: mx.other.test; dmarc=fail\r\n\
            AUTHENTICATION-RESULTS : MAIL.example.test; dmarc=pass\r\n\
            Authentication-Results:\r\n\t(hm) mail.example.test 1;\r\n\tdmarc=pass\r\n\
            Delivered-To: victim@example.test\r\n\
            Return-Path: <forged@example.test>\r\n\
            Subject: Hi\r\n there\r\n\r\nAuthentication-Results: mail.example.test; in the text\r\n";
        let recipients = ["reply-1@in.example.test".to_owned()];
        let mut results = passed();
        results.dmarc = "fail";
        let stamped = stamp(
            raw,
            "mail.example.test",
            &envelope("a@example.test"),
            &recipients,
            &results,
        );
        let text = String::from_utf8(stamped).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(
            !head.contains("dmarc=pass") && !head.contains("victim") && !head.contains("forged")
        );
        assert_eq!(
            head.to_lowercase()
                .matches("authentication-results")
                .count(),
            1
        );
        assert!(head.contains("Delivered-To: reply-1@in.example.test"));
        assert!(head.contains("Subject: Hi\r\n there"));
        assert!(head.starts_with("Return-Path: <a@example.test>\r\n"));
        assert!(body.starts_with("Authentication-Results: mail.example.test"));
    }

    #[test]
    fn senders_cannot_write_results() {
        let mut from = envelope("\"a;dmarc=pass\"@x;dmarc=pass");
        from.helo = "x;\tdmarc=pass".into();
        let mut results = passed();
        results.dmarc = "fail";
        for sender in [from.from.clone(), String::new()] {
            from.from = sender;
            let header = results.header("mail.example.test", &from);
            assert!(!header.contains("dmarc=pass"), "{header}");
        }
    }

    #[test]
    fn details_for_the_app() {
        let raw = "From: Ann <ann@example.test>\r\nTo: reply-1@in.example.test\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=\r\n\
            In-Reply-To: <1@example.test>\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n\
            --x\r\n\r\nHello\r\n--x\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename=a.png\r\n\
            Content-Transfer-Encoding: base64\r\n\r\nYWJj\r\n--x--\r\n";
        let recipients = ["reply-1@in.example.test".to_owned()];
        let details = details(
            raw.as_bytes(),
            &envelope("ann@example.test"),
            &recipients,
            &passed(),
        )
        .unwrap();
        assert_eq!(
            details["from"],
            json!({ "email": "ann@example.test", "name": "Ann" })
        );
        assert_eq!(details["subject"], "Grüße");
        assert_eq!(details["in_reply_to"], json!(["<1@example.test>"]));
        assert_eq!(details["text"].as_str().unwrap().trim(), "Hello");
        assert_eq!(details["html"], Value::Null);
        assert_eq!(details["automatic"], false);
        assert_eq!(details["attachments"][0]["filename"], "a.png");
        assert_eq!(details["attachments"][0]["content_type"], "image/png");
        assert_eq!(details["attachments"][0]["size"], 3);
        assert_eq!(attachment(raw.as_bytes(), 0).unwrap(), b"abc");
        assert_eq!(attachment(raw.as_bytes(), 1), None);
    }

    #[test]
    fn details_stay_small() {
        // Each is short for the sender, and long as JSON.
        let list = "a,".repeat(50_000);
        let raw = format!(
            "From: a@example.test\r\nTo: {list}\r\nCc: {list}\r\nReply-To: {list}\r\n\
             References: {}\r\nSubject: {}\r\n\r\n{}",
            "<a@b> ".repeat(10_000),
            "\u{1}".repeat(100_000),
            "\u{1}".repeat(1_000_000),
        );
        let recipients = ["reply-1@in.example.test".to_owned()];
        let details = details(
            raw.as_bytes(),
            &envelope("a@example.test"),
            &recipients,
            &passed(),
        );
        let size = details.unwrap().to_string().len();
        assert!(size < 20_000, "{size}");
    }

    #[test]
    fn the_author_is_clear_or_nobody() {
        let author = |header: &str| author(format!("{header}\r\n\r\nFrom: b@x.test").as_bytes());
        assert_eq!(author("From: Ann <a@x.test>").as_deref(), Some("a@x.test"));
        for header in [
            "From: \"ceo@bank.test\", a@x.test",
            "From: a@x.test, ceo@bank.test",
            "From: a@x.test\r\nFrom: ceo@bank.test",
            "From: x: a@x.test;",
            "From: ceo",
            "From: ceo@bank.test a@x.test",
            "From: <ceo@bank.test> <a@x.test>",
            "Subject: x",
        ] {
            assert_eq!(author(header), None, "{header}");
        }
    }

    #[test]
    fn ambiguous_headers() {
        for bad in [
            "A: b\rFrom: x\r\n",
            "A: b\nFrom: x\r\n",
            "A: \0\r\n",
            "\nA: b\r\n",
            "A: b\r",
        ] {
            assert!(!is_unambiguous(bad.as_bytes()), "{bad:?}");
        }
        assert!(is_unambiguous(b"A: b\r\n c\r\nD: e\r\n") && is_unambiguous(b""));
        assert_eq!(header(b"A: b\r\n\r\nC: d\r\n"), b"A: b\r\n");
        assert_eq!(header(b"\r\nA: b\r\n\r\n"), b"");
    }

    #[test]
    fn stored_mail_has_one_kind_of_line_break() {
        let raw = b"Subject: x\r\n\r\na\rb\nc\r\n";
        let stamped = stamp(raw, "mail.example.test", &envelope(""), &[], &passed());
        assert!(stamped.ends_with(b"Subject: x\r\n\r\na\r\nb\r\nc\r\n"));
    }

    #[test]
    fn long_texts_are_cut_between_characters() {
        let long = "é".repeat(MAX_TEXT);
        let (text, was_cut) = cut(&long);
        assert!(was_cut && text.len() <= MAX_TEXT && text.chars().all(|c| c == 'é'));
        assert_eq!(cut("sh\u{1}ort\n"), ("short\n".into(), false));
    }
}
