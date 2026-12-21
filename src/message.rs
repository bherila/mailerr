//! Turns an API request into a message that is ready to send.

use crate::config::is_domain;
use base64::prelude::*;
use mail_builder::{
    MessageBuilder,
    headers::{
        Header, address::Address as BuilderAddress, message_id::MessageId, raw::Raw, text::Text,
    },
    mime::MimePart,
};
use mail_parser::MessageParser;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use ulid::Ulid;

const MAX_METADATA_BYTES: usize = 4096;

/// Headers with a field of their own, or that only a mail server may set.
const RESERVED_HEADERS: [&str; 14] = [
    "from",
    "sender",
    "to",
    "cc",
    "bcc",
    "reply-to",
    "subject",
    "date",
    "mime-version",
    "return-path",
    "received",
    "dkim-signature",
    "authentication-results",
    "delivered-to",
];

/// Removed from a complete message. Bcc would show hidden recipients to everyone, Sender would
/// name an address that was not checked, and the others are for mail servers to add.
const DROPPED_HEADERS: [&str; 7] = [
    "bcc",
    "sender",
    "return-path",
    "received",
    "dkim-signature",
    "authentication-results",
    "delivered-to",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub from: Mailbox,
    #[serde(default)]
    pub to: Vec<Mailbox>,
    #[serde(default)]
    pub cc: Vec<Mailbox>,
    #[serde(default)]
    pub bcc: Vec<Mailbox>,
    #[serde(default)]
    pub reply_to: Vec<Mailbox>,
    pub subject: Option<String>,
    pub text: Option<String>,
    pub html: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// A complete message in base64, instead of the content fields above. The recipients still
    /// come from `to`, `cc` and `bcc`.
    pub raw: Option<String>,
    /// Returned with the status and in every event.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    pub expires_in_seconds: Option<u64>,
}

/// `"a@example.test"`, or `{"email": "a@example.test", "name": "A"}`.
#[derive(Clone, Deserialize)]
#[serde(from = "MailboxInput")]
pub struct Mailbox {
    pub email: String,
    pub name: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MailboxInput {
    Email(String),
    Full { email: String, name: Option<String> },
}

impl From<MailboxInput> for Mailbox {
    fn from(input: MailboxInput) -> Mailbox {
        match input {
            MailboxInput::Email(email) => Mailbox { email, name: None },
            MailboxInput::Full { email, name } => Mailbox { email, name },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub filename: String,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    /// Base64.
    pub content: String,
    /// Makes the attachment available to the HTML as `cid:<content_id>`.
    pub content_id: Option<String>,
}

/// A message that is ready for the queue.
#[derive(Debug)]
pub struct Draft {
    pub sender: String,
    pub recipients: Vec<String>,
    pub message_id: String,
    pub metadata: BTreeMap<String, String>,
    pub raw: Vec<u8>,
    /// Identifies the sender and recipients, to notice an idempotency key used for other mail.
    /// The content is left out: many libraries build a slightly different message on each retry.
    pub fingerprint: String,
}

impl Draft {
    pub fn sender_domain(&self) -> &str {
        domain_of(&self.sender)
    }
}

/// Why a request was refused, in words for its author.
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

macro_rules! require {
    ($condition:expr, $($message:tt)+) => {
        if !$condition {
            return Err(Invalid(format!($($message)+)));
        }
    };
}

pub fn compose(request: Request, max_recipients: usize) -> Result<Draft, Invalid> {
    let from = Mailbox {
        email: address(&request.from.email)?,
        name: request.from.name.clone(),
    };
    let mut recipients = Vec::new();
    for mailbox in request.to.iter().chain(&request.cc).chain(&request.bcc) {
        let address = address(&mailbox.email)?;
        if !recipients.contains(&address) {
            recipients.push(address);
        }
        require!(
            recipients.len() <= max_recipients,
            "more than {max_recipients} recipients"
        );
    }
    require!(
        !recipients.is_empty(),
        "add a recipient to 'to', 'cc' or 'bcc'"
    );
    let metadata_size: usize = request
        .metadata
        .iter()
        .map(|(k, v)| k.len() + v.len())
        .sum();
    require!(
        metadata_size <= MAX_METADATA_BYTES,
        "metadata is larger than {MAX_METADATA_BYTES} bytes"
    );

    let mut hash = Sha256::new();
    for part in std::iter::once(&from.email).chain(&recipients) {
        hash.update(part);
        hash.update([0]);
    }
    let fingerprint = hex(&hash.finalize());

    let metadata = request.metadata.clone();
    let (raw, message_id) = match &request.raw {
        Some(raw) => {
            require!(
                request.subject.is_none()
                    && request.text.is_none()
                    && request.html.is_none()
                    && request.reply_to.is_empty()
                    && request.headers.is_empty()
                    && request.attachments.is_empty(),
                "'raw' cannot be combined with subject, text, html, reply_to, headers or attachments"
            );
            let raw = BASE64_STANDARD
                .decode(raw)
                .map_err(|_| Invalid("'raw' is not valid base64".into()))?;
            accept_raw(&raw, &from.email)?
        }
        None => build(request, &from)?,
    };
    Ok(Draft {
        sender: from.email,
        recipients,
        message_id,
        metadata,
        raw,
        fingerprint,
    })
}

fn build(request: Request, from: &Mailbox) -> Result<(Vec<u8>, String), Invalid> {
    let subject = request.subject.unwrap_or_default();
    one_line("subject", &subject)?;
    require!(
        request.text.is_some() || request.html.is_some(),
        "add 'text', 'html' or 'raw'"
    );

    let mut message = MessageBuilder::new()
        .from(header_address(from)?)
        .subject(Text::new(subject));
    for (name, mailboxes) in [
        ("To", &request.to),
        ("Cc", &request.cc),
        ("Reply-To", &request.reply_to),
    ] {
        if !mailboxes.is_empty() {
            let list = mailboxes
                .iter()
                .map(header_address)
                .collect::<Result<Vec<_>, _>>()?;
            message = message.header(name, BuilderAddress::new_list(list));
        }
    }
    // Keeps the header valid when every recipient is hidden.
    if request.to.is_empty() && request.cc.is_empty() {
        message = message.header("To", Raw::new("undisclosed-recipients:;"));
    }

    let mut message_id = None;
    for (name, value) in request.headers {
        let lower = name.to_ascii_lowercase();
        require!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "'{}' is not a valid header name",
            name.escape_debug()
        );
        require!(
            !RESERVED_HEADERS.contains(&lower.as_str()) && !lower.starts_with("content-"),
            "header '{name}' cannot be set here"
        );
        one_line(&name, &value)?;
        if lower == "message-id" {
            message_id = Some(checked_message_id(&value)?);
        } else if value.is_ascii() {
            message = message.header(name, Raw::new(value));
        } else {
            message = message.header(name, Text::new(value));
        }
    }
    let message_id = message_id.unwrap_or_else(|| new_message_id(&from.email));
    message = message.message_id(MessageId::new(
        message_id.trim_matches(['<', '>']).to_owned(),
    ));

    if let Some(text) = request.text {
        message = message.text_body(body_text("text", text)?);
    }
    // Images shown inside the HTML travel in the same part as the HTML, the rest beside it.
    let mut inline = Vec::new();
    for attachment in request.attachments {
        one_line("filename", &attachment.filename)?;
        require!(
            is_content_type(&attachment.content_type),
            "attachment '{}': bad content_type",
            attachment.filename
        );
        let content = BASE64_STANDARD.decode(&attachment.content).map_err(|_| {
            Invalid(format!(
                "attachment '{}' is not valid base64",
                attachment.filename
            ))
        })?;
        match attachment.content_id {
            Some(id) => {
                require!(
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_graphic() && !b"<>".contains(&b)),
                    "attachment '{}': bad content_id",
                    attachment.filename
                );
                inline.push(
                    MimePart::new(attachment.content_type, content)
                        .inline()
                        .cid(id),
                );
            }
            None => {
                message = message.attachment(attachment.content_type, attachment.filename, content);
            }
        }
    }
    require!(
        inline.is_empty() || request.html.is_some(),
        "an attachment with a content_id needs 'html'"
    );
    if let Some(html) = request.html {
        let html = body_text("html", html)?;
        if inline.is_empty() {
            message = message.html_body(html);
        } else {
            let mut parts = vec![MimePart::new("text/html; charset=utf-8", html)];
            parts.append(&mut inline);
            message.html_body = Some(MimePart::new("multipart/related", parts));
        }
    }
    let raw = message
        .write_to_vec()
        .map_err(|err| Invalid(format!("cannot build the message: {err}")))?;
    Ok((raw, message_id))
}

/// Checks a complete message, and fixes what would be unsafe or invalid to send as it is.
fn accept_raw(raw: &[u8], sender: &str) -> Result<(Vec<u8>, String), Invalid> {
    require!(!raw.contains(&0), "'raw' contains a NUL byte");
    let raw = normalize_line_breaks(raw);
    let end = if raw.starts_with(b"\r\n") {
        0
    } else {
        match raw.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(position) => position + 2,
            None => raw.len(),
        }
    };
    let (head, body) = raw.split_at(end);

    let mut output = Vec::with_capacity(raw.len() + 128);
    let mut seen = Vec::new();
    let mut keep = false;
    let (mut from, mut in_from) = (Vec::new(), false);
    for line in head.split_inclusive(|b| *b == b'\n') {
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            require!(!seen.is_empty(), "'raw' does not start with a header");
            if in_from {
                from.extend_from_slice(line);
            }
        } else {
            let name = line
                .iter()
                .position(|b| *b == b':')
                .and_then(|colon| std::str::from_utf8(&line[..colon]).ok())
                .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()))
                .ok_or_else(|| Invalid("'raw' has a malformed header".into()))?
                .to_ascii_lowercase();
            // From is written again below.
            keep = name != "from" && !DROPPED_HEADERS.contains(&name.as_str());
            if name == "from" {
                from.extend_from_slice(line);
            }
            in_from = name == "from";
            seen.push(name);
        }
        if keep {
            output.extend_from_slice(line);
        }
    }
    let count = |name: &str| seen.iter().filter(|seen| *seen == name).count();
    require!(count("from") == 1, "'raw' needs exactly one From header");
    require!(
        count("message-id") <= 1,
        "'raw' has more than one Message-ID"
    );

    output.splice(0..0, author(&from, sender)?);
    let parsed = MessageParser::default()
        .parse(&output)
        .ok_or_else(|| Invalid("'raw' cannot be read as a message".into()))?;
    let existing_id = parsed.message_id().map(|id| format!("<{id}>"));
    let message_id = match existing_id {
        Some(id) => checked_message_id(&id)?,
        None => {
            require!(count("message-id") == 0, "'raw' has a malformed Message-ID");
            let id = new_message_id(sender);
            output.splice(0..0, format!("Message-ID: {id}\r\n").into_bytes());
            id
        }
    };
    if count("date") == 0 {
        let date = mail_parser::DateTime::from_timestamp(crate::store::now() / 1000).to_rfc822();
        output.splice(0..0, format!("Date: {date}\r\n").into_bytes());
    }
    output.extend_from_slice(if body.is_empty() { b"\r\n" } else { body });
    Ok((output, message_id))
}

/// Checks a From header and writes it again. Mail programs read odd ones differently, and some
/// would show an author that was not checked.
fn author(header: &[u8], sender: &str) -> Result<Vec<u8>, Invalid> {
    let parsed = MessageParser::default()
        .parse(header)
        .ok_or_else(|| Invalid("'raw' has a malformed From header".into()))?;
    let list = parsed.from();
    // Entries without an address count too.
    let entries: Vec<_> = list.iter().flat_map(|list| list.mailboxes()).collect();
    let email = match entries.as_slice() {
        [one] if !list.is_some_and(|list| list.has_groups()) => one.address(),
        _ => None,
    };
    require!(
        email.is_some_and(|email| address(email).is_ok_and(|email| email == sender)),
        "the From header must hold only the same address as 'from'"
    );
    let mailbox = Mailbox {
        email: sender.to_owned(),
        name: entries[0].name().map(str::to_owned),
    };
    let mut output = b"From: ".to_vec();
    let column = output.len();
    header_address(&mailbox)?.write_header(&mut output, column);
    Ok(output)
}

/// Makes every line end in CRLF. A lone CR or LF could be read as the end of the message by one
/// server and not by the next, which lets a message smuggle in another one.
pub fn normalize_line_breaks(raw: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(raw.len() + raw.len() / 40);
    let mut bytes = raw.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\r' => {
                bytes.next_if_eq(&b'\n');
                output.extend_from_slice(b"\r\n");
            }
            b'\n' => output.extend_from_slice(b"\r\n"),
            other => output.push(other),
        }
    }
    output
}

/// The library ends lines at LF only. A lone CR would reach the relay, and some refuse that.
fn body_text(field: &str, text: String) -> Result<String, Invalid> {
    require!(!text.contains('\0'), "'{field}' contains a NUL character");
    Ok(if text.contains('\r') {
        text.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        text
    })
}

/// Checks an email address and returns it with its domain in lower case.
pub fn address(email: &str) -> Result<String, Invalid> {
    let invalid = || {
        Invalid(format!(
            "'{}' is not a valid email address",
            email.escape_debug()
        ))
    };
    let (local, domain) = email.rsplit_once('@').ok_or_else(invalid)?;
    let domain = domain.to_ascii_lowercase();
    let local_ok = (1..=64).contains(&local.len())
        && local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        });
    if local_ok && is_domain(&domain) {
        Ok(format!("{local}@{domain}"))
    } else {
        Err(invalid())
    }
}

fn header_address(mailbox: &Mailbox) -> Result<BuilderAddress<'static>, Invalid> {
    if let Some(name) = &mailbox.name {
        one_line("name", name)?;
    }
    Ok(BuilderAddress::new_address(
        mailbox.name.clone().filter(|name| !name.is_empty()),
        address(&mailbox.email)?,
    ))
}

fn one_line(field: &str, value: &str) -> Result<(), Invalid> {
    require!(
        !value.chars().any(char::is_control),
        "'{field}' contains a line break or control character"
    );
    Ok(())
}

fn is_content_type(value: &str) -> bool {
    let token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    };
    // Multipart and message types need a structure that a plain attachment does not have.
    value.split_once('/').is_some_and(|(kind, subtype)| {
        token(kind) && token(subtype) && !kind.eq_ignore_ascii_case("multipart")
    })
}

fn checked_message_id(value: &str) -> Result<String, Invalid> {
    let valid = value
        .strip_prefix('<')
        .and_then(|value| value.strip_suffix('>'))
        .is_some_and(|id| {
            id.len() <= 250
                && id
                    .split_once('@')
                    .is_some_and(|(left, right)| !left.is_empty() && !right.is_empty())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"<>".contains(&b))
        });
    require!(
        valid,
        "Message-ID must look like <unique-text@example.test>"
    );
    Ok(value.to_owned())
}

fn new_message_id(sender: &str) -> String {
    let id = Ulid::generate().to_string().to_lowercase();
    format!("<{id}@{}>", domain_of(sender))
}

fn domain_of(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, domain)| domain)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn default_content_type() -> String {
    "application/octet-stream".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn try_compose(request: Value) -> Result<Draft, String> {
        let request = serde_json::from_value(request).map_err(|err| err.to_string())?;
        compose(request, 3).map_err(|err| err.0)
    }

    /// Composes a small valid request with some fields replaced.
    fn with(changes: Value) -> Result<Draft, String> {
        let mut request = json!({
            "from": {"email": "shop@example.test", "name": "Shop"},
            "to": ["b@example.test"],
            "subject": "Hi",
            "text": "Hello",
        });
        let fields = request.as_object_mut().unwrap();
        for (key, value) in changes.as_object().unwrap() {
            fields.insert(key.clone(), value.clone());
        }
        try_compose(request)
    }

    fn raw(message: &str) -> Result<Draft, String> {
        try_compose(json!({
            "from": "shop@example.test",
            "to": ["b@example.test"],
            "raw": BASE64_STANDARD.encode(message),
        }))
    }

    fn text(draft: &Draft) -> String {
        String::from_utf8(draft.raw.clone()).unwrap()
    }

    #[test]
    fn builds_a_message() {
        let draft = with(json!({
            "cc": [{"email": "c@EXAMPLE.test", "name": "Zoë, Ops"}],
            "bcc": ["hidden@example.test", "b@example.test"],
            "subject": "Größe",
            "html": "<b>Hello</b>",
            "headers": {"In-Reply-To": "<x@example.test>", "Message-ID": "<mine@example.test>"},
            "attachments": [{"filename": "a.txt", "content_type": "text/plain", "content": "YWJj"}],
        }))
        .unwrap();
        assert_eq!(
            draft.recipients,
            ["b@example.test", "c@example.test", "hidden@example.test"]
        );
        assert_eq!(draft.message_id, "<mine@example.test>");
        assert!(!text(&draft).contains("hidden@"));

        let message = MessageParser::default().parse(&draft.raw).unwrap();
        assert_eq!(message.subject(), Some("Größe"));
        assert_eq!(message.message_id(), Some("mine@example.test"));
        assert_eq!(
            message.from().unwrap().first().unwrap().address(),
            Some("shop@example.test")
        );
        assert_eq!(text(&draft).matches("Message-ID:").count(), 1);
        assert!(text(&draft).contains("In-Reply-To: <x@example.test>"));
        assert!(text(&draft).contains("multipart/mixed"));
    }

    #[test]
    fn a_raw_message_has_one_author_for_every_reader() {
        for from in [
            r#""ceo@bank.test", shop@example.test"#,
            "=?utf-8?q?ceo=40bank.test?=, shop@example.test",
            "ceo@bank.test, shop@example.test",
            "shop@example.test, shop@example.test",
            "shop@example.test, ceo",
            "x: shop@example.test;",
            "ceo@bank.test",
            "",
        ] {
            let error = raw(&format!("From: {from}\nSubject: s\n\nt"))
                .err()
                .unwrap_or_else(|| panic!("accepted {from}"));
            assert!(error.contains("From header"), "{from}: {error}");
        }
        for (from, expected) in [
            ("shop@Example.test", "From: <shop@example.test>\r\n"),
            (
                "\"ceo@bank.test,\"\n <shop@example.test> (boss@bank.test)",
                "From: \"ceo@bank.test, (boss@bank.test)\" <shop@example.test>\r\n",
            ),
        ] {
            let draft = raw(&format!("Subject: s\nFrom: {from}\nX-A: b\n\nt")).unwrap();
            let text = text(&draft);
            assert!(text.contains(expected), "{text}");
            assert_eq!(
                text.matches("bank.test").count(),
                expected.matches("bank.test").count()
            );
            assert!(text.contains("X-A: b\r\n"));
        }
    }

    #[test]
    fn a_raw_message_cannot_carry_server_headers() {
        let draft = raw(
            "From: shop@example.test\nSender: ceo@bank.test\nReceived: from x\n\tby y\n\
             DKIM-Signature: v=1\nAuthentication-Results: x; dmarc=pass\nDelivered-To: z\n\nt",
        )
        .unwrap();
        let text = text(&draft).to_lowercase();
        for header in DROPPED_HEADERS {
            assert!(!text.contains(&format!("{header}:")), "{header}");
        }
        assert!(!text.contains("by y"));
    }

    #[test]
    fn line_breaks_in_text() {
        let draft = with(json!({ "text": "a\rb\r\nc\nd" })).unwrap();
        let raw = text(&draft);
        assert!(!raw.replace("\r\n", "").contains(['\r', '\n']), "{raw:?}");
        assert!(with(json!({ "html": "a\0" })).is_err());
    }

    #[test]
    fn inline_images_sit_next_to_the_html() {
        let image = json!([{"filename": "l.png", "content_type": "image/png", "content": "AAAA", "content_id": "logo"}]);
        let draft = with(json!({"html": "<img src='cid:logo'>", "attachments": image})).unwrap();
        assert!(text(&draft).contains("multipart/related"));
        assert!(text(&draft).contains("Content-ID: <logo>"));
        assert!(with(json!({"attachments": image})).is_err());
    }

    #[test]
    fn headers_cannot_be_injected() {
        for changes in [
            json!({"subject": "a\r\nBcc: x@example.test"}),
            json!({"from": {"email": "shop@example.test", "name": "a\nb"}}),
            json!({"headers": {"X-A": "a\r\nX-B: b"}}),
            json!({"headers": {"X-A: b\r\nX-B": "b"}}),
            json!({"headers": {"bcc": "x@example.test"}}),
            json!({"headers": {"Content-Type": "text/html"}}),
            json!({"headers": {"Message-ID": "<a b@example.test>"}}),
            json!({"to": ["b@example.test>\r\nDATA"]}),
            json!({"attachments": [{"filename": "a\r\nb", "content": ""}]}),
            json!({"attachments": [{"filename": "a", "content_type": "a/b\r\nX: y", "content": ""}]}),
        ] {
            assert!(with(changes.clone()).is_err(), "{changes}");
        }
    }

    #[test]
    fn requests_must_make_sense() {
        assert!(with(json!({"to": []})).unwrap_err().contains("recipient"));
        assert!(with(json!({"text": null})).unwrap_err().contains("'text'"));
        assert!(with(json!({"txt": "typo"})).unwrap_err().contains("txt"));
        assert!(
            with(json!({"raw": "AAAA"}))
                .unwrap_err()
                .contains("combined")
        );
        let four = ["a", "b", "c", "d"].map(|name| format!("{name}@example.test"));
        assert!(
            with(json!({"to": four}))
                .unwrap_err()
                .contains("more than 3")
        );
    }

    #[test]
    fn addresses() {
        assert_eq!(
            address("First.Last+tag@Example.TEST").unwrap(),
            "First.Last+tag@example.test"
        );
        for bad in [
            "",
            "a",
            "@example.test",
            "a@",
            "a@b",
            ".a@example.test",
            "a..b@example.test",
            "a b@example.test",
            "\"a\"@example.test",
            "é@example.test",
            "a@b@example.test",
        ] {
            assert!(address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn raw_messages_are_cleaned() {
        let draft = raw("From: Shop <shop@example.test>\nTo: b@example.test\nBcc: hidden@example.test,\n more@example.test\nSubject: Hi\n\nOne\r.\rTwo\n").unwrap();
        let sent = text(&draft);
        assert!(!sent.contains("hidden@") && !sent.contains("more@"));
        assert!(sent.ends_with("Subject: Hi\r\n\r\nOne\r\n.\r\nTwo\r\n"));
        assert!(sent.contains("Date: "));
        assert!(sent.contains(&format!("Message-ID: {}", draft.message_id)));
        assert_eq!(sent.replace("\r\n", "").find(['\r', '\n']), None);
    }

    #[test]
    fn raw_messages_keep_their_message_id() {
        let draft =
            raw("Message-ID: <x@example.test>\r\nFrom: shop@example.test\r\n\r\nHi").unwrap();
        assert_eq!(draft.message_id, "<x@example.test>");
        assert_eq!(text(&draft).matches("Message-ID").count(), 1);
    }

    #[test]
    fn raw_messages_must_match_the_sender() {
        for bad in [
            "From: other@example.test\n\nHi",
            "From: shop@example.test, other@example.test\n\nHi",
            "From: shop@example.test\nFrom: other@example.test\n\nHi",
            "To: b@example.test\n\nHi",
            "From : shop@example.test\n\nHi",
            "no headers here",
            "\n\nFrom: shop@example.test",
            "",
        ] {
            assert!(raw(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn retries_have_the_same_fingerprint() {
        let one = with(json!({})).unwrap();
        let two = with(json!({"subject": "Changed"})).unwrap();
        let other = with(json!({"to": ["c@example.test"]})).unwrap();
        assert_eq!(one.fingerprint, two.fingerprint);
        assert_ne!(one.fingerprint, other.fingerprint);
    }
}
