//! Normalisation of Windows Event XML. Only System metadata is retained.
use crate::Event;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::io::{self, BufRead};

pub const MAX_RECORD_BYTES: usize = 32 * 1024;
pub const MAX_XML_BYTES: usize = 256 * 1024;
pub const MAX_RULE_BYTES: usize = 512 * 1024;

/// Read one JSONL record without allocating unbounded memory. Returns false on EOF.
pub fn read_record<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
) -> io::Result<bool> {
    out.clear();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(!out.is_empty());
        }
        let end = chunk
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(chunk.len());
        if out.len().saturating_add(end) > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "registo excede limite de bytes",
            ));
        }
        out.extend_from_slice(&chunk[..end]);
        let finished = chunk[end - 1] == b'\n';
        reader.consume(end);
        if finished {
            return Ok(true);
        }
    }
}

#[derive(Deserialize)]
#[serde(rename = "Event")]
struct WindowsEvent {
    #[serde(rename = "System")]
    system: System,
}
#[derive(Deserialize)]
struct System {
    #[serde(rename = "Provider")]
    provider: Provider,
    #[serde(rename = "EventID")]
    event_id: u32,
    #[serde(rename = "EventRecordID")]
    record_id: u64,
    #[serde(rename = "Channel")]
    channel: String,
    #[serde(rename = "TimeCreated")]
    time: TimeCreated,
}
#[derive(Deserialize)]
struct Provider {
    #[serde(rename = "@Name")]
    name: String,
}
#[derive(Deserialize)]
struct TimeCreated {
    #[serde(rename = "@SystemTime")]
    system_time: DateTime<Utc>,
}

/// No EventData, UserData, command lines or message text are retained.
pub fn normalize_windows_xml(xml: &str, endpoint_id: &str) -> Result<Event, String> {
    if xml.len() > MAX_XML_BYTES {
        return Err("XML acima do limite".into());
    }
    // Reject DTDs/entities rather than attempting to resolve untrusted external content.
    if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        return Err("DTD/entidade XML não permitida".into());
    }
    // Serde may accept a different root name; require a genuine Event root.
    let mut reader = quick_xml::Reader::from_str(xml);
    loop {
        match reader
            .read_event()
            .map_err(|e| format!("XML Windows inválido: {e}"))?
        {
            quick_xml::events::Event::Start(e) if e.local_name().as_ref() == b"Event" => break,
            quick_xml::events::Event::Decl(_) | quick_xml::events::Event::Comment(_) => {}
            quick_xml::events::Event::Text(t) if t.as_ref().iter().all(u8::is_ascii_whitespace) => {
            }
            _ => return Err("raiz XML deve ser Event".into()),
        }
    }
    let raw: WindowsEvent =
        quick_xml::de::from_str(xml).map_err(|e| format!("XML Windows inválido: {e}"))?;
    let s = raw.system;
    if s.channel.trim().is_empty()
        || s.provider.name.trim().is_empty()
        || s.record_id == 0
        || s.channel.contains(':')
        || s.provider.name.contains(':')
    {
        return Err("metadados Windows incompletos".into());
    }
    // Keep numeric event types stable; only the two existing Security aliases use
    // exact channel + provider identity. Rules also match the full source.
    let typ = match (s.channel.as_str(), s.provider.name.as_str(), s.event_id) {
        ("Security", "Microsoft-Windows-Security-Auditing", 4625) => {
            "windows.security.logon_failure".to_owned()
        }
        ("Security", "Microsoft-Windows-Security-Auditing", 4624) => {
            "windows.security.logon_success".to_owned()
        }
        _ => format!("windows.event.{}", s.event_id),
    };
    let event = Event {
        schema_version: 1,
        event_id: format!(
            "{}:{}:{}",
            s.channel,
            s.record_id,
            s.time.system_time.to_rfc3339()
        ),
        endpoint_id: endpoint_id.to_owned(),
        source: format!("{}:{}", s.channel, s.provider.name),
        timestamp_utc: s.time.system_time,
        event_type: typ,
        health: None,
    };
    event.validate()?;
    Ok(event)
}

/// Native capture additionally checks that the returned channel is the subscribed
/// channel. This is not cryptographic source attestation for imported XML.
pub fn normalize_windows_xml_in_channel(
    xml: &str,
    endpoint_id: &str,
    subscribed_channel: &str,
) -> Result<Event, String> {
    let event = normalize_windows_xml(xml, endpoint_id)?;
    let source_channel = event.source.split_once(':').map(|(channel, _)| channel);
    if !source_channel.is_some_and(|channel| channel.eq_ignore_ascii_case(subscribed_channel)) {
        return Err("canal do evento difere do canal subscrito".into());
    }
    Ok(event)
}

#[cfg(windows)]
pub mod windows;

pub mod files;

/// Bounded, single-channel bookmark XML; no EventData or user fields.
/// The OS produces this cursor; validating its shape is not authentication.
pub const MAX_BOOKMARK_BYTES: usize = 4096;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BookmarkList {
    #[serde(rename = "Bookmark")]
    entries: Vec<BookmarkEntry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BookmarkEntry {
    #[serde(rename = "@Channel")]
    channel: String,
    #[serde(rename = "@RecordId")]
    record_id: u64,
    #[serde(rename = "@IsCurrent")]
    current: String,
}
pub fn bookmark_record(xml: &str, channel: &str) -> Result<u64, String> {
    if xml.is_empty()
        || xml.len() > MAX_BOOKMARK_BYTES
        || xml.contains('\0')
        || xml.contains("<!DOCTYPE")
        || xml.contains("<!ENTITY")
    {
        return Err("bookmark XML inválido ou acima do limite".into());
    }
    let mut reader = quick_xml::Reader::from_str(xml);
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            quick_xml::events::Event::Start(e) if e.name().as_ref() == b"BookmarkList" => break,
            quick_xml::events::Event::Decl(_) => {}
            quick_xml::events::Event::Text(t) if t.as_ref().iter().all(u8::is_ascii_whitespace) => {
            }
            _ => return Err("raiz de bookmark inválida".into()),
        }
    }
    // Consume the complete root, then require EOF. A second root or any
    // unexpected payload cannot be silently ignored by the deserializer.
    let mut depth = 1u8;
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            quick_xml::events::Event::Start(e)
                if depth == 1 && e.name().as_ref() == b"Bookmark" =>
            {
                depth = 2
            }
            quick_xml::events::Event::Empty(e)
                if depth == 1 && e.name().as_ref() == b"Bookmark" => {}
            quick_xml::events::Event::End(e) if depth == 2 && e.name().as_ref() == b"Bookmark" => {
                depth = 1
            }
            quick_xml::events::Event::End(e)
                if depth == 1 && e.name().as_ref() == b"BookmarkList" =>
            {
                depth = 0
            }
            quick_xml::events::Event::Text(t) if t.as_ref().iter().all(u8::is_ascii_whitespace) => {
            }
            quick_xml::events::Event::Eof if depth == 0 => break,
            _ => return Err("estrutura de bookmark inválida".into()),
        }
    }
    let parsed: BookmarkList = quick_xml::de::from_str(xml).map_err(|e| e.to_string())?;
    if parsed.entries.len() != 1 {
        return Err("bookmark tem de representar um único canal".into());
    }
    let entry = &parsed.entries[0];
    if !entry.channel.eq_ignore_ascii_case(channel)
        || entry.record_id == 0
        || !(entry.current.eq_ignore_ascii_case("true") || entry.current == "1")
    {
        return Err("bookmark não corresponde ao canal/posição atual".into());
    }
    Ok(entry.record_id)
}
pub fn windows_record_id(event: &Event, channel: &str) -> Result<u64, String> {
    let source = event
        .source
        .split_once(':')
        .ok_or("origem Windows inválida")?;
    let (id_channel, rest) = event
        .event_id
        .split_once(':')
        .ok_or("ID Windows inválido")?;
    let (record, timestamp) = rest.split_once(':').ok_or("ID Windows inválido")?;
    if !source.0.eq_ignore_ascii_case(channel)
        || !id_channel.eq_ignore_ascii_case(channel)
        || timestamp != event.timestamp_utc.to_rfc3339()
    {
        return Err("evento não corresponde ao canal/ID Windows".into());
    }
    let record: u64 = record.parse().map_err(|_| "RecordID inválido")?;
    if record == 0 {
        return Err("RecordID inválido".into());
    }
    Ok(record)
}
