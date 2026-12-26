//! Read-only, time-bounded native Windows Event Log subscription.
//! No service installation, policy modification, blocking, or privileged commands.
use super::{MAX_BOOKMARK_BYTES, MAX_XML_BYTES, bookmark_record, normalize_windows_xml_in_channel};
use crate::Event;
use std::{
    io,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, HANDLE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        EventLog::{
            EVT_HANDLE, EvtClose, EvtCreateBookmark, EvtNext, EvtRender, EvtRenderBookmark,
            EvtRenderEventXml, EvtSubscribe, EvtSubscribeStartAfterBookmark,
            EvtSubscribeStartAtOldestRecord, EvtSubscribeStrict, EvtSubscribeToFutureEvents,
            EvtUpdateBookmark,
        },
        Threading::{CreateEventW, ResetEvent, WaitForSingleObject},
    },
};

struct KernelEvent(HANDLE);
impl Drop for KernelEvent {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct LogHandle(EVT_HANDLE);
impl Drop for LogHandle {
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}
fn winerr(operation: &str) -> String {
    format!("{operation}: {}", io::Error::last_os_error())
}
fn wide(value: &str) -> Result<Vec<u16>, String> {
    if value.is_empty() || value.contains('\0') {
        return Err("canal inválido".into());
    }
    Ok(value.encode_utf16().chain(Some(0)).collect())
}

fn render(record: &LogHandle, flags: u32, limit: usize) -> Result<String, String> {
    let mut used = 0;
    let mut properties = 0;
    // EvtRender returns required size in bytes. No unaligned byte buffer is passed.
    let result = unsafe {
        EvtRender(
            0,
            record.0,
            flags,
            0,
            null_mut(),
            &mut used,
            &mut properties,
        )
    };
    if result != 0
        || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
    {
        return Err(winerr("EvtRender size"));
    }
    if used == 0 || used as usize > limit || used % 2 != 0 {
        return Err("evento Windows excede limite de XML ou tamanho inválido".into());
    }
    let mut buffer = vec![0u16; used as usize / 2];
    let result = unsafe {
        EvtRender(
            0,
            record.0,
            flags,
            used,
            buffer.as_mut_ptr().cast(),
            &mut used,
            &mut properties,
        )
    };
    if result == 0 {
        return Err(winerr("EvtRender"));
    }
    if used as usize > buffer.len() * 2 || used % 2 != 0 {
        return Err("tamanho de XML inválido".into());
    }
    let units = &buffer[..used as usize / 2];
    let trimmed = units.strip_suffix(&[0]).unwrap_or(units);
    String::from_utf16(trimmed).map_err(|_| "XML Windows não é UTF-16 válido".into())
}

/// Listen for future records in one channel. The caller chooses a finite duration.
/// Errors stop the capture instead of silently ignoring gaps.
pub fn subscribe<F>(
    endpoint: &str,
    channel: &str,
    seconds: u64,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(Event) -> Result<(), String>,
{
    subscribe_with_ticks(endpoint, channel, seconds, |event| {
        if let Some(event) = event {
            on_event(event)?;
        }
        Ok(())
    })
}

pub fn subscribe_with_ticks<F>(
    endpoint: &str,
    channel: &str,
    seconds: u64,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(Option<Event>) -> Result<(), String>,
{
    subscribe_inner(endpoint, channel, seconds, Start::Future, |event| {
        on_event(event.map(|(event, _)| event))
    })
}

/// New, explicitly resumable mode: a new queue reads the oldest retained
/// records; a persisted bookmark resumes strictly after the committed record.
pub fn subscribe_resumable<F>(
    endpoint: &str,
    channel: &str,
    seconds: u64,
    previous: Option<&str>,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(Option<(Event, String)>) -> Result<(), String>,
{
    subscribe_inner(
        endpoint,
        channel,
        seconds,
        Start::Resume(previous),
        |event| match event {
            Some((event, Some(xml))) => on_event(Some((event, xml))),
            Some(_) => Err("evento sem bookmark".into()),
            None => on_event(None),
        },
    )
}
enum Start<'a> {
    Future,
    Resume(Option<&'a str>),
}
fn subscribe_inner<F>(
    endpoint: &str,
    channel: &str,
    seconds: u64,
    start: Start<'_>,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(Option<(Event, Option<String>)>) -> Result<(), String>,
{
    if !(1..=3600).contains(&seconds) {
        return Err("duração de 1 a 3600 segundos".into());
    }
    if endpoint.trim().is_empty()
        || endpoint.len() > 256
        || endpoint.chars().any(|c| c.is_control())
    {
        return Err("endpoint inválido".into());
    }
    let channel_wide = wide(channel)?;
    let query = wide("*")?;
    // A manual-reset event signals available records. Handles stay scoped to the subscription.
    let signal = KernelEvent(unsafe { CreateEventW(null(), 1, 0, null()) });
    if signal.0.is_null() {
        return Err(winerr("CreateEventW"));
    }
    let (origin, bookmark) = match start {
        Start::Future => (EvtSubscribeToFutureEvents, None),
        Start::Resume(previous) => {
            if let Some(xml) = previous {
                bookmark_record(xml, channel)?;
            }
            let wide_xml = previous.map(wide).transpose()?;
            let handle = LogHandle(unsafe {
                EvtCreateBookmark(wide_xml.as_ref().map_or(null(), |xml| xml.as_ptr()))
            });
            if handle.0 == 0 {
                return Err(winerr("EvtCreateBookmark"));
            }
            let origin = if previous.is_some() {
                EvtSubscribeStartAfterBookmark
            } else {
                EvtSubscribeStartAtOldestRecord
            };
            (origin, Some(handle))
        }
    };
    let sub = LogHandle(unsafe {
        EvtSubscribe(
            0,
            signal.0,
            channel_wide.as_ptr(),
            query.as_ptr(),
            if origin == EvtSubscribeStartAfterBookmark {
                bookmark.as_ref().map_or(0, |b| b.0)
            } else {
                0
            },
            null(),
            None,
            origin | EvtSubscribeStrict,
        )
    });
    if sub.0 == 0 {
        return Err(winerr("EvtSubscribe"));
    }
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        let millis = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(250) as u32;
        match unsafe { WaitForSingleObject(signal.0, millis) } {
            WAIT_TIMEOUT => {
                on_event(None)?;
                continue;
            }
            WAIT_OBJECT_0 => {}
            _ => return Err(winerr("WaitForSingleObject")),
        }
        // Clear first, then drain; a concurrent signal remains set for the next wait.
        if unsafe { ResetEvent(signal.0) } == 0 {
            return Err(winerr("ResetEvent"));
        }
        while Instant::now() < deadline {
            let mut handle: EVT_HANDLE = 0;
            let mut returned = 0;
            if unsafe { EvtNext(sub.0, 1, &mut handle, 0, 0, &mut returned) } == 0 {
                let error = io::Error::last_os_error();
                if matches!(error.raw_os_error(),Some(v) if v==ERROR_NO_MORE_ITEMS as i32||v==ERROR_TIMEOUT as i32)
                {
                    break;
                }
                return Err(format!("EvtNext: {error}"));
            }
            if returned != 1 || handle == 0 {
                return Err("EvtNext devolveu um registo inválido".into());
            }
            let record = LogHandle(handle);
            let xml = render(&record, EvtRenderEventXml, MAX_XML_BYTES)?;
            let event = normalize_windows_xml_in_channel(&xml, endpoint, channel)?;
            let cursor = if let Some(bookmark) = &bookmark {
                if unsafe { EvtUpdateBookmark(bookmark.0, record.0) } == 0 {
                    return Err(winerr("EvtUpdateBookmark"));
                }
                Some(render(bookmark, EvtRenderBookmark, MAX_BOOKMARK_BYTES)?)
            } else {
                None
            };
            on_event(Some((event, cursor)))?;
        }
    }
    Ok(())
}
