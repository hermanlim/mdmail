//! User-opened calendar links and files use the same instance handoff as mailto.
use std::path::PathBuf;

pub fn feed(raw: &str) -> Option<String> {
    let scheme = raw.split_once("://")?.0;
    if !(scheme.eq_ignore_ascii_case("webcal") || scheme.eq_ignore_ascii_case("webcals")) { return None; }
    let https = crate::cal_extra::normalize_feed_url(raw)?;
    let url = reqwest::Url::parse(&https).ok()?;
    url.host_str().filter(|_| url.username().is_empty() && url.password().is_none())?;
    Some(https)
}

pub fn calendar_file(raw: &str) -> Option<PathBuf> {
    if raw.chars().any(char::is_control) { return None; }
    let path = if raw.starts_with("file://") { reqwest::Url::parse(raw).ok()?.to_file_path().ok()? }
        else { PathBuf::from(raw) };
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    (path.is_absolute() && matches!(ext.as_str(), "ics" | "ical" | "ifb" | "icalendar")).then_some(path)
}

pub fn accepts(raw: &str) -> bool {
    crate::mailto::parse(raw).is_some() || feed(raw).is_some() || calendar_file(raw).is_some()
}

pub fn ask_before_open() -> bool {
    crate::settings::str_pref("protocolOpenMode", "active-session") == "new-tab"
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CalendarStatus { Unknown, Unregistered, Registered }

use std::sync::atomic::{AtomicU8, Ordering};

static CALENDAR_STATUS: AtomicU8 = AtomicU8::new(0);

pub fn calendar_status() -> CalendarStatus {
    match CALENDAR_STATUS.load(Ordering::Relaxed) {
        1 => CalendarStatus::Unregistered,
        2 => CalendarStatus::Registered,
        _ => CalendarStatus::Unknown,
    }
}

pub fn refresh_calendar_status() {
    let registered = crate::platform::macos::default_handler(true);
    CALENDAR_STATUS.store(if registered { 2 } else { 1 }, Ordering::Relaxed);
}

pub fn open_calendar_defaults() {
}

pub fn register_calendar() -> Result<String, String> {
    {
        let result = crate::platform::macos::set_default(true);
        refresh_calendar_status();
        result
    }
}

pub fn unregister_calendar() -> Result<String, String> {
    let result: Result<(), String> = Err("Choose another handler in macOS to change calendar link and file defaults.".into());
    refresh_calendar_status();
    result.map(|()| "Calendar link registration removed.".into())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_calendar_links_and_files_from_arbitrary_launch_targets() {
        assert_eq!(feed("WEBCAL://calendar.example/feed"), Some("https://calendar.example/feed".into()));
        assert!(!accepts("webcal://name:pass@calendar.example/feed"));
        assert!(!accepts("https://calendar.example/feed.ics"));
        assert!(!accepts("relative.ics"));
        assert!(accepts("mailto:alice@example.com"));
        assert!(accepts(&std::env::temp_dir().join("An Event.ICS").to_string_lossy()));
    }
}
