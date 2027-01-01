//! Test automation over loopback, enabled only when MDMAIL_AUTOMATION=1 (a test profile).
//! Listens on 127.0.0.1:<MDMAIL_AUTOMATION_PORT|8792> for one command per line; each line is
//! handed to the window's UI thread (`ui::post`) and answered from there. The window's own
//! commands are in `ui::window` (`screenshot PATH`, `shell`, `fold`, `theme`, `click`, `hover`,
//! `key`, `type`, `resize`, `folder`, `account`, `menu`); the others are here:
//!   pick PATH[|PATH...]  (answer the next file-open picker with these files instead of a dialog)
//!   save PATH / savepick PATH (answer the next save-file dialog with this path)
//!   rx-banners           (the open message's reader banners as JSON)
//!   rx-import PATH / rx-find TEXT / rx-destroy ID...  (test messages; only on the test account,
//!   and only in a build with `--features automation-writes`: release builds cannot write)
//!   notes | note-activate ACTION CONTEXT   (notifications are recorded, not shown, in automation
//!                        runs; activate takes the toast-click path)
//!   cache-clear | cache  (the body cache)
//!   update-check         (run the updater's check now)
//!   tray quit            (end the process)
//!   desk | tray click|open|new|check | window close | close-to-tray on|off | new-mail [N] [dnd]
//!   | reminder           (the window's, `window::system`: tray, badge and notifications are
//!                        inert here and only logged; new-mail and reminder are the demo's)
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

thread_local! {
    static PICK: std::cell::RefCell<Option<Vec<std::path::PathBuf>>> = const { std::cell::RefCell::new(None) };
    static SAVE: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Files for a file-open picker: the paths queued by the `pick` command when automation is on,
/// otherwise the native dialog.
pub fn pick_files() -> Option<Vec<std::path::PathBuf>> {
    pick_filtered_files("", &[])
}

/// A folder to upload: the first path queued by `pick` when automation is on, otherwise the native dialog.
pub fn pick_folder() -> Option<std::path::PathBuf> {
    if enabled() { return PICK.with(|p| p.borrow_mut().take()).and_then(|v| v.into_iter().next()); }
    rfd::FileDialog::new().pick_folder()
}

pub fn pick_filtered_files(filter: &str, exts: &[&str]) -> Option<Vec<std::path::PathBuf>> {
    if enabled() { return PICK.with(|p| p.borrow_mut().take()); }
    let mut d = rfd::FileDialog::new();
    if !exts.is_empty() { d = d.add_filter(filter, exts); }
    d.pick_files()
}

/// A save-as path: the one queued by the `save`/`savepick` command when automation is on
/// (none queued saves nothing, so no dialog opens), otherwise the native dialog.
pub fn save_file(name: &str, filter: &str, exts: &[&str]) -> Option<std::path::PathBuf> {
    if enabled() { return SAVE.with(|p| p.borrow_mut().take()); }
    let mut d = rfd::FileDialog::new().set_file_name(name);
    if !exts.is_empty() { d = d.add_filter(filter, exts); }
    d.save_file()
}

pub fn enabled() -> bool {
    // Only a throwaway test profile: the loopback listener has no authentication and must
    // never expose the real profile's window to other local processes.
    explicitly_enabled(std::env::var("MDMAIL_AUTOMATION").ok().as_deref())
        && !crate::profile::is_default(crate::profile::current())
}

fn explicitly_enabled(value: Option<&str>) -> bool { value == Some("1") }

#[cfg(test)]
#[test]
fn copy_code_automation_requires_the_explicit_automation_gate() {
    for value in [None, Some(""), Some("0"), Some("true"), Some(" 1")] { assert!(!explicitly_enabled(value)); }
    assert!(explicitly_enabled(Some("1")));
}

/// How long a client waits for a command's answer before it reads "timeout".
const ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Starts the listener on its own thread: each line goes to the window's UI thread, which
/// answers it ("timeout" after [`ANSWER_WAIT`]); `tray quit` ends the program.
pub fn listen() {
    let port = std::env::var("MDMAIL_AUTOMATION_PORT").ok().and_then(|s| s.parse::<u16>().ok()).unwrap_or(8792);
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => { std::thread::spawn(move || serve(listener)); }
        Err(e) => eprintln!("automation: cannot listen on port {port}: {e}"),
    }
}

fn serve(listener: TcpListener) {
    for stream in listener.incoming().flatten() {
        let Ok(mut out) = stream.try_clone() else { continue };
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            if line.trim() == "tray quit" {
                // answered before the process ends
                let _ = writeln!(out, "ok");
                crate::ui::post::post(crate::ui::Msg::Quit);
                return;
            }
            let (rtx, rrx) = std::sync::mpsc::channel();
            if !crate::ui::post::post(crate::ui::Msg::Automation(line, rtx)) { return; }
            let answer = rrx.recv_timeout(ANSWER_WAIT).unwrap_or_else(|_| "timeout".into());
            if writeln!(out, "{answer}").is_err() { break; }
        }
    }
}

/// A command that is not the window's (UI thread).
pub fn command(line: &str) -> String {
    let a: Vec<_> = line.trim().splitn(2, ' ').collect();
    let args: Vec<_> = a.get(1).copied().unwrap_or("").split_whitespace().collect();
    match a[0] {
        "pick" => {
            let v: Vec<std::path::PathBuf> = a.get(1).copied().unwrap_or("").split('|').filter(|p| !p.is_empty()).map(Into::into).collect();
            PICK.with(|p| *p.borrow_mut() = Some(v));
            "ok".into()
        }
        "save" | "savepick" => {
            let p = a.get(1).copied().unwrap_or("").trim();
            SAVE.with(|s| *s.borrow_mut() = (!p.is_empty()).then(|| p.into()));
            "ok".into()
        }
        "rx-banners" => crate::reader::probe(),
        "notes" => serde_json::to_string(&crate::notify::SHOWN.lock().unwrap().iter().map(|n| serde_json::json!({
            "id": n.id, "group": n.group, "title": n.title, "body": n.body, "context": n.context,
            "actions": n.actions.iter().map(|a| a.0.clone()).collect::<Vec<_>>()})).collect::<Vec<_>>()).unwrap_or_default(),
        "note-activate" => {
            crate::notify::activate(crate::notify::Activation { action: args.first().copied().unwrap_or("open").into(), context: args.get(1).copied().unwrap_or("").into() });
            "ok".into()
        }
        "cache-clear" => { crate::bodycache::with(|c| c.clear()); crate::listcache::with(|c| c.clear()); "ok".into() }
        "cache" => crate::bodycache::with(|c| format!("bodies {} bytes {} shell false | {}", c.len(), c.bytes(), crate::listcache::with(|l| { let (h, m) = l.stats(); format!("lists {} bytes {} hits {h} misses {m}", l.len(), l.bytes()) }))),
        "update-check" => { if crate::updater::enabled() { crate::updater::check(true); "ok".into() } else { "updates are off in this profile".into() } }
        other => format!("unknown command {other}"),
    }
}

