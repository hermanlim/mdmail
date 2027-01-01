//! Platform layer: everything that differs between Windows and Linux sits behind these
//! functions, so the rest of mdmail stays the same on both.
//!
//! | what                 | Windows                                 | Linux                                              |
//! |----------------------|-----------------------------------------|----------------------------------------------------|
//! | email view           | none until the new UI (pages and policy: mailview.rs) | same                                 |
//! | secrets              | Credential Manager (keyring)            | Secret Service (keyring, zbus)                     |
//! | system light/dark    | registry `AppsUseLightTheme`            | XDG portal `color-scheme`, then gsettings          |
//! | spell checking       | ISpellChecker (rte/spell.rs)            | hunspell `-a` pipe (platform/hunspell.rs) or none  |
//! | notifications        | WinRT toasts with app id and group      | freedesktop notifications (D-Bus) with actions     |
//! | start at login       | HKCU `...\CurrentVersion\Run` value     | `~/.config/autostart/mdmail.desktop`             |
//! | folders              | %APPDATA% / %LOCALAPPDATA%              | $XDG_CONFIG_HOME / $XDG_DATA_HOME                  |
use std::path::{Path, PathBuf};

pub mod dns;
pub mod unix_instance;
pub mod macos;

/// The computer's IANA time zone, for calendar times and assistant prompts.
pub fn local_tz() -> String {
    iana_time_zone::get_timezone().unwrap_or_else(|_| "UTC".into())
}

/// Settings, sessions and caches that belong to the user (roams on Windows), per profile.
pub fn config_dir() -> PathBuf {
    let root = app_config_dir();
    match crate::profile::subdir(crate::profile::current()) {
        Some(sub) => root.join(sub),
        None => root,
    }
}

/// The config folder of the default profile (other profiles live below it, see `profile.rs`).
fn app_config_dir() -> PathBuf {
    // a test process never writes to the user's real folders: its own throwaway root
    #[cfg(test)]
    { return test_root().join("config"); }
    #[cfg(all(not(test), target_os = "macos"))]
    { macos_dir("Application Support") }
}

/// A fresh root for each unit-test process, even when the operating system reuses a PID.
#[cfg(test)]
fn test_root() -> &'static PathBuf {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).expect("generate test directory suffix");
        let suffix = u64::from_ne_bytes(nonce);
        std::env::temp_dir().join(format!("mdmail-test-{}-{suffix:016x}", std::process::id()))
    })
}

/// Large machine-local data: downloaded updates (shared by every profile, `data_dir()/updates`)
/// and the mail view's WebView profile (see [`webview_dir`]).
pub fn data_dir() -> PathBuf {
    #[cfg(test)]
    { return test_root().join("data"); }
    #[cfg(all(not(test), target_os = "macos"))]
    { macos_dir("Caches") }
}

// ---- what belongs to one profile, outside the config folder ----
//
// The config folder is per profile already. The mail view's WebView folder, the folder mail
// attachments are opened from and the print file are not: they each get a name per profile,
// so one profile's sign-out (which deletes them) can never reach another's. The default
// profile keeps the names every earlier version used.

/// The WebView user-data folder of a profile: `<data>/webview-v6` (default, where 0.1.0 and 0.1.1
/// put it) or `<data>/profiles/<profile>/webview-v6`.
pub fn webview_dir_for(profile: &str, data: &Path) -> PathBuf {
    match crate::profile::subdir(profile) {
        Some(sub) => data.join(sub).join("webview-v6"),
        None => data.join("webview-v6"),
    }
}

/// Where attachments and files opened in another program are written: `<temp>/mdmail`
/// (default) or `<temp>/mdmail-<profile>`.
pub fn temp_folder_for(profile: &str, temp: &Path) -> PathBuf {
    if crate::profile::is_default(profile) { temp.join("mdmail") } else { temp.join(format!("mdmail-{profile}")) }
}

/// The file versions before 0.7 wrote the last printed message to: `<temp>/mdmail-print.html`
/// (default) or `<temp>/mdmail-print-<profile>.html`. Printing is gone; sign-out still removes
/// one left behind (signout.rs).
pub fn print_file_for(profile: &str, temp: &Path) -> PathBuf {
    if crate::profile::is_default(profile) { temp.join("mdmail-print.html") } else { temp.join(format!("mdmail-print-{profile}.html")) }
}

/// This process's WebView folder.
pub fn webview_dir() -> PathBuf { webview_dir_for(crate::profile::current(), &data_dir()) }

/// The name a cleared WebView profile is moved to before it is deleted (`EBWebView.old-<pid>`).

/// Windows, at start, before the first view is made: the WebView2 browsing data of mdmail's own
/// WebView folder `dir` (a `webview-v6` folder, [`webview_dir`]) is set aside, so cookies and
/// storage of remote content the user allowed in one session leave nothing for the next, as the
/// incognito stores of macOS and Linux do. Only its `EBWebView` folder, and only when nothing
/// holds it: a WebView2 process still holding the profile's `lockfile` (another mdmail of the
/// profile, or the last one's still going) leaves it as it is. The caller calls it only as the
/// first mdmail of the profile. The folder is moved in one step (a move fails while any file in
/// it is open, so it is never half taken); [`remove_old_webview_profiles`] deletes it. The
/// folder set aside, or None when nothing was done. Never fails the start.

/// Deletes the WebView profiles [`clear_webview_profile`] set aside in `dir`, this start's and
/// any an earlier start could not finish. Nothing uses them: errors are left for the next start.

/// This process's folder for files opened from mail.
pub fn mail_temp_dir() -> PathBuf { temp_folder_for(crate::profile::current(), &std::env::temp_dir()) }

#[cfg(all(not(test), target_os = "macos"))]
fn macos_dir(folder: &str) -> PathBuf {
    std::env::home_dir().expect("macOS user home directory").join("Library").join(folder).join("mdmail")
}


/// Where secrets are kept, for setting descriptions.
/// Whether this is the only mdmail running in this session (Windows: a named mutex held
/// until exit). Elsewhere always true for now.
pub fn first_instance() -> bool {
    { unix_instance::first_instance() }
}

/// Windows: write to the console of the process that started this one, when it has one (a GUI-
/// subsystem exe has none of its own, and no console window opens). Elsewhere stdout is there.
pub fn attach_parent_console() {
}

/// Whether this is the first mdmail of this profile to start (Windows: decided by the
/// profile's own mutex, so a second instance of another profile does not count). Elsewhere
/// always true for now.
pub fn first_of_profile() -> bool {
    { unix_instance::first_of_profile() }
}

/// Live, at the moment of asking: is another mdmail process of this profile running, one that
/// may have this profile's WebView folder open? Windows: the profile's named mutex, see
/// `win.rs`. Elsewhere there is no such check yet, so the answer is the cautious one, true:
/// sign-out then leaves the WebView folder for the next start's sweep instead of deleting a
/// folder another process might still use.
pub fn other_of_profile_running() -> bool {
    { unix_instance::other_of_profile_running() }
}

pub fn keystore_name() -> &'static str {
    "macOS Keychain"
}

/// The spell checker's name, for setting descriptions.
pub fn spell_engine_name() -> &'static str {
    "no spell checker"
}

/// Extensions of files that run code (or carry macros, or point at something that does): never
/// opened from mail without a question.
const RISKY_EXTENSIONS: &[&str] = &[
    "exe", "com", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "url", "msi", "msp", "cpl", "jar", "reg",
    "docm", "xlsm", "pptm", "pif", "msc", "gadget", "scf", "inf", "ps1xml", "psm1", "wsc", "ws", "dll", "sys", "appx", "msix", "application", "dotm", "xlam", "ppam", "sldm",
    "iso", "img", "vhd", "vhdx", "one", "xll", "appref-ms", "settingcontent-ms", "chm", "cab", "py", "pyw",
];

/// macOS and Linux file types that run code or point at something that does (F27). Checked on
/// every OS: a Windows user asked about one loses nothing.
const UNIX_RISKY_EXTENSIONS: &[&str] = &[
    "desktop", "appimage", "sh", "bash", "zsh", "csh", "ksh", "fish", "run", "bin", "command", "tool", "terminal",
    "inetloc", "fileloc", "webloc", "pkg", "mpkg", "dmg", "app", "workflow", "scpt", "scptd", "applescript",
    "osax", "prefpane", "kext", "jnlp", "deb", "rpm", "flatpakref", "snap", "pl", "rb",
];

/// Whether opening an attachment called `name` could run a program: the denylist (the last
/// extension, so `invoice.pdf.exe` and a name with trailing dots or spaces, which Windows drops,
/// count), or on Windows the shell's own verdict for the extension (`AssocIsDangerous`).
pub fn risky_attachment(name: &str) -> bool {
    let n = name.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    let Some(ext) = n.rsplit_once('.').map(|(_, e)| e) else { return false };
    if RISKY_EXTENSIONS.contains(&ext) || UNIX_RISKY_EXTENSIONS.contains(&ext) { return true; }
    false
}

/// A new, empty folder inside the mail temp folder for one opened file (never an overwrite, never
/// "file in use" from an earlier open of the same name).
pub fn fresh_open_dir() -> std::io::Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let base = mail_temp_dir();
    std::fs::create_dir_all(&base)?;
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    loop {
        let dir = base.join(format!("open-{:x}-{:x}-{}", t, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Marks a file as coming from the internet (Mark of the Web: the `Zone.Identifier` stream, zone 3),
/// so Windows' own checks (SmartScreen, Office Protected View) apply to it. A disk without alternate
/// streams (FAT) gives an error; the caller decides.

/// macOS: the `com.apple.quarantine` attribute, so Gatekeeper asks before the file (or what it
/// unpacks to) runs. Set with the system's `xattr` tool to keep this free of FFI. Not built or
/// run yet (F27): only the Windows build is tested here.
pub fn mark_from_internet(path: &Path) -> std::io::Result<()> {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let ok = std::process::Command::new("/usr/bin/xattr")
        .arg("-w").arg("com.apple.quarantine").arg(format!("0083;{secs:x};mdmail;")).arg(path)
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .status()?.success();
    if ok { Ok(()) } else { Err(std::io::Error::other("xattr failed")) }
}

/// Linux has no common "from the internet" mark: the risky-type question covers it.

/// Writes a file the user saved from mail and marks it as downloaded ([`mark_from_internet`]).
/// A disk without alternate streams keeps the file unmarked: the user chose to save it there.
/// A zip carries the mark to what Explorer extracts from it.
pub fn save_from_internet(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    let _ = mark_from_internet(path);
    Ok(())
}

/// Open a web address or a folder with the system's default handler.
pub fn open_url(url: &str) {
    {
        let _ = std::process::Command::new("/usr/bin/open").args(["--", url]).spawn();
    }
}

/// The local map-app URI for searching `query` on this computer (nothing is sent from mdmail).
pub fn map_url(query: &str) -> Option<String> {
    let q = query.trim();
    if q.is_empty() { return None; }
    let base = "maps:";
    let mut url = reqwest::Url::parse(base).ok()?;
    url.query_pairs_mut().append_pair("q", q);
    Some(url.into())
}

/// Open the local map app to search for `query` as written.
pub fn open_map(query: &str) -> bool {
    let Some(url) = map_url(query) else { return false };
    open_url(&url);
    true
}

/// Plain text to the clipboard.
pub fn copy_text(text: &str) -> bool {
    {
        arboard::Clipboard::new().and_then(|mut c| c.set_text(text.to_string())).is_ok()
    }
}

/// UTF-16 with the closing NUL that CF_UNICODETEXT wants.
pub fn utf16z(text: &str) -> Vec<u16> { text.encode_utf16().chain(std::iter::once(0)).collect() }

/// A secret (an app password, an API key, a TOTP link) to the clipboard, kept out of Windows'
/// clipboard history, cloud clipboard and clipboard monitors: the text is set together with the
/// `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` (0) and
/// `CanUploadToCloudClipboard` (0) formats. Elsewhere it is the plain clipboard (a history there
/// is the desktop's own).
pub fn copy_secret(text: &str) -> bool { set_clipboard(text, true) }

/// Text to the clipboard exactly as given (Copy code's preview, v32-copycode): set as
/// CF_UNICODETEXT through the Win32 clipboard, not piped through `clip.exe` (which reads its input
/// in a code page and could change it). Refused (false) for text holding a NUL: the clipboard's
/// text ends at the first one. Elsewhere it is the plain clipboard.
pub fn copy_exact(text: &str) -> bool {
    if text.contains('\0') { return false; }
    { copy_text(text) }
}

/// The clipboard's Unicode text (tests: what Copy code wrote, read back).

/// Sets `text` as the clipboard's Unicode text; `private`: also the formats that keep it out of
/// clipboard history, the cloud clipboard and clipboard monitors.
fn set_clipboard(text: &str, private: bool) -> bool {
    {
        let _ = private;
        copy_text(text)
    }
}


/// Calls `read` with the full raw UTF-8 bytes of the Windows `"HTML Format"` clipboard payload
/// (up to the first NUL), including the CF_HTML header and `<head>` styles that arboard strips.



/// The system's app theme: Some(true) for dark, None when it can't be told.
pub fn system_dark() -> Option<bool> {
    {
        let run = |cmd: &str, args: &[&str]| -> Option<String> {
            let o = std::process::Command::new(cmd).args(args).output().ok()?;
            o.status.success().then(|| String::from_utf8_lossy(&o.stdout).to_string())
        };
        // org.freedesktop.appearance color-scheme: 0 no preference, 1 dark, 2 light
        let portal = |method: &str| run("dbus-send", &["--session", "--print-reply=literal", "--reply-timeout=1000", "--dest=org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop", &format!("org.freedesktop.portal.Settings.{method}"), "string:org.freedesktop.appearance", "string:color-scheme"]);
        if let Some(v) = portal("ReadOne").or_else(|| portal("Read")).and_then(|o| parse_portal_scheme(&o)) {
            return Some(v);
        }
        if let Some(v) = run("gsettings", &["get", "org.gnome.desktop.interface", "color-scheme"]).and_then(|o| parse_gsettings_scheme(&o)) {
            return Some(v);
        }
        run("gsettings", &["get", "org.gnome.desktop.interface", "gtk-theme"]).map(|o| o.to_lowercase().contains("dark"))
    }
}

/// dbus-send's literal reply to Settings.ReadOne/Read: "variant uint32 1" (or a variant in a
/// variant from older portals). 1 dark, 2 light, 0 no preference (None).
pub fn parse_portal_scheme(out: &str) -> Option<bool> {
    let n: u32 = out.split_whitespace().skip_while(|w| *w != "uint32").nth(1)?.parse().ok()?;
    match n { 1 => Some(true), 2 => Some(false), _ => None }
}

/// `gsettings get org.gnome.desktop.interface color-scheme`: 'prefer-dark' | 'prefer-light' | 'default'.
pub fn parse_gsettings_scheme(out: &str) -> Option<bool> {
    let v = out.trim().trim_matches('\'');
    match v { "prefer-dark" => Some(true), "prefer-light" => Some(false), _ => None }
}

// ---------------- start at login ----------------

/// What turning "Start when you sign in" on or off writes. Built separately from applying it
/// so the exact change can be tested without touching the computer.
#[derive(Debug, Clone, PartialEq)]
pub enum Autostart {
    /// HKCU\Software\Microsoft\Windows\CurrentVersion\Run, value `name`: the command, or removed (None).
    WindowsRun { name: String, command: Option<String> },
    /// An XDG autostart entry: written, or removed (None).
    DesktopFile { path: PathBuf, contents: Option<String> },
    LaunchAgent { path: PathBuf, program: Option<PathBuf> },
}

/// Argument the login entry starts mdmail with ("Start in the tray" applies only then).
pub const AUTOSTART_ARG: &str = "--autostart";

/// The program to start: the AppImage itself when running from one (its mount point changes
/// every run), else this executable.
pub fn launcher_path() -> PathBuf {
    if let Some(p) = std::env::var_os("APPIMAGE").filter(|p| !p.is_empty()) { return PathBuf::from(p); }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mdmail"))
}

pub fn autostart_plan(enable: bool, exe: &Path) -> Autostart {
    Autostart::LaunchAgent { path: macos::agent_path(), program: enable.then(|| exe.to_path_buf()) }
}


/// Whether a Run value's command is the one `autostart_plan` writes (quotes and case aside the
/// same program and argument).
pub fn same_command(have: &str, want: &str) -> bool {
    let norm = |s: &str| s.trim().to_lowercase().replace('/', "\\");
    norm(have) == norm(want)
}

/// Whether mdmail really starts at sign-in now: its Run value starts this program and Task
/// Manager's Startup apps has not turned it off (Windows), or its autostart file is there
/// (Linux). Read only.
pub fn autostart_active() -> bool {
    match autostart_plan(true, &launcher_path()) {
        Autostart::WindowsRun { name, command } => {
            { let _ = (name, command); false }
        }
        Autostart::DesktopFile { path, .. } => path.exists(),
        Autostart::LaunchAgent { path, .. } => macos::autostart_active(&path),
    }
}

/// Write the plan. Only ever called from the user's own toggle in Settings.
pub fn apply_autostart(plan: &Autostart, by_user: bool) -> Result<(), String> {
    match plan {
        Autostart::WindowsRun { name, command } => {
            { let _ = (name, command, by_user); Err("not on Windows".into()) }
        }
        Autostart::LaunchAgent { path, program } => macos::apply_autostart(path, program.as_deref(), by_user),
        Autostart::DesktopFile { path, contents } => match contents {
            Some(c) => {
                if let Some(d) = path.parent() { std::fs::create_dir_all(d).map_err(|e| e.to_string())?; }
                std::fs::write(path, c).map_err(|e| e.to_string())
            }
            None => match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            },
        },
    }
}

/// The proxy the system uses for `url` (`http://host:port`), None for a direct connection: on
/// Windows the user's proxy settings, a proxy script and automatic detection included (WinHTTP,
/// as WebView2 follows them). Blocking (a proxy script may be fetched): call it on a worker.
pub fn proxy_for(url: &str) -> Option<String> {
    { macos::proxy_for(url) }
}

/// The proxy for a URL from a Windows proxy list: `host:port` entries separated by `;` or white
/// space, each maybe for one scheme (`http=`, `https=`; `socks=` and others are not used). An
/// https URL takes an `https=` or a plain entry, an http URL an `http=` or a plain one.
pub fn pick_proxy(list: &str, https: bool) -> Option<String> {
    let entries: Vec<&str> = list.split([';', ' ', '\t', '\r', '\n']).map(str::trim).filter(|e| !e.is_empty()).collect();
    let want = if https { "https=" } else { "http=" };
    let pick = entries.iter().find_map(|e| e.strip_prefix(want))
        .or_else(|| entries.iter().copied().find(|e| !e.contains('=')))?;
    let hp = pick.trim().trim_start_matches("http://");
    let ok = !hp.is_empty() && hp.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '_'));
    ok.then(|| format!("http://{hp}"))
}

/// Whether `host` is in a Windows proxy bypass list (`;` separated, `*` wildcards, `<local>` for
/// names without a dot).
pub fn bypassed(host: &str, list: &str) -> bool {
    fn glob(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => glob(&p[1..], &s[1..]),
            _ => false,
        }
    }
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    list.split([';', ' ', '\t']).map(str::trim).filter(|e| !e.is_empty()).any(|e| {
        let e = e.to_ascii_lowercase();
        let e = e.trim_start_matches("http://").trim_start_matches("https://");
        if e == "<local>" { return !host.contains('.') && !host.contains(':'); }
        glob(e.as_bytes(), host.as_bytes())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proxy_is_picked_for_the_scheme_and_bypassed_by_the_list() {
        assert_eq!(pick_proxy("proxy.example:8080", true), Some("http://proxy.example:8080".into()));
        assert_eq!(pick_proxy("http=h1:80;https=h2:443", true), Some("http://h2:443".into()));
        assert_eq!(pick_proxy("http=h1:80;https=h2:443", false), Some("http://h1:80".into()));
        assert_eq!(pick_proxy("http=h1:80", true), None, "only an http proxy: https goes direct");
        assert_eq!(pick_proxy("socks=s:1080", true), None);
        assert_eq!(pick_proxy("a:1; b:2", true), Some("http://a:1".into()));
        assert_eq!(pick_proxy("", true), None);
        assert_eq!(pick_proxy("h:1/x", true), None);
        assert!(bypassed("intranet", "<local>"));
        assert!(!bypassed("news.example.net", "<local>"));
        assert!(bypassed("img.example.com", "*.example.com;<local>"));
        assert!(bypassed("10.1.2.3", "10.*"));
        assert!(!bypassed("example.org", "*.example.com"));
    }

    #[test]
    fn clipboard_text_is_utf16_with_a_nul() {
        assert_eq!(utf16z(""), vec![0]);
        assert_eq!(utf16z("aé"), vec![0x61, 0xe9, 0]);
    }

    #[test]
    fn portal_reply() {
        assert_eq!(parse_portal_scheme("   variant       uint32 1\n"), Some(true));
        assert_eq!(parse_portal_scheme("   variant       variant       uint32 2\n"), Some(false));
        assert_eq!(parse_portal_scheme("   variant       uint32 0\n"), None);
        assert_eq!(parse_portal_scheme("Error org.freedesktop.portal.Error.NotFound"), None);
    }

    #[test]
    fn gsettings_reply() {
        assert_eq!(parse_gsettings_scheme("'prefer-dark'\n"), Some(true));
        assert_eq!(parse_gsettings_scheme("'prefer-light'"), Some(false));
        assert_eq!(parse_gsettings_scheme("'default'"), None);
    }

    #[test]
    fn autostart_plans() {
        let exe = std::path::Path::new("/Applications/mdmail.app/Contents/MacOS/mdmail");
        match autostart_plan(true, exe) {
            Autostart::LaunchAgent { path, program } => {
                assert!(path.ends_with("Library/LaunchAgents/com.kaan88.mdmail.plist"));
                assert_eq!(program.as_deref(), Some(exe));
            }
            Autostart::WindowsRun { name, command } => {
                assert_eq!(name, "mdmail");
                assert_eq!(command.as_deref(), Some(r#""C:\Apps\mdmail\mdmail.exe" --autostart"#));
            }
            Autostart::DesktopFile { path, contents } => {
                assert!(path.ends_with("autostart/mdmail.desktop"));
                let c = contents.unwrap();
                assert!(c.contains("Exec=\"/opt/mdmail.AppImage\" --autostart\n"), "{c}");
                assert!(c.starts_with("[Desktop Entry]\nType=Application\n"));
            }
        }
        match autostart_plan(false, exe) {
            Autostart::LaunchAgent { program, .. } => assert!(program.is_none()),
            Autostart::WindowsRun { command, .. } => assert!(command.is_none()),
            Autostart::DesktopFile { contents, .. } => assert!(contents.is_none()),
        }
    }

    #[test]
    fn folders() {
        // a test process runs under its own throwaway profile, never the user's folder
        assert!(config_dir().starts_with(app_config_dir()));
        assert!(config_dir().ends_with(crate::profile::test_profile()));
        // and in a throwaway root of its own, not under %APPDATA% / %LOCALAPPDATA%
        assert!(config_dir().starts_with(std::env::temp_dir()) && data_dir().starts_with(std::env::temp_dir()));
        assert!(data_dir().ends_with("data") && data_dir().starts_with(test_root()));
    }

    #[test]
    fn webview_temp_and_print_names_are_per_profile() {
        let (data, temp) = (Path::new("/d"), Path::new("/t"));
        // Attachments and printing keep their names. The fresh account store starts a new WebView.
        assert_eq!(webview_dir_for("default", data), data.join("webview-v6"));
        assert_eq!(temp_folder_for("default", temp), temp.join("mdmail"));
        assert_eq!(print_file_for("default", temp), temp.join("mdmail-print.html"));
        // any other profile has its own, none of them inside or equal to the default's
        let w = webview_dir_for("dev", data);
        assert_eq!(w, data.join("profiles").join("dev").join("webview-v6"));
        assert_ne!(w, webview_dir_for("default", data));
        assert_ne!(w, webview_dir_for("qa", data));
        assert!(!w.starts_with(data.join("webview-v6")) && !data.join("webview-v6").starts_with(&w));
        assert_eq!(temp_folder_for("dev", temp), temp.join("mdmail-dev"));
        assert!(!temp_folder_for("dev", temp).starts_with(temp.join("mdmail")));
        assert_eq!(print_file_for("dev", temp), temp.join("mdmail-print-dev.html"));
        assert_ne!(print_file_for("dev", temp), print_file_for("qa", temp));
        // this process is a test profile: its own names
        assert!(webview_dir().ends_with(Path::new("profiles").join(crate::profile::test_profile()).join("webview-v6")));
        assert!(mail_temp_dir().ends_with(format!("mdmail-{}", crate::profile::test_profile())));
    }

    /// The last session's WebView2 browsing data goes at start: only `EBWebView` of a
    /// `webview-v6` folder, never while its lockfile is held, and what an earlier start left is
    /// deleted too.

    #[test]
    fn risky_attachments() {
        for n in ["a.exe", "A.SCR", "x.pdf.exe", "setup.msi", "m.docm", "run.ps1", "x.js", "link.lnk", "web.url", "a.exe.", "a.exe ", "r.reg", "t.jar", "q.HTA", "weird name.vbs",
            "a.iso", "a.img", "a.vhd", "a.vhdx", "a.one", "a.xll", "a.appref-ms", "a.settingcontent-ms", "a.chm", "a.cab", "a.py", "a.PYW", "invoice.pdf.hta",
            "x.desktop", "x.AppImage", "x.sh", "x.command", "x.terminal", "x.inetloc", "x.pkg", "x.dmg", "x.app", "x.webloc"] {
            assert!(risky_attachment(n), "{n}");
        }
        for n in ["notes.txt", "photo.jpg", "a.pdf", "noextension", "exe", "report.docx", ".hidden"] {
            assert!(!risky_attachment(n), "{n}");
        }
        assert!(!risky_attachment("noextension") && !risky_attachment("exe"));
    }

    #[test]
    fn saved_files_carry_the_mark_of_the_web() {
        let d = fresh_open_dir().unwrap();
        let f = d.join("saved.zip");
        std::fs::write(&f, b"older").unwrap();
        save_from_internet(&f, b"newer").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"newer");
        if cfg!(windows) {
            let mut z = f.as_os_str().to_os_string();
            z.push(":Zone.Identifier");
            assert!(std::fs::read_to_string(z).unwrap().contains("ZoneId=3"));
        } else {
            assert!(!d.join("saved.zip:Zone.Identifier").exists());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn each_open_gets_its_own_folder_and_the_mark_of_the_web() {
        let a = fresh_open_dir().unwrap();
        let b = fresh_open_dir().unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with(mail_temp_dir()) && a.is_dir());
        let f = a.join("x.txt");
        std::fs::write(&f, b"x").unwrap();
        if cfg!(windows) {
            mark_from_internet(&f).unwrap();
            let mut z = f.as_os_str().to_os_string();
            z.push(":Zone.Identifier");
            assert_eq!(std::fs::read_to_string(z).unwrap(), "[ZoneTransfer]
ZoneId=3
");
        }
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn map_url_encodes_room_query_and_skips_blank() {
        assert_eq!(map_url("   "), None);
        let url = map_url("Room 2, third floor & west").unwrap();
        assert!(url.contains("q=Room+2%2C+third+floor+%26+west") || url.contains("q=Room%202%2C%20third%20floor%20%26%20west"), "unexpected url: {url}");
        assert!(url.starts_with("maps:?"));
    }
}
