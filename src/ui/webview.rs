//! The reader's HTML view (U5, K3): a WebView2 child in the reader pane's slot, made with wry
//! the way the toolkit's `webview_child` example makes it (built hidden as a child, registered
//! with `Cx::register_child_with_bounds`, placed every frame with `Cx::place_child`, parked when
//! its slot scrolls out or a popup covers it, pictured with `Cx::capture_child` for the scrim).
//!
//! The page is the old reader's shell (`mailview::shell_html`): each message is a sandboxed
//! `srcdoc` frame with its own CSP (main.rs `current_page`), shown hidden, revealed once laid out.
//! After the shell loaded, the navigation lock holds: nothing but message frames loads in the
//! view (`mailview::nav_decision`); a link click goes to the window, which applies the click-time
//! policy ([`link_action`]: the browser for web links, the composer for mailto, nothing while the
//! message's links are off).
//!
//! Keys: the page posts the app's single-key shortcuts (`key:show:flags|key`, [`page_key`]); keys
//! with Ctrl, the F keys and Escape come from the controller's `AcceleratorKeyPressed`
//! ([`accel_key`]) and are kept from the page, so F6 leaves the view and the shortcuts work
//! while it has the keyboard.
//!
//! Everything the view says goes to the window through `post::hop` as a [`WebEvent`]; nothing
//! here opens a browser or touches the reader's state itself.
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use mdshared_ui::gfx::Rect;
use mdshared_ui::keys::{KeyName, Mods};

pub(super) const ENGINE: &str = "WKWebView";

/// The open page's document height (CSS px) as the shell measured it, and the show it belongs to:
/// the reader sizes the body's slot to it, so a short mail ends where its text ends.
static SHOWN: AtomicU64 = AtomicU64::new(0);
static HEIGHT_OF: AtomicU64 = AtomicU64::new(0);
static HEIGHT: AtomicU32 = AtomicU32::new(0);
/// The show that turned out wider than its view (kept for the show: a wide slot must not narrow
/// again when the page then fits it).
static WIDE_OF: AtomicU64 = AtomicU64::new(0);

/// Wry gives device pixels relative to the child. The shell uses logical pixels
/// relative to the application's client area.
#[cfg(test)]
fn drop_client_point(at: (i32, i32), origin: (i32, i32), scale: f32, size: (f32, f32)) -> Option<(f32, f32)> {
    let x = (at.0 as f32 + origin.0 as f32) / scale;
    let y = (at.1 as f32 + origin.1 as f32) / scale;
    (x >= 0.0 && y >= 0.0 && x < size.0 && y < size.1).then_some((x, y))
}

/// Whether the page on screen is wider than the body column (it gets the card's inner width in a conversation, the reader's width otherwise).
pub fn page_wide() -> bool { let w = WIDE_OF.load(Ordering::Relaxed); w != 0 && w == SHOWN.load(Ordering::Relaxed) }

/// The page height of the show on screen, once the shell measured it.
pub fn page_height() -> Option<f32> {
    let h = HEIGHT.load(Ordering::Relaxed);
    (h > 0 && HEIGHT_OF.load(Ordering::Relaxed) == SHOWN.load(Ordering::Relaxed)).then_some(h as f32)
}

fn shown(seq: u64) { SHOWN.store(seq, Ordering::Relaxed); }

/// (show on screen, show measured, its height): the automation channel's `reader` probe.
pub fn heights() -> (u64, u64, u32) { (SHOWN.load(Ordering::Relaxed), HEIGHT_OF.load(Ordering::Relaxed), HEIGHT.load(Ordering::Relaxed)) }

/// "s:h:w" from the shell: show `s` measures `h` px, and is wider than its view when `w` is 1.
pub fn parse_measure(spec: &str) -> Option<(u64, f32, bool)> {
    let mut it = spec.split(':');
    let (s, h) = (it.next()?.parse::<u64>().ok()?, it.next()?.parse::<f32>().ok()?);
    let wide = it.next() == Some("1");
    if !h.is_finite() || h < 0.0 { return None; }
    Some((s, h.min(1.0e7), wide))
}

/// The reader's own view measured its show: kept for `page_height` / `page_wide`. Answers the show.
fn measured(spec: &str) -> Option<u64> {
    let (s, h, wide) = parse_measure(spec)?;
    if wide { WIDE_OF.store(s, Ordering::Relaxed); }
    HEIGHT.store(h as u32, Ordering::Relaxed);
    HEIGHT_OF.store(s, Ordering::Relaxed);
    Some(s)
}

/// "wheel:dy" from the shell (a conversation's page passes the wheel on): CSS px down.
pub fn parse_wheel(spec: &str) -> Option<f32> {
    spec.parse::<f32>().ok().filter(|d| d.is_finite()).map(|d| d.clamp(-5000.0, 5000.0))
}

const FILES_TAG: u32 = 1 << 31;
pub fn file_tag(seq: u64) -> u32 { FILES_TAG | (seq as u32 & !FILES_TAG) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileFailure { Clear, Process }

/// What the view tells the window.
#[derive(Clone, Debug, PartialEq)]
pub enum WebEvent {
    FileNavigationFailed(String),
    /// The shell page loaded: the navigation lock holds from now on.
    Shell,
    /// The message frame of show `n` is laid out (reveal it).
    Ready(u64),
    /// Show `n` is on screen.
    Revealed(u64),
    /// Trusted input in the page which may not have a host action.
    Input,
    /// The user scrolled, clicked, selected or focused inside show `n`.
    Engaged(u64),
    /// A conversation HTML card finished rewrapping after a width change and reports the new
    /// vertical offset (CSS px) of the anchored DOM line inside show `n`.
    Anchor(u64, f32),
    /// A shortcut pressed in the page.
    Key { name: KeyName, mods: Mods, repeat: bool },
    /// A link was clicked (or a navigation was refused and wants the browser).
    Link(String),
    /// A web link click the page found worth a question (`mailview` riskLink): its address and
    /// its visible text. [`link_warning`] decides; with no warning it goes as a [`WebEvent::Link`].
    RiskyLink(String, String),
    /// The page's own picture (`CapturePreview`), for request `n`: PNG bytes.
    Preview(u64, Result<Vec<u8>, String>),
    /// A right-click (or Shift+F10, the Menu key) in the message: what is under it, validated
    /// (`body_menu::parse`).
    Body(crate::ui::body_menu::Hit),
    /// The whole text (textContent) of the code block whose app-created Copy code button was
    /// clicked in show `n`, or why none came ("size": too long). The app previews it before copying.
    CopyCode(u64, String, String),
    /// A conversation card's page (`MailWeb::create_card`) measured show `n`: its height (CSS px)
    /// and whether it is wider than its view.
    Height(u64, f32, bool),
    /// The wheel over a page in a conversation, passed on (CSS px down): the conversation scrolls.
    Wheel(f32),
    /// Whether a conversation card's DOM currently holds a non-empty text selection in show `n`.
    Selection(u64, bool),
    /// A page made ahead (`warm.rs`, the shell's `prep`) is laid out: its number, its height (CSS
    /// px) and whether it is wider than its view.
    Prepped(u64, f32, bool),
    /// Show `n` asked for a kept page the view does not have: it was made as a new one.
    Miss(u64),
    /// A kept page went on screen ahead of the header (`__bb.front`) and a frame with it has been
    /// drawn (true), or it could not (false: nothing changed).
    Fronted(u64, bool),
    /// The page on screen ahead of its header could not be swapped back for the open message's
    /// kept frame (`__bb.unfront`): that page is to be made again.
    Unfronted,
}

impl WebEvent {
    pub(super) fn is_user_input(&self) -> bool {
        matches!(self, Self::Input | Self::Key { .. } | Self::Body(_) | Self::Link(_) | Self::RiskyLink(..) | Self::CopyCode(..))
    }

    pub(super) fn blocked_by_code_preview(&self, preview_open: bool) -> bool {
        preview_open && matches!(self, Self::Key { .. } | Self::Wheel(_) | Self::Body(_) | Self::Link(_) | Self::RiskyLink(..) | Self::CopyCode(..))
    }
}

#[cfg(test)]
#[test]
fn copy_code_blocks_webview_input_but_still_allows_frame_updates() {
    for key in [KeyName::Space, KeyName::Enter, KeyName::Tab, KeyName::Char('c'), KeyName::F(6)] {
        let event = WebEvent::Key { name: key, mods: Mods::default(), repeat: false };
        assert!(!event.blocked_by_code_preview(false));
        assert!(event.blocked_by_code_preview(true));
    }
    assert!(WebEvent::Wheel(80.0).blocked_by_code_preview(true));
    assert!(WebEvent::CopyCode(1, "other".into(), String::new()).blocked_by_code_preview(true));
    assert!(!WebEvent::Revealed(1).blocked_by_code_preview(true));
}

/// What a click on a link does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkAct {
    /// Opens in the browser.
    Browser(String),
    /// Opens the composer with this mailto: link.
    Compose(String),
    Calendar(String),
    /// Nothing (the message's links are off, or the scheme is not one we follow).
    Refuse,
}

/// The click-time link policy (OLD mailview new-window handler): with the message's links off
/// (reported as phishing) nothing opens; a web link goes to the browser, a mailto: link to the
/// composer, anything else nowhere.
pub fn link_action(url: &str, links_off: bool) -> LinkAct {
    if links_off { return LinkAct::Refuse; }
    let u = url.trim();
    let l = u.to_ascii_lowercase();
    if l.starts_with("http://") || l.starts_with("https://") { return LinkAct::Browser(u.to_string()); }
    if crate::mailto::parse(u).is_some() { return LinkAct::Compose(u.to_string()); }
    if crate::protocol_links::feed(u).is_some() { return LinkAct::Calendar(u.into()); }
    LinkAct::Refuse
}

/// A `riskylink:` payload: `[url, text]`, both bounded.
fn risky_link(json: &str) -> Option<WebEvent> {
    if json.len() > 64 * 1024 { return None; }
    let v: Vec<String> = serde_json::from_str(json).ok()?;
    let [url, text] = <[String; 2]>::try_from(v).ok()?;
    (url.len() <= 32 * 1024).then(|| WebEvent::RiskyLink(url, text.chars().take(300).collect()))
}

/// Why a web link deserves a question before it opens (Z31/F39), or None. `text` is the link's
/// visible text. Asked when the address has a user name (`https://paypal.com@evil.example`),
/// a punycode label (`xn--`, look-alike letters), or when the text is itself an address whose
/// registered name differs from the link's. Gives the real host and the reason.
pub fn link_warning(url: &str, text: &str) -> Option<(String, &'static str)> {
    let u = reqwest::Url::parse(url.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") { return None; }
    let host = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if !u.username().is_empty() || u.password().is_some() {
        return Some((host, "Its address starts with a user name that can look like a site's name."));
    }
    if host.split('.').any(|l| l.starts_with("xn--")) {
        return Some((host, "Its address uses letters that can look like familiar ones (xn--)."));
    }
    let shown = shown_host(text)?;
    (registrable(&shown) != registrable(&host)).then_some((host, "The link's text shows a different address."))
}

/// The registered name of a host (`mail.example.co.uk` gives `example.co.uk`); an IP stays whole.
fn registrable(host: &str) -> String {
    let host = host.trim_end_matches('.');
    if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') { return host.to_string(); }
    let labels: Vec<&str> = host.split('.').collect();
    let keep = crate::ui::body_menu::registrable_labels(&labels);
    labels[labels.len() - keep..].join(".")
}

/// The host a link's visible text names, when the text is an address: a scheme, `www.`, or a
/// bare name ending in a common or two-letter country suffix (so "report.pdf" is not one).
fn shown_host(text: &str) -> Option<String> {
    const COMMON: &[&str] = &["com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "io", "app", "dev", "online", "site", "shop", "store", "xyz", "top", "club", "bank", "link", "live", "cloud", "tech", "email"];
    let t = text.trim().trim_start_matches('<').trim_end_matches(['>', '.', ',', ')']).to_lowercase();
    if t.is_empty() || t.chars().any(char::is_whitespace) { return None; }
    let (schemed, rest) = match t.strip_prefix("https://").or_else(|| t.strip_prefix("http://")) {
        Some(r) => (true, r),
        None => (false, t.as_str()),
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    // text with a user name, or a mail address, is not read as a site
    if authority.contains('@') { return None; }
    let host = authority.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(authority, |(h, _)| h);
    let host = idna::domain_to_ascii(host).ok()?.trim_end_matches('.').to_string();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) { return None; }
    if host.parse::<std::net::IpAddr>().is_ok() { return Some(host); }
    let tld = labels[labels.len() - 1];
    let named = tld.chars().all(|c| c.is_ascii_alphabetic()) || tld.starts_with("xn--");
    let site = schemed || host.starts_with("www.") || (named && (tld.len() == 2 || COMMON.contains(&tld)));
    (named && site).then_some(host)
}

#[test]
fn review_short_country_domains_allow_their_own_subdomains() {
    for (text, url) in [("dhl.de", "https://www.dhl.de/x"), ("web.de", "https://click.web.de/x"),
        ("ing.nl", "https://www.ing.nl"), ("gmx.de", "https://news.gmx.de/"), ("sbb.ch", "https://m.sbb.ch/")] {
        assert!(link_warning(url, text).is_none());
    }
    assert!(link_warning("https://one.co.fr/", "two.co.fr").is_some());
    assert!(link_warning("https://one.duckdns.org/", "two.duckdns.org").is_some());
}

#[cfg(test)]
#[test]
fn deceptive_links_are_asked_about() {
    let w = |u, t| link_warning(u, t).map(|(h, _)| h);
    // text naming another site
    assert_eq!(w("https://evil.example.ru/login", "https://www.paypal.com/signin"), Some("evil.example.ru".into()));
    assert_eq!(w("https://evil.example.ru/login", "paypal.com"), Some("evil.example.ru".into()));
    assert_eq!(w("https://paypal.com.evil.ru/", "www.paypal.com"), Some("paypal.com.evil.ru".into()));
    // the same registered name (another subdomain) is fine
    assert_eq!(w("https://click.mail.paypal.com/x?y", "www.paypal.com"), None);
    assert_eq!(w("https://shop.example.co.uk/", "example.co.uk"), None);
    assert!(w("https://one.co.fr/", "two.co.fr").is_some());
    assert!(w("https://one.duckdns.org/", "two.duckdns.org").is_some());
    // a user name, look-alike letters
    assert_eq!(w("https://www.paypal.com@evil.example/", "Sign in"), Some("evil.example".into()));
    assert_eq!(w("https://xn--pypal-4ve.com/", "PayPal"), Some("xn--pypal-4ve.com".into()));
    // plain text, a file name, a mail address: no question
    assert_eq!(w("https://evil.example/", "Click here"), None);
    assert_eq!(w("https://evil.example/", "report.pdf"), None);
    assert_eq!(w("https://evil.example/", "help@paypal.com"), None);
    assert_eq!(w("mailto:a@b.example", "paypal.com"), None);
    // the payload is read whole or not at all
    assert_eq!(risky_link(r#"["https://a.example/","t"]"#), Some(WebEvent::RiskyLink("https://a.example/".into(), "t".into())));
    assert_eq!(risky_link(r#"["https://a.example/"]"#), None);
}

/// A top-level navigation of the view: whether it may load, and the link it hands the window
/// instead (`mailview::nav_decision` under the lock; a refused web link still opens in the
/// browser, unless the links are off).
pub fn navigation(url: &str, locked: bool, links_off: bool) -> (bool, Option<String>) {
    match crate::mailview::nav_decision(url, locked) {
        crate::mailview::Nav::Allow => (true, None),
        crate::mailview::Nav::Browser if links_off => (false, None),
        crate::mailview::Nav::Browser => (false, Some(url.trim().to_string())),
        crate::mailview::Nav::Cancel => (false, None),
    }
}

/// "show:0|1" from a card shell's `selectionchange`: non-empty DOM selection state.
pub(crate) fn parse_selection(spec: &str) -> Option<(u64, bool)> {
    let (show, flag) = page_input(spec)?;
    if show == 0 { return None; }
    match flag {
        "0" => Some((show, false)),
        "1" => Some((show, true)),
        _ => None,
    }
}

#[cfg(test)]
#[test]
fn page_input_keeps_the_source_show_separate_from_the_payload() {
    assert_eq!(page_input("7:https://example.test/path"), Some((7, "https://example.test/path")));
    assert_eq!(page_input("4:s|ArrowUp"), Some((4, "s|ArrowUp")));
    assert_eq!(page_input("s|ArrowUp"), None);
    assert_eq!(parse_selection("7:1"), Some((7, true)));
    assert_eq!(parse_selection("7:0"), Some((7, false)));
    assert_eq!(parse_selection("0:1"), None);
    assert_eq!(parse_selection("7:yes"), None);
}

/// A key the page posted (`flags|key`: c Ctrl, s Shift, a Alt, r repeat).
pub fn page_key(spec: &str) -> Option<WebEvent> {
    let (flags, key) = spec.split_once('|')?;
    let name = match key {
        "Escape" => KeyName::Escape,
        "Delete" => KeyName::Delete,
        "F5" => KeyName::F(5),
        "F9" => KeyName::F(9),
        // a conversation's page passes its scroll keys on (the reader scrolls it)
        "ArrowLeft" if flags.contains('a') => KeyName::Left,
        "ArrowUp" => KeyName::Up,
        "ArrowDown" => KeyName::Down,
        "PageUp" => KeyName::PageUp,
        "PageDown" => KeyName::PageDown,
        "Home" => KeyName::Home,
        "End" => KeyName::End,
        " " => KeyName::Space,
        k if k.chars().count() == 1 => KeyName::Char(k.chars().next()?),
        _ => return None,
    };
    let mods = Mods { ctrl: flags.contains('c'), shift: flags.contains('s'), alt: flags.contains('a'), ..Mods::default() };
    Some(WebEvent::Key { name, mods, repeat: flags.contains('r') })
}

/// The shell identifies the show that produced an input, before it is queued to the window.
fn page_input(spec: &str) -> Option<(u64, &str)> {
    let (show, payload) = spec.split_once(':')?;
    Some((show.parse().ok()?, payload))
}

fn page_code(json: &str) -> Option<WebEvent> {
    if json.len() > 1024 * 1024 { return None; }
    let v: Vec<serde_json::Value> = serde_json::from_str(json).ok()?;
    let seq = v.first()?.as_u64()?;
    let text = v.get(1)?.as_str()?.to_string();
    // why the page posted no text ("size": past what it posts)
    let why: String = v.get(2).and_then(|w| w.as_str()).unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric()).take(16).collect();
    // an empty block too: the preview says it is empty
    (seq > 0 && text.len() <= 512 * 1024).then_some(WebEvent::CopyCode(seq, text, why))
}

/// A key WebView2 raised as an accelerator (virtual key `vk`, the modifiers held): the window's
/// key when the window takes it (and the page then never sees it). The F keys (F6 leaves the
/// view), Escape, and Ctrl with a letter or digit are taken, except the page's own editing keys
/// (copy, select all, cut, paste, undo, redo: the selection in the message is the page's).
pub fn accel_key(vk: u32, ctrl: bool, shift: bool, alt: bool) -> Option<(KeyName, Mods)> {
    let mods = Mods { ctrl, shift, alt, ..Mods::default() };
    let name = match vk {
        0x1B => KeyName::Escape,
        0x25 if alt && !ctrl && !shift => KeyName::Left,
        0x70..=0x7B => KeyName::F((vk - 0x6F) as u8),
        0x2E if ctrl || shift || alt => KeyName::Delete,
        // Cmd+[ is Back to the list on a Mac (VK_OEM_4 / VK_OEM_6); elsewhere they stay the page's
        // (Ctrl+ğ / Ctrl+ü on a Turkish layout, the PDF viewer's rotate keys)
        0xDB if mdshared_ui::keys::MAC && ctrl && !alt && !shift => KeyName::Char('['),
        0xDD if mdshared_ui::keys::MAC && ctrl && !alt && !shift => KeyName::Char(']'),
        0x41..=0x5A | 0x30..=0x39 if ctrl && !alt => {
            let c = char::from_u32(vk)?.to_ascii_lowercase();
            if matches!(c, 'c' | 'a' | 'x' | 'v' | 'z' | 'y') { return None; }
            KeyName::Char(c)
        }
        _ => return None,
    };
    Some((name, mods))
}

/// [`accel_key`] for a key the window got itself, by its name: a Servo page has no window of its
/// own, so the window passes it every key but these, the window's own shortcuts.
#[allow(dead_code)]
pub fn accel_of(name: &KeyName, mods: Mods) -> Option<(KeyName, Mods)> {
    let (ctrl, shift, alt) = (mods.ctrl, mods.shift, mods.alt);
    let out = Mods { ctrl, shift, alt, ..Mods::default() };
    let name = match *name {
        KeyName::Escape => KeyName::Escape,
        KeyName::Left if alt && !ctrl && !shift => KeyName::Left,
        KeyName::F(n @ 1..=12) => KeyName::F(n),
        KeyName::Delete if ctrl || shift || alt => KeyName::Delete,
        KeyName::Char(c @ ('[' | ']')) if mdshared_ui::keys::MAC && ctrl && !alt && !shift => KeyName::Char(c),
        KeyName::Char(c) if ctrl && !alt && c.is_ascii_alphanumeric() => {
            let c = c.to_ascii_lowercase();
            if matches!(c, 'c' | 'a' | 'x' | 'v' | 'z' | 'y') { return None; }
            KeyName::Char(c)
        }
        _ => return None,
    };
    Some((name, out))
}

#[cfg(test)]
#[test]
fn the_window_keeps_the_same_shortcuts_from_a_servo_page_as_from_webview2() {
    let named = |vk: u32| -> Option<KeyName> {
        Some(match vk {
            0x1B => KeyName::Escape,
            0x25 => KeyName::Left,
            0x2E => KeyName::Delete,
            0x70..=0x7B => KeyName::F((vk - 0x6F) as u8),
            0x30..=0x39 | 0x41..=0x5A => KeyName::Char(char::from_u32(vk)?.to_ascii_lowercase()),
            0x0D => KeyName::Enter,
            0x09 => KeyName::Tab,
            0x20 => KeyName::Space,
            0x21 => KeyName::PageUp,
            0x22 => KeyName::PageDown,
            0x26 => KeyName::Up,
            0x28 => KeyName::Down,
            _ => return None,
        })
    };
    for vk in 0..=0xFFu32 {
        let Some(name) = named(vk) else { continue };
        for bits in 0..8u8 {
            let (ctrl, shift, alt) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            let mods = Mods { ctrl, shift, alt, ..Mods::default() };
            assert_eq!(accel_of(&name, mods), accel_key(vk, ctrl, shift, alt), "{name:?} {mods:?}");
        }
    }
}

/// File previews own horizontal navigation even when WebView2 has the keyboard.
pub fn file_accel_key(vk: u32, ctrl: bool, shift: bool, alt: bool, app_undo: bool) -> Option<(KeyName, Mods)> {
    let mods = Mods { ctrl, shift, alt, ..Mods::default() };
    if app_undo && vk == 0x5A && preview_undo_key(&KeyName::Char('z'), mods) {
        return Some((KeyName::Char('z'), mods));
    }
    if !ctrl && !shift && !alt {
        match vk {
            0x25 => return Some((KeyName::Left, Mods::default())),
            0x27 => return Some((KeyName::Right, Mods::default())),
            _ => {}
        }
    }
    if alt && vk == 0x25 { return None; }
    accel_key(vk, ctrl, shift, alt)
}

pub fn preview_undo_key(name: &KeyName, mods: Mods) -> bool {
    matches!(name, KeyName::Char('z' | 'Z')) && mods.ctrl && !mods.shift && !mods.alt
}

/// What a new show of the page has under it while it lays out and fades in (`mailview.rs`
/// SHELL_JS `away`, `over`, `keep`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Under {
    /// Another message: the one on screen goes from view at once, so the page's own ground shows
    /// until the new one is laid out, and it fades in from that, never over the message before.
    Ground,
    /// The same message shown again (images allowed, a conversation's fill): it stays under the
    /// new frame, which fades in over it.
    Same,
    /// The same message in new colours: as `Same`, and the new frame takes its scroll position.
    Keep,
    /// Another message whose page the view keeps as this number (`warm.rs`): swapped in, at once
    /// when it is laid out, over the message on screen. Should the view not have it after all, the
    /// page is made as for `Ground` (and the view says `miss`).
    SwapIn(u64),
}

impl Under {
    /// What the page needs on screen under a show of `next`, when it showed `shown` last: only the
    /// same message (both known) may stay under it.
    pub fn of(shown: Option<&str>, next: Option<&str>) -> Under {
        match (shown, next) { (Some(a), Some(b)) if a == b => Under::Same, _ => Under::Ground }
    }

    /// The shell's call after `window.__bb.show(..)`, in the same script (no frame between them).
    pub fn suffix(self) -> &'static str {
        match self { Under::Ground | Under::SwapIn(_) => "", Under::Same => ";window.__bb.over()", Under::Keep => ";window.__bb.keep()" }
    }

    /// What comes before `window.__bb.show(..)` in show `seq`'s script: a kept page is swapped in
    /// instead, and only a view that does not have it goes on to the show.
    pub fn prefix(self, seq: u64, bg: &str) -> String {
        match self {
            Under::SwapIn(pid) => format!("window.__bb.swap({seq},{pid},{})||", serde_json::Value::from(bg)),
            _ => String::new(),
        }
    }
}

/// A script that shows a page (a show, or a kept page swapped in with the show after it): a later
/// one replaces one still waiting for the shell.
pub fn is_show_script(js: &str) -> bool { js.starts_with("window.__bb.show(") || js.starts_with("window.__bb.swap(") }

/// The page show `seq` is known to measure before it shows (a kept page, `warm.rs`): the reader
/// sizes its slot to it at once, not a frame after the page reports it.
pub fn premeasure(seq: u64, h: f32, wide: bool) {
    if !h.is_finite() || h <= 0.0 { return; }
    if wide { WIDE_OF.store(seq, Ordering::Relaxed); } else if WIDE_OF.load(Ordering::Relaxed) == seq { WIDE_OF.store(0, Ordering::Relaxed); }
    HEIGHT.store(h.min(1.0e7) as u32, Ordering::Relaxed);
    HEIGHT_OF.store(seq, Ordering::Relaxed);
}

/// What a show sends for a kept page laid out (`Under::SwapIn`): not its document, which the view
/// has, but a stand-in that says the same of remote content (`mailview::page_allows_remote`, which
/// Servo's gate follows). Shown only if the view does not have the page after all, and then
/// replaced at once (`WebEvent::Miss`).
pub fn kept_stub(remote: bool) -> &'static str {
    if remote {
        "<!doctype html><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src https: data:\">"
    } else {
        "<!doctype html><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'\">"
    }
}

/// `prepped:pid:h:w` from the shell: page `pid` made ahead is laid out, `h` px tall, wider than
/// its view when `w` is 1.
pub fn parse_prepped(spec: &str) -> Option<WebEvent> {
    let mut it = spec.split(':');
    let pid = it.next()?.parse::<u64>().ok()?;
    let h = it.next()?.parse::<f32>().ok().filter(|h| h.is_finite() && *h >= 0.0)?;
    Some(WebEvent::Prepped(pid, h.min(1.0e7), it.next() == Some("1")))
}

/// `fronted:pid:1` (or `:0`) from the shell (`WebEvent::Fronted`).
pub fn parse_fronted(spec: &str) -> Option<WebEvent> {
    let (pid, ok) = spec.split_once(':')?;
    Some(WebEvent::Fronted(pid.parse().ok()?, ok == "1"))
}

/// The page as the view's engine is given it: Servo's has its remote sources moved aside when its
/// policy lets none in (`servo::page`), the system engines' is as it is.
pub fn engine_page(html: &str, servo: bool) -> std::borrow::Cow<'_, str> {
    let _ = servo;
    std::borrow::Cow::Borrowed(html)
}

/// How the view is placed in a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place { Shown, Parked, Hidden }

impl Default for Place { fn default() -> Self { Self::Hidden } }

/// Where the view goes: hidden with nothing to show, parked (alive, off the window) when its slot
/// is too small, scrolled out or covered by a popup, else shown.
pub fn placement(slot: Rect, has_page: bool, covered: bool) -> Place {
    if !has_page { return Place::Hidden; }
    if covered || slot.w < 24.0 || slot.h < 24.0 { return Place::Parked; }
    Place::Shown
}

/// Whether a captured picture is all black (`PrintWindow` of a covered or occluded
/// compositor child): then the fallback (`CapturePreview`) is used.
pub fn all_black(rgba: &[u8]) -> bool {
    rgba.chunks_exact(4).step_by(7).all(|p| p[0] < 4 && p[1] < 4 && p[2] < 4)
}

/// A frame of the page may only (re)load the message's own `srcdoc` (or start blank); any other
/// frame navigation (a shadow-root link, a form, a redirect) is cancelled.
pub fn frame_navigation_allowed(url: &str) -> bool {
    matches!(url.trim().to_ascii_lowercase().as_str(), "about:srcdoc" | "about:blank")
}

/// The colour under the Files preview's page until the document has drawn: the host fills the
/// slot with it and the view's own background is it (R5). A page draws on `mailview::FILE_BG`
/// (white); WebView2's PDF viewer draws a #e6e6e6 frame first (then its own dark backdrop under
/// the white pages), so a PDF waits on that colour and its first frame is no flash.
pub const PDF_STAGE_BG: &str = "#e6e6e6";

/// `PDF_STAGE_BG` for a PDF, the page's own white for a document.
pub fn file_stage_bg(pdf: bool) -> &'static str { if pdf { PDF_STAGE_BG } else { crate::mailview::FILE_BG } }

/// `#rrggbb` (a page colour, `mailview::reader_bg`) as RGB; a mid dark grey for anything else.
pub fn rgb_of(hex: &str) -> [u8; 3] {
    let h = hex.trim().trim_start_matches('#');
    let byte = |i: usize| h.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok());
    match (h.len() >= 6, byte(0), byte(2), byte(4)) {
        (true, Some(r), Some(g), Some(b)) => [r, g, b],
        _ => [32, 32, 32],
    }
}

/// The view's own background (what shows before its page has drawn): opaque `hex`.
fn rgba_of(hex: &str) -> (u8, u8, u8, u8) { let [r, g, b] = rgb_of(hex); (r, g, b, 255) }

/// Monotonic generation counter for main reader views (`tag == 0`): carried through async UI
/// callbacks so events from a retired reader are dropped instead of mutating its replacement
/// (SL-16).
static READER_GEN: AtomicU64 = AtomicU64::new(1);

/// Allocates a fresh nonzero reader generation.
pub fn next_reader_gen() -> u64 {
    READER_GEN.fetch_add(1, Ordering::Relaxed)
}

/// What view `tag` said goes to the window: the reader's own view is 0, a conversation card's
/// page has its own number (`window/thread_web.rs`).
#[allow(dead_code)]
fn send_from(tag: u32, ev: WebEvent) { send_input_for(tag, 0, 0, ev); }

fn send_from_for(tag: u32, reader_gen: u64, ev: WebEvent) { send_input_for(tag, reader_gen, 0, ev); }

#[allow(dead_code)]
fn send_input(tag: u32, show: u64, ev: WebEvent) { send_input_for(tag, 0, show, ev); }

fn send_input_for(tag: u32, reader_gen: u64, show: u64, ev: WebEvent) {
    match tag {
        0 => crate::ui::post::hop(move |sh, cx| sh.web_event_for(cx, reader_gen, ev)),
        tag if tag & FILES_TAG != 0 => crate::ui::post::hop(move |sh, cx| sh.files_web_event(cx, tag, ev)),
        _ => crate::ui::post::hop(move |sh, cx| sh.card_web_event(cx, tag, show, ev)),
    };
}


fn parse_engaged(s: &str) -> Option<WebEvent> {
    s.strip_prefix("engaged:").and_then(|n| n.parse().ok()).map(WebEvent::Engaged)
}

fn parse_anchor(s: &str) -> Option<WebEvent> {
    let (seq, y) = s.strip_prefix("anchor:")?.split_once(':')?;
    let seq = seq.parse().ok()?;
    let y: f32 = y.parse().ok()?;
    (y.is_finite() && y >= 0.0).then_some(WebEvent::Anchor(seq, y))
}

#[allow(dead_code)]
fn receive_page(tag: u32, b: &str, stamped_links: bool, revealed: impl Fn(u64)) {
    receive_page_for(tag, 0, b, stamped_links, revealed);
}

fn receive_page_for(tag: u32, reader_gen: u64, b: &str, stamped_links: bool, revealed: impl Fn(u64)) {
    let ev = if b == "shell" { Some(WebEvent::Shell) }
        // `ready:n:colour`: the page's own background comes with it (a layer's ground, `win_layer.rs`)
        else if let Some(n) = b.strip_prefix("ready:") { parse_ready(n).map(|(n, _)| WebEvent::Ready(n)) }
        else if let Some(n) = b.strip_prefix("revealed:") {
            n.parse().ok().map(|n| {
                revealed(n);
                WebEvent::Revealed(n)
            })
        }
        // a card's page keeps its own height
        else if let (true, Some(m)) = (tag != 0, b.strip_prefix("height:").or_else(|| b.strip_prefix("resize:"))) {
            parse_measure(m).map(|(s, h, w)| WebEvent::Height(s, h, w))
        }
        // the first height comes before `revealed`; a later one (images, a resize) redraws
        else if let Some(m) = b.strip_prefix("height:") { measured(m); None }
        else if let Some(m) = b.strip_prefix("resize:") { measured(m).map(WebEvent::Revealed) }
        else if let (0, Some(p)) = (tag, b.strip_prefix("prepped:")) { parse_prepped(p) }
        else if let (0, Some(n)) = (tag, b.strip_prefix("miss:")) { n.parse().ok().map(WebEvent::Miss) }
        else if let (0, Some(f)) = (tag, b.strip_prefix("fronted:")) { parse_fronted(f) }
        else if tag == 0 && b == "unfronted:0" { Some(WebEvent::Unfronted) }
        else if b == "input" { Some(WebEvent::Input) }
        else if let Some(ev) = parse_engaged(b) { Some(ev) }
        else if let Some(ev) = parse_anchor(b) { Some(ev) }
        else if let Some(k) = b.strip_prefix("key:") {
            if let Some((show, key)) = page_input(k) {
                if let Some(event) = page_key(key) { send_input_for(tag, reader_gen, show, event); }
            }
            None
        }
        else if let (true, Some(u)) = (stamped_links || (tag != 0 && tag & FILES_TAG == 0), b.strip_prefix("link:")) {
            if let Some((show, url)) = page_input(u) {
                send_input_for(tag, reader_gen, show, WebEvent::Link(url.into()));
            }
            None
        }
        else if let Some(r) = b.strip_prefix("riskylink:") {
            if let Some((show, ev)) = page_input(r).and_then(|(show, j)| risky_link(j).map(|ev| (show, ev))) {
                // with its text: a mail attachment's preview asks about it (`files_web_event`)
                send_input_for(tag, reader_gen, show, ev);
            }
            None
        }
        else if let Some(j) = b.strip_prefix("ctx:") { crate::ui::body_menu::parse(j).map(WebEvent::Body) }
        else if let Some(j) = b.strip_prefix("code:") { page_code(j) }
        else if let Some(d) = b.strip_prefix("wheel:") { parse_wheel(d).map(WebEvent::Wheel) }
        else if let Some(s) = b.strip_prefix("sel:") {
            if let Some((show, on)) = parse_selection(s) {
                send_input(tag, show, WebEvent::Selection(show, on));
            }
            None
        }
        else { None };
    if let Some(ev) = ev { send_from_for(tag, reader_gen, ev); }
}

mod macos;
pub use macos::MailWeb;

/// `ready:` from the shell: the show and, when the shell said it, the page's own background
/// (`ready:5:rgb(1, 2, 3)`); an older `ready:5` has none.
pub fn parse_ready(spec: &str) -> Option<(u64, Option<[u8; 3]>)> {
    match spec.split_once(':') {
        Some((n, bg)) => Some((n.parse().ok()?, css_rgb(bg))),
        None => Some((spec.parse().ok()?, None)),
    }
}

/// A CSS `#rrggbb` or `rgb()`/`rgba()` (opaque) colour.
fn css_rgb(s: &str) -> Option<[u8; 3]> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix('#') {
        if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
        let byte = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok();
        return Some([byte(0)?, byte(2)?, byte(4)?]);
    }
    let inner = s.strip_prefix("rgba(").or_else(|| s.strip_prefix("rgb("))?.strip_suffix(')')?;
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    if !(parts.len() == 3 || parts.len() == 4) { return None; }
    if parts.len() == 4 {
        let a: f32 = parts[3].parse().ok()?;
        if a < 1.0 { return None; }
    }
    let ch = |p: &str| p.parse::<f32>().ok().filter(|v| v.is_finite() && (0.0..=255.0).contains(v)).map(|v| v.round() as u8);
    Some([ch(parts[0])?, ch(parts[1])?, ch(parts[2])?])
}

/// The message pages the reader's view keeps to show again at once (c18-switch-speed).
pub mod warm;

/// Whether Servo is requested (always false: this fork renders HTML with WKWebView only).
pub fn servo_pages() -> bool { false }

/// Whether Servo is ready (never).
pub fn servo_ready() -> bool { false }

/// Whether Servo is starting (never).
pub fn servo_starting() -> bool { false }

/// Servo's state for the automation probe (none).
pub fn servo_status() -> Option<String> { None }

/// Whether the pages are composition layers now (never: a native child view is always used).
pub fn layers_active() -> bool { false }



/// The text reader is used on platforms without a native browser backend.


#[cfg(test)]
mod tests {

    #[test]
    fn only_the_same_message_stays_under_a_new_show() {
        // another message (or none known): the one on screen goes from view at once
        assert_eq!(Under::of(Some("a"), Some("b")), Under::Ground);
        assert_eq!(Under::of(None, Some("b")), Under::Ground);
        assert_eq!(Under::of(Some("a"), None), Under::Ground);
        assert_eq!(Under::of(None, None), Under::Ground);
        // the same message shown again: it stays under the new frame
        assert_eq!(Under::of(Some("a"), Some("a")), Under::Same);
        assert_eq!(Under::Ground.suffix(), "");
        assert_eq!(Under::Same.suffix(), ";window.__bb.over()");
        assert_eq!(Under::Keep.suffix(), ";window.__bb.keep()");
        // a kept page: swapped in first, and only a view without it makes the page
        assert_eq!(Under::SwapIn(7).suffix(), "");
        assert_eq!(Under::SwapIn(7).prefix(12, "#fff"), "window.__bb.swap(12,7,\"#fff\")||");
        assert_eq!(Under::Ground.prefix(12, "#fff"), "");
        assert_eq!(Under::Same.prefix(12, "#fff"), "");
        // the stand-in sent for a kept page says the same of remote content as the page
        assert!(crate::mailview::page_allows_remote(kept_stub(true)));
        assert!(!crate::mailview::page_allows_remote(kept_stub(false)));
        assert_eq!(parse_prepped("13:840.5:1"), Some(WebEvent::Prepped(13, 840.5, true)));
        assert_eq!(parse_prepped("13:840:0"), Some(WebEvent::Prepped(13, 840.0, false)));
        assert_eq!(parse_prepped("13:-4:0"), None);
        assert_eq!(parse_prepped("x:4:0"), None);
        assert_eq!(parse_fronted("13:1"), Some(WebEvent::Fronted(13, true)));
        assert_eq!(parse_fronted("13:0"), Some(WebEvent::Fronted(13, false)));
        assert_eq!(parse_fronted("13"), None);
    }
    use super::*;

    #[test]
    fn a_page_colour_reads_as_the_views_background() {
        assert_eq!(rgb_of("#202020"), [0x20, 0x20, 0x20]);
        assert_eq!(rgb_of("#FBFBFB"), [0xfb, 0xfb, 0xfb]);
        assert_eq!(rgb_of(file_stage_bg(true)), [0xe6, 0xe6, 0xe6]);
        assert_eq!(rgb_of(file_stage_bg(false)), [0xff, 0xff, 0xff]);
        // never white for something unexpected: a dark grey
        assert_eq!(rgb_of("rgb(1,2,3)"), [32, 32, 32]);
        assert_eq!(rgb_of("#12"), [32, 32, 32]);
    }

    #[test]
    fn external_drop_converts_the_child_event_point_at_high_dpi() {
        let size = (1280.0, 800.0);
        assert_eq!(drop_client_point((150, 30), (1050, 120), 1.5, size), Some((800.0, 100.0)));
        assert_eq!(drop_client_point((960, 50), (1050, 120), 1.5, size), None);
        assert_eq!(drop_client_point((1, -200), (1050, 120), 1.5, size), None);
    }

    #[test]
    fn file_accelerator_claims_ctrl_z_only_for_an_app_undo() {
        assert!(file_accel_key(0x5A, true, false, false, false).is_none());
        assert!(matches!(file_accel_key(0x5A, true, false, false, true), Some((KeyName::Char('z'), _))));
        assert!(file_accel_key(0x5A, true, true, false, true).is_none());
    }

    #[test]
    fn a_frame_may_only_load_its_srcdoc() {
        assert!(frame_navigation_allowed("about:srcdoc") && frame_navigation_allowed("about:blank"));
        assert!(!frame_navigation_allowed("https://evil.example/") && !frame_navigation_allowed("data:text/html,x") && !frame_navigation_allowed("javascript:1"));
    }

    #[test]
    fn the_link_policy_at_click_time() {
        assert_eq!(link_action("https://example.com/a", false), LinkAct::Browser("https://example.com/a".into()));
        assert_eq!(link_action(" HTTP://example.com ", false), LinkAct::Browser("HTTP://example.com".into()));
        assert_eq!(link_action("mailto:ada@example.com?subject=Hi", false), LinkAct::Compose("mailto:ada@example.com?subject=Hi".into()));
        // links off (reported as phishing): nothing opens, not even mail
        assert_eq!(link_action("https://example.com/a", true), LinkAct::Refuse);
        assert_eq!(link_action("mailto:ada@example.com", true), LinkAct::Refuse);
        for bad in ["javascript:alert(1)", "file:///C:/x", "data:text/html,hi", "ms-settings:", ""] {
            assert_eq!(link_action(bad, false), LinkAct::Refuse, "{bad}");
        }
    }

    #[test]
    fn the_navigation_lock_keeps_the_view_on_the_message() {
        // before the shell loaded its own page may load
        assert_eq!(navigation("data:text/html,shell", false, false), (true, None));
        // locked: only message frames; a web link goes to the browser, the view stays
        assert_eq!(navigation("about:srcdoc", true, false), (true, None));
        assert_eq!(navigation("about:blank", true, false), (true, None));
        assert_eq!(navigation("data:text/html,evil", true, false), (false, None));
        assert_eq!(navigation("https://evil.example/", true, false), (false, Some("https://evil.example/".into())));
        assert_eq!(navigation("https://evil.example/", true, true), (false, None), "links off: not even the browser");
        assert_eq!(navigation("file:///C:/Windows", true, false), (false, None));
        assert_eq!(navigation("mailto:a@b.c", true, false), (false, None));
    }

    #[test]
    fn keys_from_the_page_reach_the_window() {
        let key = |name, mods, repeat| Some(WebEvent::Key { name, mods, repeat });
        assert_eq!(page_key("|r"), key(KeyName::Char('r'), Mods::default(), false));
        assert_eq!(page_key("s|R"), key(KeyName::Char('R'), Mods { shift: true, ..Mods::default() }, false));
        assert_eq!(page_key("|Escape"), key(KeyName::Escape, Mods::default(), false));
        assert_eq!(page_key("|Delete"), key(KeyName::Delete, Mods::default(), false));
        assert_eq!(page_key("r|Delete"), key(KeyName::Delete, Mods::default(), true));
        assert_eq!(page_key("csr|g"), key(KeyName::Char('g'), Mods { ctrl: true, shift: true, ..Mods::default() }, true));
        assert_eq!(page_key("|ArrowLeft"), None);
        assert_eq!(page_key("r|PageDown"), key(KeyName::PageDown, Mods::default(), true));
        assert_eq!(page_key("s| "), key(KeyName::Space, Mods { shift: true, ..Mods::default() }, false));
        assert_eq!(page_key("nonsense"), None);
        // accelerators: F6 leaves the view, Ctrl shortcuts reach the window, editing keys stay
        assert_eq!(accel_key(0x75, false, false, false), Some((KeyName::F(6), Mods::default())));
        assert_eq!(accel_key(0x75, false, true, false), Some((KeyName::F(6), Mods { shift: true, ..Mods::default() })));
        assert_eq!(accel_key(0x1B, false, false, false), Some((KeyName::Escape, Mods::default())));
        assert_eq!(accel_key(0x25, false, false, true), Some((KeyName::Left, Mods { alt: true, ..Mods::default() })));
        assert!(file_accel_key(0x25, false, false, true, false).is_none());
        let bracket = mdshared_ui::keys::MAC.then(|| (KeyName::Char('['), Mods { ctrl: true, ..Mods::default() }));
        assert_eq!(accel_key(0xDB, true, false, false), bracket);
        assert_eq!(accel_key(0xDB, true, true, false), None);
        assert_eq!(accel_key(0x52, true, true, false), Some((KeyName::Char('r'), Mods { ctrl: true, shift: true, ..Mods::default() })));
        for editing in [0x43, 0x41, 0x58, 0x56, 0x5A, 0x59] { assert_eq!(accel_key(editing, true, false, false), None); }
        assert_eq!(accel_key(0x52, false, false, false), None, "a plain letter is the page's (it posts the shortcut itself)");
    }

    #[test]
    fn the_view_is_parked_when_covered_or_too_small() {
        let slot = Rect::new(10.0, 10.0, 400.0, 300.0);
        assert_eq!(placement(slot, true, false), Place::Shown);
        assert_eq!(placement(slot, true, true), Place::Parked);
        assert_eq!(placement(Rect::new(0.0, 0.0, 400.0, 10.0), true, false), Place::Parked);
        assert_eq!(placement(slot, false, false), Place::Hidden);
        assert!(all_black(&[0, 0, 0, 255, 1, 2, 3, 255]));
        assert!(!all_black(&[200, 0, 0, 255]));
    }

    #[test]
    fn engaged_ipc_message_parses_show_sequence() {
        assert_eq!(parse_engaged("engaged:42"), Some(WebEvent::Engaged(42)));
        assert_eq!(parse_engaged("engaged:0"), Some(WebEvent::Engaged(0)));
        assert_eq!(parse_engaged("engaged:bad"), None);
        assert_eq!(parse_engaged("engaged:"), None);
        assert_eq!(parse_engaged("other:42"), None);
        assert_eq!(parse_anchor("anchor:7:320"), Some(WebEvent::Anchor(7, 320.0)));
        assert_eq!(parse_anchor("anchor:7:0"), Some(WebEvent::Anchor(7, 0.0)));
        assert_eq!(parse_anchor("anchor:7:-5"), None);
        assert_eq!(parse_anchor("anchor:7:NaN"), None);
        assert_eq!(parse_anchor("anchor:bad:10"), None);
    }
}
