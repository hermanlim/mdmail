//! Where the sign-in secrets live (remembered sessions, the admin API key, the AI key).
//!
//! * One set per profile (`profile.rs`): the entry is `mdmail/<profile>/<name>`, so two
//!   profiles never share a secret.
//! * Windows: a generic credential written with `CRED_PERSIST_LOCAL_MACHINE` (C# port ADR 0008:
//!   refresh tokens must not roam with the Windows profile; the `keyring` crate can only write
//!   `CRED_PERSIST_ENTERPRISE`), the value as UTF-8. Linux: Secret Service through `keyring`.
//!   macOS: one generic password in the user's Keychain holding all the profile's secrets as a
//!   JSON object, so one Keychain prompt covers them all at launch.
//! * Upgrade from 0.1.0, which wrote `session.Barbican` and friends (service `Barbican`, user
//!   `<name>`) through `keyring`: the default profile adopts such an entry the first time it is
//!   read (copy, read back, then remove the old one). Other profiles never look at the old names.
//!   A downgrade to 0.1.0 after that signs in again.
use crate::profile;

/// The entry for a secret of a profile.
pub fn target(profile: &str, name: &str) -> String {
    format!("mdmail/{profile}/{name}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadError;

/// A place secrets can be kept: the real store, or a fake in the tests.
pub trait Backend {
    fn read(&self, target: &str) -> Option<String>;
    fn read_checked(&self, target: &str) -> Result<Option<String>, ReadError> { Ok(self.read(target)) }
    fn write(&self, target: &str, value: &str) -> bool;
    fn remove(&self, target: &str);
    /// The 0.1.0 entry (service `Barbican`, user `name`).
    fn read_legacy(&self, name: &str) -> Option<String>;
    fn read_legacy_checked(&self, name: &str) -> Result<Option<String>, ReadError> { Ok(self.read_legacy(name)) }
    fn remove_legacy(&self, name: &str);
}

/// A metadata-only lookup, separate from the interface that can read or change secret values.
pub(crate) trait Presence {
    fn contains(&self, target: &str) -> bool;
    fn contains_legacy(&self, name: &str) -> bool;
}

pub(crate) fn contains(b: &dyn Presence, profile: &str, name: &str) -> bool {
    b.contains(&target(profile, name)) || (profile::is_default(profile) && b.contains_legacy(name))
}

/// Where a secret read came from (for the one diagnostic line per start; never a value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The profile's own entry (`mdmail/<profile>/<name>`).
    New,
    /// A 0.1.0 entry, adopted just now.
    Legacy,
    /// Nothing stored.
    None,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self { Source::New => "new", Source::Legacy => "legacy", Source::None => "none" }
    }
}

/// A secret of `profile`; the default profile adopts a 0.1.0 entry when it has none of its own.
pub fn load(b: &dyn Backend, profile: &str, name: &str) -> Option<String> {
    load_with_source(b, profile, name).0
}

/// Inspect the current and legacy keys without migrating either. Absence is distinct from
/// an unavailable store. Conflicting copies cannot establish what the full inventory contains.
pub fn load_checked(b: &dyn Backend, profile: &str, name: &str) -> Result<Option<String>, ReadError> {
    let current = b.read_checked(&target(profile, name))?;
    if !profile::is_default(profile) { return Ok(current); }
    let legacy = b.read_legacy_checked(name)?;
    match (&current, &legacy) {
        (Some(a), Some(b)) if a != b => Err(ReadError),
        _ => Ok(current.or(legacy)),
    }
}

/// [`load`], and where the value came from.
pub fn load_with_source(b: &dyn Backend, profile: &str, name: &str) -> (Option<String>, Source) {
    let t = target(profile, name);
    if let Some(v) = b.read(&t) { return (Some(v), Source::New); }
    if !profile::is_default(profile) { return (None, Source::None); }
    let Some(old) = b.read_legacy(name) else {
        // another instance may have migrated between the two reads
        return match b.read(&t) { Some(v) => (Some(v), Source::New), None => (None, Source::None) };
    };
    if b.write(&t, &old) && b.read(&t).as_deref() == Some(old.as_str()) {
        b.remove_legacy(name);
    }
    (Some(old), Source::Legacy)
}

/// Store a secret; the default profile also drops a stale 0.1.0 copy. False when it could not
/// be written (the old copy is then kept).
pub fn save(b: &dyn Backend, profile: &str, name: &str, value: &str) -> bool {
    if !b.write(&target(profile, name), value) { return false; }
    if profile::is_default(profile) { b.remove_legacy(name); }
    true
}

/// Remove a secret (sign-out): the profile's own entry, and for the default profile the 0.1.0 one.
pub fn forget(b: &dyn Backend, profile: &str, name: &str) {
    b.remove(&target(profile, name));
    if profile::is_default(profile) { b.remove_legacy(name); }
}

// ---- the real store for this process ----

// A unit-test process keeps its secrets in memory: it never writes to (or leaves anything in)
// the real Credential Manager / Secret Service.
/// The demo, and an automated test run that asks for it (`MDMAIL_TEST_MEMORY_SECRETS`), keep
/// secrets in memory: a test run must never fill the real Credential Manager / Keychain.
#[cfg(not(test))]
fn in_memory() -> bool {
    crate::ui::demo::enabled()
        || (crate::automation::enabled() && std::env::var_os("MDMAIL_TEST_MEMORY_SECRETS").is_some())
}
#[cfg(not(test))]
pub(crate) fn store() -> &'static dyn Backend {
    if in_memory() { &demo::Demo } else { &Os }
}
#[cfg(test)]
pub(crate) fn store() -> &'static mem::Mem { &mem::Mem }

pub fn get(name: &str) -> Option<String> { load(store(), profile::current(), name) }
#[cfg(not(test))]
pub(crate) fn exists(name: &str) -> bool {
    let backend: &dyn Presence = if in_memory() { &demo::Demo } else { &Os };
    contains(backend, profile::current(), name)
}
#[cfg(test)]
pub(crate) fn exists(name: &str) -> bool { contains(store(), profile::current(), name) }
pub fn set(name: &str, value: &str) -> bool { save(store(), profile::current(), name, value) }
pub fn delete(name: &str) { forget(store(), profile::current(), name) }

#[cfg(not(test))]
mod demo {
    use super::Backend;
    use std::{collections::HashMap, sync::{Mutex, OnceLock}};

    fn entries() -> &'static Mutex<HashMap<String, String>> {
        static ENTRIES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
        ENTRIES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(super) struct Demo;
    impl super::Presence for Demo {
        fn contains(&self, t: &str) -> bool { entries().lock().unwrap().contains_key(t) }
        fn contains_legacy(&self, _: &str) -> bool { false }
    }
    impl Backend for Demo {
        fn read(&self, t: &str) -> Option<String> { entries().lock().unwrap().get(t).cloned() }
        fn write(&self, t: &str, v: &str) -> bool { entries().lock().unwrap().insert(t.into(), v.into()); true }
        fn remove(&self, t: &str) { entries().lock().unwrap().remove(t); }
        fn read_legacy(&self, _: &str) -> Option<String> { None }
        fn remove_legacy(&self, _: &str) {}
    }
}

#[cfg(test)]
mod mem {
    use super::Backend;
    use std::collections::HashMap;
    use std::sync::Mutex;

    static NEW: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

    fn with<R>(f: impl FnOnce(&mut HashMap<String, String>) -> R) -> R {
        f(NEW.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new))
    }

    /// The in-process store the `get`/`set`/`delete` of a test process use.
    pub struct Mem;
    impl super::Presence for Mem {
        fn contains(&self, t: &str) -> bool { with(|m| m.contains_key(t)) }
        fn contains_legacy(&self, _: &str) -> bool { false }
    }
    impl Backend for Mem {
        fn read(&self, t: &str) -> Option<String> { with(|m| m.get(t).cloned()) }
        fn write(&self, t: &str, v: &str) -> bool { with(|m| m.insert(t.into(), v.into())); true }
        fn remove(&self, t: &str) { with(|m| m.remove(t)); }
        fn read_legacy(&self, _: &str) -> Option<String> { None }
        fn remove_legacy(&self, _: &str) {}
    }
}

// (a test process uses the in-memory store instead, see `store`)
#[cfg_attr(test, allow(dead_code))]
pub(crate) struct Os;

impl Presence for Os {
    fn contains(&self, target: &str) -> bool { os::contains(target) }
    fn contains_legacy(&self, name: &str) -> bool { os::contains_legacy(name) }
}

impl Backend for Os {
    fn read(&self, target: &str) -> Option<String> { self.read_checked(target).ok().flatten() }
    fn read_checked(&self, target: &str) -> Result<Option<String>, ReadError> { os::read(target) }
    fn write(&self, target: &str, value: &str) -> bool { os::write(target, value) }
    fn remove(&self, target: &str) { os::remove(target) }
    fn read_legacy(&self, name: &str) -> Option<String> {
        self.read_legacy_checked(name).ok().flatten()
    }
    fn read_legacy_checked(&self, name: &str) -> Result<Option<String>, ReadError> {
        keyring_read("Barbican", name)
    }
    fn remove_legacy(&self, name: &str) {
        if let Ok(e) = keyring::Entry::new("Barbican", name) { let _ = e.delete_credential(); }
    }
}

fn keyring_read(service: &str, name: &str) -> Result<Option<String>, ReadError> {
    match keyring::Entry::new(service, name).and_then(|entry| entry.get_password()) {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(ReadError),
    }
}



mod os {
    use super::ReadError;
    use security_framework::item::{ItemClass, ItemSearchOptions};
    use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
    use std::collections::HashMap;
    use std::sync::Mutex;

    const SERVICE: &str = "mdmail";
    /// macOS holds every mdmail secret in one Keychain item (a JSON object keyed by target),
    /// so the Keychain asks once at launch instead of once per secret. Older per-secret items
    /// (service `mdmail`, account = target) are moved into the vault the first time each is read.
    const VAULT: &str = "vault";

    enum State { Loaded(HashMap<String, String>), Failed }
    static VAULT_STATE: Mutex<Option<State>> = Mutex::new(None);

    fn load_map() -> Result<HashMap<String, String>, ReadError> {
        let mut guard = VAULT_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = &*guard {
            return match state {
                State::Loaded(map) => Ok(map.clone()),
                State::Failed => Err(ReadError),
            };
        }
        let map = match super::keyring_read(SERVICE, VAULT) {
            Ok(Some(text)) => serde_json::from_str::<HashMap<String, String>>(&text).map_err(|_| ReadError)?,
            Ok(None) => HashMap::new(),
            Err(e) => {
                *guard = Some(State::Failed);
                return Err(e);
            }
        };
        *guard = Some(State::Loaded(map.clone()));
        Ok(map)
    }

    fn store_map(map: &HashMap<String, String>) -> bool {
        let Ok(text) = serde_json::to_string(map) else { return false; };
        let saved = keyring::Entry::new(SERVICE, VAULT).and_then(|entry| entry.set_password(&text)).is_ok();
        if saved {
            let mut guard = VAULT_STATE.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(State::Loaded(map.clone()));
        }
        saved
    }

    fn listed(service: &str, account: &str) -> bool {
        let Ok(keychain) = SecKeychain::default_for_domain(SecPreferencesDomain::User) else { return false; };
        ItemSearchOptions::new()
            .keychains(&[keychain])
            .class(ItemClass::generic_password())
            .service(service)
            .account(account)
            .load_attributes(true)
            .limit(1)
            .search()
            .is_ok_and(|items| !items.is_empty())
    }

    pub fn contains(target: &str) -> bool {
        load_map().map_or(false, |map| map.contains_key(target)) || listed(SERVICE, target)
    }
    pub fn contains_legacy(name: &str) -> bool { listed("Barbican", name) }
    pub fn read(target: &str) -> Result<Option<String>, ReadError> {
        let mut map = load_map()?;
        if let Some(value) = map.get(target) { return Ok(Some(value.clone())); }
        if target == VAULT { return Ok(None); }
        // move an older per-secret Keychain item into the vault (one last prompt for it)
        match super::keyring_read(SERVICE, target) {
            Ok(Some(value)) => {
                map.insert(target.to_owned(), value.clone());
                let _ = store_map(&map);
                Ok(Some(value))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub fn write(target: &str, value: &str) -> bool {
        let Ok(mut map) = load_map() else { return false; };
        if target == VAULT { return false; }
        map.insert(target.to_owned(), value.to_owned());
        store_map(&map)
    }
    pub fn remove(target: &str) {
        if target == VAULT { return; }
        if let Ok(mut map) = load_map() {
            if map.remove(target).is_some() { let _ = store_map(&map); }
        }
        if let Ok(entry) = keyring::Entry::new(SERVICE, target) { let _ = entry.delete_credential(); }
    }
}

/// An in-memory [`Backend`] for tests (never the Credential Manager): the profile's entries, the
/// 0.1.0 ones, and a switch that makes every write fail.
#[cfg(test)]
pub(crate) mod testkit {
    use super::Backend;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    #[derive(Default)]
    pub struct Fake {
        pub new: RefCell<HashMap<String, String>>,
        pub old: RefCell<HashMap<String, String>>,
        pub fail_writes: Cell<bool>,
        pub unreadable: Cell<Option<&'static str>>,
    }

    impl super::Presence for Fake {
        fn contains(&self, t: &str) -> bool { self.new.borrow().contains_key(t) }
        fn contains_legacy(&self, n: &str) -> bool { self.old.borrow().contains_key(n) }
    }

    impl Backend for Fake {
        fn read(&self, t: &str) -> Option<String> { self.new.borrow().get(t).cloned() }
        fn read_checked(&self, t: &str) -> Result<Option<String>, super::ReadError> {
            if self.unreadable.get().is_some_and(|key| t.rsplit('/').next() == Some(key)) { return Err(super::ReadError); }
            Ok(self.read(t))
        }
        fn write(&self, t: &str, v: &str) -> bool {
            if self.fail_writes.get() { return false; }
            self.new.borrow_mut().insert(t.into(), v.into());
            true
        }
        fn remove(&self, t: &str) { self.new.borrow_mut().remove(t); }
        fn read_legacy(&self, n: &str) -> Option<String> { self.old.borrow().get(n).cloned() }
        fn remove_legacy(&self, n: &str) { self.old.borrow_mut().remove(n); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::testkit::Fake;

    #[test]
    fn entries_are_named_per_profile() {
        assert_eq!(target("default", "session"), "mdmail/default/session");
        assert_eq!(target("auto-8792", "accounts"), "mdmail/auto-8792/accounts");
        assert_ne!(target("dev", "session"), target("default", "session"));
        // the names of 0.1.0 (user `session` under service `Barbican`) are never produced
        assert!(target("default", "session").contains('/'));
    }

    #[test]
    fn presence_checks_legacy_without_migrating_and_keeps_profiles_separate() {
        let b = Fake::default();
        b.old.borrow_mut().insert("ai-api-key".into(), "legacy fixture".into());
        assert!(contains(&b, "default", "ai-api-key"));
        assert!(!contains(&b, "dev", "ai-api-key"));
        assert!(b.new.borrow().is_empty());
        assert_eq!(b.old.borrow().get("ai-api-key").map(String::as_str), Some("legacy fixture"));
        b.new.borrow_mut().insert(target("dev", "ai-api-key"), "unbound fixture".into());
        assert!(contains(&b, "dev", "ai-api-key"));
        assert_eq!(b.new.borrow().get(&target("dev", "ai-api-key")).map(String::as_str), Some("unbound fixture"));
    }

    #[test]
    fn two_profiles_never_share_a_secret() {
        let b = Fake::default();
        assert!(save(&b, "default", "session", "mine"));
        assert_eq!(load(&b, "dev", "session"), None);
        assert!(save(&b, "dev", "session", "other"));
        assert_eq!(load(&b, "default", "session").as_deref(), Some("mine"));
        assert_eq!(load(&b, "dev", "session").as_deref(), Some("other"));
        forget(&b, "dev", "session");
        assert_eq!(load(&b, "default", "session").as_deref(), Some("mine"));
    }

    #[test]
    fn default_profile_adopts_the_old_entry_without_losing_it() {
        let b = Fake::default();
        b.old.borrow_mut().insert("session".into(), "{\"kind\":\"password\"}".into());
        assert_eq!(load(&b, "default", "session").as_deref(), Some("{\"kind\":\"password\"}"));
        // copied, and the old one is gone
        assert_eq!(b.new.borrow().get("mdmail/default/session").map(String::as_str), Some("{\"kind\":\"password\"}"));
        assert!(b.old.borrow().is_empty());
        // and reads from now on come from the new entry
        assert_eq!(load(&b, "default", "session").as_deref(), Some("{\"kind\":\"password\"}"));
    }

    #[test]
    fn failed_copy_keeps_the_old_entry() {
        let b = Fake::default();
        b.fail_writes.set(true);
        b.old.borrow_mut().insert("accounts".into(), "[1]".into());
        // still readable, and still there for the next try
        assert_eq!(load(&b, "default", "accounts").as_deref(), Some("[1]"));
        assert_eq!(b.old.borrow().get("accounts").map(String::as_str), Some("[1]"));
        assert!(!save(&b, "default", "accounts", "[2]"));
        assert_eq!(b.old.borrow().get("accounts").map(String::as_str), Some("[1]"));
    }

    #[test]
    fn other_profiles_never_read_the_old_entries() {
        let b = Fake::default();
        b.old.borrow_mut().insert("session".into(), "mine".into());
        assert_eq!(load(&b, "dev", "session"), None);
        assert_eq!(load(&b, "auto-8792", "session"), None);
        // and a sign-out in another profile leaves them alone
        forget(&b, "dev", "session");
        assert!(b.old.borrow().contains_key("session"));
    }

    #[test]
    fn newer_entry_wins_over_the_old_one() {
        let b = Fake::default();
        b.old.borrow_mut().insert("session".into(), "old".into());
        assert!(save(&b, "default", "session", "new"));
        // saving drops the stale copy
        assert!(b.old.borrow().is_empty());
        assert_eq!(load(&b, "default", "session").as_deref(), Some("new"));
    }

    #[test]
    fn sign_out_of_the_default_profile_removes_both() {
        let b = Fake::default();
        b.old.borrow_mut().insert("session".into(), "old".into());
        assert!(save(&b, "default", "accounts", "[]"));
        b.old.borrow_mut().insert("accounts".into(), "stale".into());
        forget(&b, "default", "session");
        forget(&b, "default", "accounts");
        assert_eq!(load(&b, "default", "session"), None);
        assert_eq!(load(&b, "default", "accounts"), None);
        assert!(b.old.borrow().is_empty());
    }

}
