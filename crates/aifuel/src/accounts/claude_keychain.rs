//! Claude Code's macOS Keychain login.
//!
//! On macOS the `claude` CLI keeps its OAuth login in the Keychain, not in
//! `.credentials.json`. The item's service is `Claude Code-credentials`, plus
//! `-<first 8 hex of sha256(config dir)>` when `CLAUDE_CONFIG_DIR` is set.
//! Everywhere else these functions find nothing and change nothing.

use sha2::{Digest, Sha256};
use std::path::Path;

const BASE_SERVICE: &str = "Claude Code-credentials";

/// The Keychain service Claude uses for the login of config dir `dir`.
/// `home_default` is `~/.claude`, the dir Claude uses when the variable is unset.
pub(super) fn service_name(dir: &Path, home_default: &Path) -> String {
    if dir == home_default {
        return BASE_SERVICE.to_owned();
    }
    let digest = Sha256::digest(dir.to_string_lossy().as_bytes());
    let suffix: String = digest
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{BASE_SERVICE}-{suffix}")
}

#[cfg(any(target_os = "macos", test))]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One `security -i` command line that stores `data` under `service`/`account`.
/// The secret travels on stdin, never in the process arguments.
#[cfg(any(target_os = "macos", test))]
pub(super) fn add_command(service: &str, account: &str, data: &[u8]) -> String {
    format!(
        "add-generic-password -U -s {} -a {} -X {}\n",
        quote(service),
        quote(account),
        hex(data)
    )
}

#[cfg(any(target_os = "macos", test))]
fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The login stored for config dir `dir`, or None when there is none.
pub(super) fn read(dir: &Path) -> Result<Option<Vec<u8>>, String> {
    imp::read(&service_for(dir))
}

/// Replace the login stored for `dir`, but only when one exists, so a file
/// based profile never grows a Keychain item. Returns the previous bytes.
pub(super) fn update_existing(dir: &Path, data: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let service = service_for(dir);
    let Some(previous) = imp::read(&service)? else {
        return Ok(None);
    };
    imp::write(&service, data)?;
    Ok(Some(previous))
}

/// Put `data` back after a failed update (best effort, reports the error).
pub(super) fn restore(dir: &Path, data: &[u8]) -> Result<(), String> {
    imp::write(&service_for(dir), data)
}

/// Remove the login stored for `dir`; a missing item is fine.
pub(super) fn delete(dir: &Path) -> Result<(), String> {
    imp::delete(&service_for(dir))
}

fn service_for(dir: &Path) -> String {
    let home_default = std::env::var_os("HOME")
        .map(|home| Path::new(&home).join(".claude"))
        .unwrap_or_default();
    service_name(dir, &home_default)
}

#[cfg(all(target_os = "macos", not(test)))]
mod imp {
    use std::io::Write;
    use std::process::{Command, Stdio};

    fn account() -> String {
        std::env::var("USER").unwrap_or_else(|_| "claude-code-user".to_owned())
    }

    pub fn read(service: &str) -> Result<Option<Vec<u8>>, String> {
        let output = Command::new("security")
            .args(["find-generic-password", "-s", service, "-w"])
            .output()
            .map_err(|error| format!("could not run security: {error}"))?;
        if output.status.success() {
            let mut bytes = output.stdout;
            while bytes.last() == Some(&b'\n') {
                bytes.pop();
            }
            return Ok(Some(bytes));
        }
        // 44 is errSecItemNotFound, reported as exit status 44.
        if output.status.code() == Some(44) {
            return Ok(None);
        }
        Err(format!(
            "could not read the Keychain item {service}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }

    pub fn write(service: &str, data: &[u8]) -> Result<(), String> {
        let command = super::add_command(service, &account(), data);
        let mut child = Command::new("security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("could not run security: {error}"))?;
        child
            .stdin
            .take()
            .ok_or("could not open security input")?
            .write_all(command.as_bytes())
            .map_err(|error| format!("could not write to security: {error}"))?;
        let output = child
            .wait_with_output()
            .map_err(|error| format!("could not run security: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "could not write the Keychain item {service}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    pub fn delete(service: &str) -> Result<(), String> {
        let output = Command::new("security")
            .args(["delete-generic-password", "-s", service])
            .output()
            .map_err(|error| format!("could not run security: {error}"))?;
        if output.status.success() || output.status.code() == Some(44) {
            Ok(())
        } else {
            Err(format!(
                "could not delete the Keychain item {service}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }
}

#[cfg(all(not(target_os = "macos"), not(test)))]
mod imp {
    pub fn read(_: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
    pub fn write(_: &str, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
    pub fn delete(_: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Tests never touch the real Keychain: an in-memory map per thread.
#[cfg(test)]
mod imp {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static ITEMS: RefCell<HashMap<String, Vec<u8>>> = RefCell::new(HashMap::new());
    }

    pub fn read(service: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(ITEMS.with(|items| items.borrow().get(service).cloned()))
    }
    pub fn write(service: &str, data: &[u8]) -> Result<(), String> {
        ITEMS.with(|items| items.borrow_mut().insert(service.to_owned(), data.to_vec()));
        Ok(())
    }
    pub fn delete(service: &str) -> Result<(), String> {
        ITEMS.with(|items| items.borrow_mut().remove(service));
        Ok(())
    }
}

/// Test helper: create the item a macOS `claude` login would have made.
#[cfg(test)]
pub(super) fn seed(dir: &Path, data: &[u8]) {
    imp::write(&service_for(dir), data).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_dir_uses_the_bare_service() {
        let home = Path::new("/Users/a/.claude");
        assert_eq!(service_name(home, home), "Claude Code-credentials");
    }

    #[test]
    fn custom_dir_adds_eight_hex_of_its_sha256() {
        let name = service_name(Path::new("/x/profile"), Path::new("/Users/a/.claude"));
        let suffix = name.strip_prefix("Claude Code-credentials-").unwrap();
        assert_eq!(suffix.len(), 8);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
        let again = service_name(Path::new("/x/profile"), Path::new("/Users/a/.claude"));
        assert_eq!(name, again);
        assert_ne!(
            name,
            service_name(Path::new("/x/other"), Path::new("/Users/a/.claude"))
        );
    }

    #[test]
    fn add_command_keeps_the_secret_hex_and_quotes_names() {
        let line = add_command("svc \"q\"", "me", b"{}");
        assert_eq!(
            line,
            "add-generic-password -U -s \"svc \\\"q\\\"\" -a \"me\" -X 7b7d\n"
        );
    }
}
