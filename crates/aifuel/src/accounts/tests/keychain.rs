use super::*;
use crate::accounts::claude_keychain::{read as keychain_read, seed};
use crate::accounts::spec::{RepairChoice, repair_claude_write};

fn creds(token: &str) -> Vec<u8> {
    json!({"claudeAiOauth": {"accessToken": token, "refreshToken": format!("r-{token}")}})
        .to_string()
        .into_bytes()
}

fn default_dir(store: &Store) -> PathBuf {
    store.home().join(".claude")
}

#[test]
fn a_keychain_login_wins_over_a_stale_credential_file() {
    let store = scratch();
    write_claude_login(&store, "ann", "ann@example.com", "stale-file");
    seed(&default_dir(&store), &creds("fresh-keychain"));
    let (account, _) = snapshot_default(&store, Provider::Claude, Some("ann")).unwrap();
    let saved = fs::read_to_string(
        store
            .profile_dir(Provider::Claude, &account.id)
            .join(".credentials.json"),
    )
    .unwrap();
    assert!(saved.contains("fresh-keychain"), "{saved}");
}

#[test]
fn a_login_that_exists_only_in_the_keychain_can_be_added() {
    let store = scratch();
    write_claude_login(&store, "ann", "ann@example.com", "x");
    fs::remove_file(default_dir(&store).join(".credentials.json")).unwrap();
    seed(&default_dir(&store), &creds("only-keychain"));
    assert!(snapshot_default(&store, Provider::Claude, Some("ann")).is_ok());
}

#[test]
fn a_switch_updates_the_keychain_and_leaves_no_credential_file() {
    let store = scratch();
    write_claude_login(&store, "bob", "bob@example.com", "bob-token");
    let (bob, _) = snapshot_default(&store, Provider::Claude, Some("bob")).unwrap();
    write_claude_login(&store, "ann", "ann@example.com", "ann-token");
    seed(&default_dir(&store), &creds("ann-token"));
    switch(&store, Provider::Claude, &bob.id).unwrap();
    let keychain = keychain_read(&default_dir(&store)).unwrap().unwrap();
    assert!(String::from_utf8(keychain).unwrap().contains("bob-token"));
    assert!(!default_dir(&store).join(".credentials.json").exists());
}

#[test]
fn repair_old_puts_the_keychain_login_back() {
    let store = scratch();
    let layout = Provider::Claude.spec().default_layout(store.home());
    let bytes = |value: Value| value.to_string().into_bytes();
    let old_identity =
        bytes(json!({"oauthAccount": {"accountUuid": "bob", "emailAddress": "bob@example.com"}}));
    let new_identity =
        bytes(json!({"oauthAccount": {"accountUuid": "ann", "emailAddress": "ann@example.com"}}));
    let (old, new) = (creds("bob-token"), creds("ann-token"));
    // The state an interrupted switch to ann leaves: ann in the keychain.
    fs::create_dir_all(default_dir(&store)).unwrap();
    fs::write(&layout.identity, &new_identity).unwrap();
    seed(&default_dir(&store), &new);
    let journal = json!({
        "old_identity": old_identity,
        "old_credentials": old,
        "new_identity": new_identity,
        "new_credentials": new,
    });
    fs::write(
        layout.credentials.with_extension("json.aifuel-pending"),
        journal.to_string(),
    )
    .unwrap();
    repair_claude_write(&layout, RepairChoice::Old).unwrap();
    let keychain = keychain_read(&default_dir(&store)).unwrap().unwrap();
    assert_eq!(keychain, old);
    assert_eq!(fs::read(&layout.identity).unwrap(), old_identity);
}
