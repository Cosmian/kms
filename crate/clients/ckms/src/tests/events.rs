//! Binary tests for `ckms events`: subscriptions are managed by Crypto Officers only, and
//! unsafe webhook URLs are refused by the server.

use serial_test::serial;
use test_kms_server::start_default_test_kms_server_with_events;

use super::utils::load_client_config;
use crate::{config::CKMS_CONF_ENV, tests::utils::ckms_bin};

fn ckms(conf: &str, args: &[&str]) -> (bool, String) {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, conf).args(args);
    let output = cmd.output().expect("run ckms");
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// `subscribe`, `list`, `unsubscribe` and `dead-letters` as a Crypto Officer.
#[serial]
#[tokio::test]
async fn test_events_subscription_lifecycle() {
    let ctx = start_default_test_kms_server_with_events().await;
    let co = load_client_config("cert_owner.toml", ctx);

    let (ok, out) = ckms(
        &co,
        &[
            "events",
            "subscribe",
            "--url",
            "https://events.example.com/kms-cli-test",
            "--event-type",
            "revoked",
            "--event-type",
            "destroyed",
            "--object-type",
            "SymmetricKey",
            "--tag",
            "cli-test",
        ],
    );
    assert!(ok, "{out}");
    assert!(out.contains("Signing secret"), "{out}");
    let id = out
        .split_whitespace()
        .nth(1)
        .expect("subscription id")
        .to_owned();

    let (ok, out) = ckms(&co, &["events", "list"]);
    assert!(ok, "{out}");
    assert!(out.contains(&id) && out.contains("kms-cli-test"), "{out}");
    assert!(out.contains("revoked") && out.contains("cli-test"), "{out}");
    assert!(out.contains("SymmetricKey"), "{out}");
    assert!(!out.to_lowercase().contains("signing_secret"), "{out}");

    let (ok, out) = ckms(&co, &["events", "dead-letters", "list"]);
    assert!(ok, "{out}");
    let (ok, out) = ckms(&co, &["events", "dead-letters", "delete", "no-such-id"]);
    assert!(!ok && out.contains("dead letter no-such-id"), "{out}");

    let (ok, out) = ckms(&co, &["events", "unsubscribe", &id]);
    assert!(ok, "{out}");
    let (ok, out) = ckms(&co, &["events", "unsubscribe", &id]);
    assert!(
        !ok && out.contains(&format!("subscription {id}")),
        "deleting twice must fail: {out}"
    );
    let (ok, out) = ckms(&co, &["events", "list"]);
    assert!(ok && !out.contains(&id), "{out}");
}

/// Plain HTTP, private addresses, credentials and unknown event types are refused.
#[serial]
#[tokio::test]
async fn test_events_subscribe_rejects_unsafe_input() {
    let ctx = start_default_test_kms_server_with_events().await;
    let co = load_client_config("cert_owner.toml", ctx);
    for (url, reason) in [
        ("http://events.example.com/hook", "the scheme must be https"),
        (
            "https://169.254.169.254/latest",
            "private, loopback, link-local or internal",
        ),
        (
            "https://localhost/hook",
            "private, loopback, link-local or internal",
        ),
        (
            "https://user:pw@events.example.com/hook",
            "credentials in the URL are not allowed",
        ),
    ] {
        let (ok, out) = ckms(&co, &["events", "subscribe", "--url", url]);
        assert!(!ok && out.contains(reason), "{url} must be refused: {out}");
    }
    let (ok, out) = ckms(
        &co,
        &[
            "events",
            "subscribe",
            "--url",
            "https://events.example.com/hook",
            "--event-type",
            "exploded",
        ],
    );
    assert!(!ok && out.contains("unknown event type"), "{out}");
}

/// A user who is not a Crypto Officer cannot manage subscriptions.
#[serial]
#[tokio::test]
async fn test_events_reserved_to_crypto_officers() {
    let ctx = start_default_test_kms_server_with_events().await;
    let operator = load_client_config("cert_user.toml", ctx);
    let commands: [&[&str]; 5] = [
        &["events", "list"],
        &[
            "events",
            "subscribe",
            "--url",
            "https://events.example.com/hook",
        ],
        &["events", "unsubscribe", "some-id"],
        &["events", "dead-letters", "list"],
        &["events", "dead-letters", "delete", "some-id"],
    ];
    for args in commands {
        let (ok, out) = ckms(&operator, args);
        assert!(
            !ok && out.contains("reserved to Crypto Officers"),
            "{args:?}: {out}"
        );
    }
}
