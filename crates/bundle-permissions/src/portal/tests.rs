use super::*;

#[test]
fn strict_request_handles_and_dialog_text() {
    let token = "a".repeat(32);
    assert_eq!(
        request_path(":1.42", &token).unwrap(),
        format!("{PATH}/request/1_42/{token}")
    );
    for bad in ["", ":a/path", "notunique", ":", ":a;b"] {
        assert!(request_path(bad, &token).is_err(), "{bad}");
    }
    assert!(request_path(":1.42", &"Z".repeat(32)).is_err());
    assert!(validate_request("org.example.App", "access\nreason").is_ok());
    assert!(validate_request("bad id", "access").is_err());
    assert!(validate_request("org.example.App", "a\0b").is_err());
}

fn signal(owner: &str, path: &str, recipient: &str, code: u32) -> Message {
    Message::signal(path, REQUEST, "Response")
        .sender(owner)
        .destination(recipient)
        .build(&code)
        .unwrap()
}

#[test]
fn response_must_be_targeted_at_the_exact_pending_request() {
    let path = format!("{PATH}/request/1_42/{}", "a".repeat(32));
    let msg = signal(":1.9", &path, ":1.42", ALWAYS);
    assert_eq!(
        response(&msg, ":1.9", &path, ":1.42").unwrap(),
        Some(Outcome::Allow)
    );
    assert_eq!(response(&msg, ":1.8", &path, ":1.42").unwrap(), None);
    assert_eq!(response(&msg, ":1.9", &path, ":1.43").unwrap(), None);
    assert_eq!(response(&msg, ":1.9", "/other", ":1.42").unwrap(), None);
    assert!(response(&signal(":1.9", &path, ":1.42", 99), ":1.9", &path, ":1.42").is_err());
}

#[test]
fn cancelled_or_failed_is_not_a_grant() {
    assert_eq!(
        decode(CANCEL).unwrap(),
        Outcome::Unanswered(NoAnswer::Closed)
    );
    assert!(decode(FAILED).is_err());
}

#[cfg(feature = "portal-service")]
#[test]
fn publisher_first_enrollment_never_overwrites_or_revives() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let first = [11; 32];
    let second = [22; 32];
    super::super::enroll_publisher_in(dir, "org.example.Portal", &first).unwrap();
    assert!(super::super::enroll_publisher_in(dir, "org.example.Portal", &second).is_err());
    assert_eq!(
        std::fs::read(dir.join("org.example.Portal")).unwrap(),
        first
    );
    std::fs::write(dir.join("org.example.Revoked"), []).unwrap();
    assert!(super::super::enroll_publisher_in(dir, "org.example.Revoked", &first).is_err());
    assert_eq!(std::fs::read(dir.join("org.example.Revoked")).unwrap(), b"");
}
