use super::*;

fn prompt() -> Prompt {
    Prompt {
        owner: ":1.22".into(),
        allow: "allow-this-request".into(),
        once: "allow-once-this-request".into(),
        deny: "deny-this-request".into(),
    }
}

fn action(sender: &str, number: u32, key: &str) -> zbus::Result<Message> {
    Message::signal(PATH, SERVICE, "ActionInvoked")
        .sender(sender)
        .build(&(number, key))
}

#[test]
fn only_matching_explicit_buttons_are_decisions() -> Result<()> {
    let p = prompt();
    for (key, decision) in [(&p.allow, Decision::Always), (&p.deny, Decision::Deny)] {
        let msg = action(&p.owner, 42, key)?;
        assert_eq!(p.decision(&msg, 42)?, Some(decision));
        assert_eq!(p.decision(&msg, 43)?, None);
        assert_eq!(p.decision(&action(":1.23", 42, key)?, 42)?, None);
    }
    for key in ["default", "", "allow", "allow-previous-request"] {
        assert!(p.decision(&action(&p.owner, 42, key)?, 42).is_err());
    }
    let other = Message::signal("/other", SERVICE, "ActionInvoked")
        .sender(&*p.owner)
        .build(&(42u32, &p.allow))?;
    assert_eq!(p.decision(&other, 42)?, None);
    let nested = Message::signal(PATH, SERVICE, "ActionInvoked")
        .sender(&*p.owner)
        .build(&((42u32, &p.allow),))?;
    assert!(p.decision(&nested, 42).is_err());
    Ok(())
}

#[test]
fn close_and_owner_loss_abort_consent() -> Result<()> {
    let p = prompt();
    let close = Message::signal(PATH, SERVICE, "NotificationClosed")
        .sender(&*p.owner)
        .build(&(42u32, 2u32))?;
    assert!(p.decision(&close, 42).is_err());
    assert_eq!(p.decision(&close, 43)?, None);
    for replacement in ["", ":1.23"] {
        let change = Message::signal(BUS_PATH, DBUS, "NameOwnerChanged")
            .sender(DBUS)
            .build(&(SERVICE, &p.owner, replacement))?;
        assert!(check_owner(&change).is_err());
    }
    Ok(())
}

#[test]
fn reject_forged_method_returns_and_missing_capabilities() -> Result<()> {
    let call = Message::method_call(PATH, "Notify").build(&())?;
    let reply = Message::method_return(&call.header())
        .sender(":1.23")
        .build(&42u32)?;
    assert!(!bus::authentic(&reply, Type::MethodReturn, ":1.22"));
    assert!(bus::authentic(&reply, Type::MethodReturn, ":1.23"));
    assert!(check_capabilities(&["body".into()]).is_err());
    assert!(check_capabilities(&["actions".into()]).is_err());
    check_capabilities(&["actions".into(), "body".into()])?;
    assert_eq!(escape("<a>&\"'"), "&lt;a&gt;&amp;&quot;&apos;");
    Ok(())
}

#[test]
fn unanswered_request_expires_without_a_decision() {
    let result = bus::run(Duration::ZERO, std::future::pending::<Result<bool>>());
    assert!(result.is_err());
}
