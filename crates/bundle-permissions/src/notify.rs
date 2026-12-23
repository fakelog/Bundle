use super::bus::{self, BUS_PATH, DBUS};
use bundle_core::Result;
use futures_util::{StreamExt, future};
use std::{collections::HashMap, time::Duration};
use zbus::{Message, MessageStream, Variant, message::Type};

const SERVICE: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const WAIT: Duration = Duration::from_secs(60);

/// Only Allow and Deny may enter the persistent choice path.
pub(super) enum Outcome {
    Allow,
    AllowOnce,
    Deny,
    Unanswered(NoAnswer),
}

#[derive(Debug, Clone, Copy)]
pub(super) enum NoAnswer {
    Closed,
    Later,
    Expired,
    Body,
}

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Closed => "notification closed without an answer",
            Self::Later => "decision postponed",
            Self::Expired => "notification expired",
            Self::Body => "notification body clicked without choosing an action",
        })
    }
}

impl std::error::Error for NoAnswer {}

pub(super) fn notify(summary: &str, body: &str) -> Result<Outcome> {
    match bus::run(WAIT, ask(summary, body)) {
        Ok(Decision::Always) => Ok(Outcome::Allow),
        Ok(Decision::Once) => Ok(Outcome::AllowOnce),
        Ok(Decision::Deny) => Ok(Outcome::Deny),
        Err(e) if e.is::<bus::DeadlineExpired>() => Ok(Outcome::Unanswered(NoAnswer::Expired)),
        Err(e) => match e.downcast::<NoAnswer>() {
            Ok(reason) => Ok(Outcome::Unanswered(*reason)),
            Err(other) => Err(other),
        },
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Decision {
    Always,
    Once,
    Deny,
}

struct Prompt {
    owner: String,
    allow: String,
    once: String,
    deny: String,
}

impl Prompt {
    fn decision(&self, message: &Message, id: u32) -> Result<Option<Decision>> {
        let header = message.header();
        if !bus::authentic(message, Type::Signal, &self.owner)
            || header.path().is_none_or(|p| p.as_str() != PATH)
            || header.interface().is_none_or(|i| i.as_str() != SERVICE)
        {
            return Ok(None);
        }
        match header.member().map(|m| m.as_str()) {
            Some("ActionInvoked") => {
                if header.signature() != &zbus::signature!("(us)") {
                    return Err("invalid notification action signature".into());
                }
                let (number, action): (u32, String) = message.body().deserialize()?;
                if number == id {
                    return match action {
                        a if a == self.allow => Ok(Some(Decision::Always)),
                        a if a == self.once => Ok(Some(Decision::Once)),
                        a if a == self.deny => Ok(Some(Decision::Deny)),
                        a if a == "default" => Err(NoAnswer::Body.into()),
                        a if a == "bundle-later" => Err(NoAnswer::Later.into()),
                        _ => Err("unexpected notification action".into()),
                    };
                }
            }
            Some("NotificationClosed") => {
                let (number, reason): (u32, u32) = message.body().deserialize()?;
                if number == id {
                    // freedesktop.org: 1 means expired; no close reason is a denial.
                    let why = if reason == 1 {
                        NoAnswer::Expired
                    } else {
                        NoAnswer::Closed
                    };
                    return Err(why.into());
                }
            }
            _ => {}
        }
        Ok(None)
    }
}

fn check_owner(message: &Message) -> Result<()> {
    let header = message.header();
    if bus::authentic(message, Type::Signal, DBUS)
        && header.path().is_some_and(|p| p.as_str() == BUS_PATH)
        && header.interface().is_some_and(|i| i.as_str() == DBUS)
        && header
            .member()
            .is_some_and(|m| m.as_str() == "NameOwnerChanged")
    {
        let (name, _, _): (String, String, String) = message.body().deserialize()?;
        if name == SERVICE {
            return Err("notification service owner changed".into());
        }
    }
    Ok(())
}

fn check_capabilities(capabilities: &[String]) -> Result<()> {
    if !["actions", "body"]
        .iter()
        .all(|c| capabilities.iter().any(|v| v == c))
    {
        return Err("notification service must support actions and body".into());
    }
    Ok(())
}

async fn watching<T>(
    messages: &mut MessageStream,
    request: impl Future<Output = Result<T>>,
) -> Result<T> {
    let mut request = std::pin::pin!(request);
    loop {
        match future::select(&mut request, messages.next()).await {
            future::Either::Left((result, _)) => return result,
            future::Either::Right((message, _)) => {
                check_owner(&message.ok_or("session bus disconnected")??)?;
            }
        }
    }
}

async fn prepare(conn: &zbus::Connection, summary: &str, body: &str) -> Result<(Prompt, Message)> {
    bus::subscribe(conn, &format!(
        "type='signal',sender='{DBUS}',interface='{DBUS}',member='NameOwnerChanged',arg0='{SERVICE}'"
    )).await?;
    let prompt = Prompt {
        owner: bus::owner(conn, SERVICE).await?,
        // Domain separation makes the action IDs distinct even if independent
        // random tokens collide.
        allow: format!("always-{}", bus::token()?),
        once: format!("once-{}", bus::token()?),
        deny: format!("deny-{}", bus::token()?),
    };
    let owner = &prompt.owner;
    let caps = bus::call(conn, owner, PATH, SERVICE, "GetCapabilities", &()).await?;
    check_capabilities(&caps.body().deserialize::<Vec<String>>()?)?;
    bus::subscribe(
        conn,
        &format!("type='signal',sender='{owner}',interface='{SERVICE}',path='{PATH}'"),
    )
    .await?;
    let args = (
        "Bundle",
        0u32,
        "",
        escape(summary),
        escape(body),
        vec![
            &*prompt.allow,
            "Разрешить для этой сборки",
            &*prompt.once,
            "Разрешить только сейчас",
            &*prompt.deny,
            "Запретить",
            "bundle-later",
            "Позже",
        ],
        HashMap::<&str, Variant<'_>>::new(),
        WAIT.as_millis() as i32,
    );
    let reply = bus::call(conn, owner, PATH, SERVICE, "Notify", &args).await?;
    Ok((prompt, reply))
}

async fn ask(summary: &str, body: &str) -> Result<Decision> {
    let conn = bus::connect().await?;
    let mut messages = MessageStream::from(&conn);
    let (prompt, reply) = watching(&mut messages, prepare(&conn, summary, body)).await?;
    let id = reply.body().deserialize::<u32>()?;
    if id == 0 {
        return Err("invalid notification ID".into());
    }
    let mut confirmation = None;
    while let Some(message) = messages.next().await {
        let message = message?;
        check_owner(&message)?;
        if let Some((position, decision)) = confirmation {
            if message.recv_position() == position {
                return Ok(decision);
            }
        } else if message.recv_position() > reply.recv_position()
            && let Some(decision) = prompt.decision(&message, id)?
        {
            // Read through the bus reply on the same ordered stream so a
            // release and reacquisition of the name cannot pass unnoticed.
            let current = watching(&mut messages, bus::owner_reply(&conn, SERVICE)).await?;
            if current.body().deserialize::<String>()? != prompt.owner {
                return Err("notification service disappeared".into());
            }
            confirmation = Some((current.recv_position(), decision));
        }
    }
    Err("session bus disconnected".into())
}

#[cfg(test)]
mod tests;
