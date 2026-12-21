use bundle_core::{Device, Permission, Result};
use bundle_format::Package;
use bundle_permissions::Policy;
use std::process::Command;

const KDIALOG: &str = "/usr/bin/kdialog";

#[derive(PartialEq)]
struct Choice {
    key: String,
    label: String,
    required: bool,
    granted: bool,
}

fn choices(package: &Package, policy: &Policy) -> Result<Vec<Choice>> {
    let manifest = &package.manifest;
    let mut items = Vec::<Choice>::new();
    for p in manifest.builtins() {
        if items.iter().any(|item| item.key == p.name()) {
            continue;
        }
        let label = match p {
            Permission::Wayland => "Wayland — показывать окна",
            Permission::Network => "Сеть — интернет и локальная сеть",
            Permission::DeviceDri => "Прямой доступ к графическому процессору",
            Permission::Audio => "Звук — воспроизведение, микрофон и запись системного звука",
            Permission::Notifications => "Отправка уведомлений",
            Permission::Documents => "Чтение выбранных файлов",
        };
        items.push(Choice {
            key: p.name().into(),
            label: label.into(),
            required: manifest.required(p),
            granted: policy.allows(p)?,
        });
    }
    for (name, device, required) in manifest.devices() {
        let selector = match device {
            Device::Paths { paths } => paths.join(", "),
            Device::Hardware {
                subsystem,
                vendor,
                product,
            } => format!("{subsystem} {vendor}:{product}"),
            Device::Dri(_) => return Err("invalid device selector".into()),
        };
        let key = format!("device={name}");
        items.push(Choice {
            granted: policy.allows_device(&key)?,
            key,
            label: format!("Прямой доступ к устройству {name} — {selector}"),
            required,
        });
    }
    Ok(items)
}

// False means the user cancelled. Never infer consent from a failed helper.
pub(super) fn review(package: &Package, policy: &Policy, manage: bool) -> Result<bool> {
    let items = choices(package, policy)?;
    if items.is_empty() {
        if manage {
            Command::new(KDIALOG)
                .args(["--msgbox", "Пакет не запрашивает разрешений."])
                .status()?;
        }
        return Ok(true);
    }
    if !manage
        && (items.iter().all(|i| i.granted)
            || (policy.reviewed()? && items.iter().all(|i| !i.required || i.granted)))
    {
        return Ok(true);
    }
    let signer = match package.publisher {
        Some(key) => format!(
            "Доверенный ключ: {}",
            key.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        None => "Пакет без подписи. Издатель не подтверждён.".into(),
    };
    let action = if manage {
        "OK сохранит выбор без запуска приложения."
    } else {
        "OK сохранит выбор и запустит приложение."
    };
    let prompt = format!(
        "{}\n{signer}\nSHA-256: {}\n\nРазрешите только необходимый доступ. {action}",
        package.manifest.id,
        package.key()
    );
    let mut dialog = Command::new(KDIALOG);
    dialog.args([
        "--title",
        "Bundle — Разрешения",
        "--separate-output",
        "--checklist",
        &prompt,
    ]);
    for item in &items {
        let prefix = if item.required {
            "Обязательно: "
        } else {
            ""
        };
        dialog
            .arg(&item.key)
            .arg(format!("{prefix}{}", item.label))
            .arg(if item.granted { "on" } else { "off" });
    }
    let output = dialog.output().map_err(|e| format!("KDialog: {e}"))?;
    if output.status.code() == Some(1) {
        return Ok(false);
    }
    if !output.status.success() {
        return Err("KDialog failed".into());
    }
    let mut selected = std::collections::HashSet::new();
    for key in std::str::from_utf8(&output.stdout)?.lines() {
        if !items.iter().any(|i| i.key == key) || !selected.insert(key) {
            return Err("invalid KDialog selection".into());
        }
    }
    if !manage
        && items
            .iter()
            .any(|i| i.required && !selected.contains(i.key.as_str()))
    {
        Command::new(KDIALOG)
            .args([
                "--error",
                "Для запуска нужны все обязательные разрешения. Выбор не сохранён.",
            ])
            .status()?;
        return Ok(false);
    }
    super::require_trust(package)?;
    if items != choices(package, policy)? {
        return Err("permissions changed while dialog was open".into());
    }
    // The document chooser can itself be cancelled. Run it before other changes.
    let mut changes = items;
    changes.sort_by_key(|i| i.key != Permission::Documents.name());
    for item in changes {
        let grant = selected.contains(item.key.as_str());
        if grant != item.granted {
            policy.change(&item.key, grant)?;
        }
    }
    policy.mark_reviewed()?;
    Ok(true)
}
