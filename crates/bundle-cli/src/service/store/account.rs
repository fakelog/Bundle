//! Exact pre-provisioned local service account: no account creation, no
//! account path from the manifest, no fallback to a login user or root.
use super::{
    native::{self, Admin, CHANGED, Route, Stamp},
    policy::{self, Policy},
};
use bundle_core::Result;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    mem::MaybeUninit,
};
pub(super) const MAX_ACCOUNT_FILE: u64 = 1024 * 1024;
const NSS_BUF: usize = 65536;
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Account {
    pub(super) name: String,
    pub(super) uid: u32,
    pub(super) gid: u32,
}
impl<'de> Deserialize<'de> for Account {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            name: String,
            uid: u32,
            gid: u32,
        }
        let w: Wire = policy::object(de)?;
        Ok(Self {
            name: w.name,
            uid: w.uid,
            gid: w.gid,
        })
    }
}
fn decimal(raw: &str) -> Result<u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid local account ID".into());
    }
    Ok(raw.parse()?)
}
fn nonlogin(shell: &str) -> bool {
    matches!(
        shell,
        "/usr/bin/nologin"
            | "/usr/sbin/nologin"
            | "/sbin/nologin"
            | "/bin/false"
            | "/usr/bin/false"
    )
}
fn lines(bytes: &[u8]) -> Result<impl Iterator<Item = &str>> {
    if bytes.contains(&0) || bytes.contains(&b'\r') {
        return Err("invalid local account database".into());
    }
    Ok(std::str::from_utf8(bytes)?
        .split('\n')
        .filter(|l| !l.is_empty() && !l.starts_with('#')))
}
pub(super) fn local_accounts(passwd: &[u8], group: &[u8], account: &Account) -> Result<()> {
    let mut users = 0;
    for line in lines(passwd)? {
        let fields: Vec<_> = line.split(':').collect();
        if fields.len() != 7 || fields[0].is_empty() || fields[0].starts_with(['+', '-']) {
            return Err("invalid local passwd entry".into());
        }
        let (uid, gid) = (decimal(fields[2])?, decimal(fields[3])?);
        if fields[0] == account.name {
            if uid != account.uid || gid != account.gid || !nonlogin(fields[6]) {
                return Err("service account is not the exact dedicated nonlogin account".into());
            }
            users += 1;
        } else if uid == account.uid || gid == account.gid {
            return Err("service UID or primary GID is shared by another local account".into());
        }
    }
    let mut groups = 0;
    for line in lines(group)? {
        let fields: Vec<_> = line.split(':').collect();
        if fields.len() != 4 || fields[0].is_empty() || fields[0].starts_with(['+', '-']) {
            return Err("invalid local group entry".into());
        }
        let gid = decimal(fields[2])?;
        let members: Vec<_> = if fields[3].is_empty() {
            vec![]
        } else {
            fields[3].split(',').collect()
        };
        if members.contains(&"") {
            return Err("invalid local group member".into());
        }
        if fields[0] == account.name {
            if gid != account.gid || members.iter().any(|m| *m != account.name) {
                return Err("service group is not dedicated".into());
            }
            groups += 1;
        } else if gid == account.gid || members.iter().any(|m| *m == account.name) {
            return Err("service account has a shared or supplementary local group".into());
        }
    }
    if users != 1 || groups != 1 {
        return Err("service requires one exact pre-provisioned local user and group".into());
    }
    Ok(())
}
// The reentrant NSS API puts its strings and group vector into the supplied
// bounded buffer. Reject unusual/out-of-buffer pointers instead of following
// an unbounded C string from a broken NSS provider.
fn nss_text(buf: &[u8], ptr: *const libc::c_char) -> Result<&CStr> {
    let off = (ptr as usize)
        .checked_sub(buf.as_ptr() as usize)
        .ok_or("NSS pointer outside bounded result")?;
    let remaining = buf.get(off..).ok_or("NSS pointer outside bounded result")?;
    let nul = remaining
        .iter()
        .position(|b| *b == 0)
        .ok_or("unterminated NSS text")?;
    Ok(CStr::from_bytes_with_nul(&remaining[..=nul])?)
}
fn passwd_nss(account: &Account, by_name: bool) -> Result<()> {
    let name = CString::new(account.name.as_str())?;
    let mut buf = vec![0u8; NSS_BUF];
    let mut raw = MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: fixed initialized caller buffer, live result pointer, exact lookup.
    let rc = unsafe {
        if by_name {
            libc::getpwnam_r(
                name.as_ptr(),
                raw.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        } else {
            libc::getpwuid_r(
                account.uid,
                raw.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        }
    };
    if rc != 0 || result != raw.as_mut_ptr() {
        return Err("service account NSS lookup is unavailable or ambiguous".into());
    }
    let v = unsafe { raw.assume_init() };
    if v.pw_name.is_null()
        || v.pw_shell.is_null()
        || v.pw_uid != account.uid
        || v.pw_gid != account.gid
    {
        return Err("service account NSS identity differs".into());
    }
    let n = nss_text(&buf, v.pw_name)?;
    let shell = nss_text(&buf, v.pw_shell)?;
    if n != name.as_c_str() || !nonlogin(shell.to_str()?) {
        return Err("service account NSS name or nonlogin shell differs".into());
    }
    Ok(())
}
fn group_nss(account: &Account, by_name: bool) -> Result<()> {
    let name = CString::new(account.name.as_str())?;
    let mut buf = vec![0u8; NSS_BUF];
    let mut raw = MaybeUninit::<libc::group>::uninit();
    let mut result = std::ptr::null_mut();
    let rc = unsafe {
        if by_name {
            libc::getgrnam_r(
                name.as_ptr(),
                raw.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        } else {
            libc::getgrgid_r(
                account.gid,
                raw.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        }
    };
    if rc != 0 || result != raw.as_mut_ptr() {
        return Err("service group NSS lookup is unavailable or ambiguous".into());
    }
    let v = unsafe { raw.assume_init() };
    if v.gr_name.is_null()
        || v.gr_gid != account.gid
        || nss_text(&buf, v.gr_name)? != name.as_c_str()
    {
        return Err("service group NSS identity differs".into());
    }
    let base = (v.gr_mem as usize)
        .checked_sub(buf.as_ptr() as usize)
        .ok_or("NSS group vector outside bounded result")?;
    let width = std::mem::size_of::<usize>();
    let mut own = false;
    for i in 0..64usize {
        let at = base
            .checked_add(i.checked_mul(width).ok_or("NSS group vector overflow")?)
            .ok_or("NSS group vector overflow")?;
        let end = at.checked_add(width).ok_or("NSS group vector overflow")?;
        let ptr = usize::from_ne_bytes(
            buf.get(at..end)
                .ok_or("NSS group vector outside bounded result")?
                .try_into()?,
        );
        if ptr == 0 {
            return Ok(());
        }
        if own || nss_text(&buf, ptr as *const libc::c_char)? != name.as_c_str() {
            return Err("service NSS group has an additional member".into());
        }
        own = true;
    }
    Err("NSS group membership exceeds bound".into())
}
fn nss(account: &Account) -> Result<()> {
    passwd_nss(account, true)?;
    passwd_nss(account, false)?;
    group_nss(account, true)?;
    group_nss(account, false)?;
    let name = CString::new(account.name.as_str())?;
    let mut groups = [0u32; 64];
    let mut count = i32::try_from(groups.len())?;
    let rc =
        unsafe { libc::getgrouplist(name.as_ptr(), account.gid, groups.as_mut_ptr(), &mut count) };
    if rc < 0 || count != 1 || groups[0] != account.gid {
        return Err("service account has supplementary or unconfirmed NSS groups".into());
    }
    Ok(())
}
pub(super) struct AccountPin {
    route: Route,
    passwd: File,
    group: File,
    pub(super) passwd_stamp: Stamp,
    pub(super) group_stamp: Stamp,
    passwd_bytes: Vec<u8>,
    group_bytes: Vec<u8>,
    pub(super) account: Account,
}
impl AccountPin {
    pub(super) fn open(admin: &Admin, policy: &Policy) -> Result<Self> {
        let route = Route::account_etc()?;
        let (passwd, passwd_stamp) = native::held_regular(
            admin,
            route.end(),
            c"passwd",
            0,
            Some(0),
            None,
            MAX_ACCOUNT_FILE,
        )?;
        let (group, group_stamp) = native::held_regular(
            admin,
            route.end(),
            c"group",
            0,
            Some(0),
            None,
            MAX_ACCOUNT_FILE,
        )?;
        let passwd_bytes = native::read_exact_bytes(&passwd, passwd_stamp)?;
        let group_bytes = native::read_exact_bytes(&group, group_stamp)?;
        let account = Account {
            name: policy.account.clone(),
            uid: policy.uid,
            gid: policy.gid,
        };
        local_accounts(&passwd_bytes, &group_bytes, &account)?;
        let p = Self {
            route,
            passwd,
            group,
            passwd_stamp,
            group_stamp,
            passwd_bytes,
            group_bytes,
            account,
        };
        p.current()?;
        Ok(p)
    }
    /// Append an opaque exact account-source witness, never the private
    /// account-database bytes. The existing install witness is unchanged.
    pub(super) fn installed_witness(&self, witness: &mut super::Witness) {
        for stamp in self.route.stamps() {
            witness.dir(stamp);
        }
        witness.file(self.passwd_stamp);
        witness.field(&Sha256::digest(&self.passwd_bytes));
        witness.file(self.group_stamp);
        witness.field(&Sha256::digest(&self.group_bytes));
    }
    pub(super) fn current(&self) -> Result<()> {
        let local = || -> Result<()> {
            self.route.current()?;
            self.passwd_stamp
                .check_named(self.route.end(), c"passwd", &self.passwd)?;
            self.group_stamp
                .check_named(self.route.end(), c"group", &self.group)?;
            if native::read_exact_bytes(&self.passwd, self.passwd_stamp)? != self.passwd_bytes
                || native::read_exact_bytes(&self.group, self.group_stamp)? != self.group_bytes
            {
                return Err(CHANGED.into());
            }
            Ok(())
        };
        local()?;
        nss(&self.account)?;
        local()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_account_requires_exclusive_nonlogin_identity() {
        let a = Account {
            name: "bsvc-test".to_owned(),
            uid: 995,
            gid: 995,
        };
        let p=b"root:x:0:0:root:/root:/bin/bash\nbsvc-test:x:995:995::/nonexistent:/usr/bin/nologin\n";
        let g = b"root:x:0:\nbsvc-test:x:995:\n";
        local_accounts(p, g, &a).unwrap();
        assert!(local_accounts(p, b"root:x:0:bsvc-test\nbsvc-test:x:995:\n", &a).is_err());
        assert!(local_accounts(b"bsvc-test:x:995:995::/home:/bin/bash\n", g, &a).is_err());
        assert!(
            local_accounts(
                b"bsvc-test:x:995:995::/nonexistent:/bin/false\nother:x:996:995::/home:/bin/bash\n",
                g,
                &a
            )
            .is_err()
        );
    }
}
