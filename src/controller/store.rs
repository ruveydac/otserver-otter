use super::{Credential, Error, State, UpdateState};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(super) struct Store {
    directory: PathBuf,
    _lock: File,
    pub(super) log: super::log::Log,
}

impl Store {
    pub(super) fn open(directory: Option<PathBuf>) -> Result<Self, Error> {
        let logging = directory.is_some();
        let directory = Self::directory(directory)?;
        if !directory.exists() {
            std::fs::create_dir_all(directory.parent().ok_or(Error::Invalid)?)
                .map_err(|_| Error::Local("Could not create managed state parent directory."))?;
            let builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            let mut builder = builder;
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(&directory)
                .map_err(|_| Error::Local("Could not create managed state directory."))?;
            #[cfg(windows)]
            restrict_windows(&directory)?;
        }
        check_private(&directory, true)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                DELETE, FILE_FLAG_DELETE_ON_CLOSE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            };
            options
                .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE);
        }
        let lock = options
            .open(directory.join("agent.lock"))
            .map_err(|_| Error::Local("Could not open managed scanner lock."))?;
        lock.try_lock()
            .map_err(|_| Error::Local("Another managed scanner is using this state directory. Stop that controller before enrolling or changing its installation."))?;
        Ok(Self {
            log: super::log::Log::open(logging.then_some(directory.as_path()))?,
            directory,
            _lock: lock,
        })
    }

    pub(super) fn directory(directory: Option<PathBuf>) -> Result<PathBuf, Error> {
        let directory = directory
            .or_else(|| {
                #[cfg(windows)]
                let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
                #[cfg(not(windows))]
                let base = std::env::var_os("XDG_STATE_HOME")
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME")
                            .map(|home| PathBuf::from(home).join(".local/state"))
                    });
                base.map(|base| base.join("otserver-otter"))
            })
            .ok_or(Error::Local(
                "Choose --state-dir for managed scanner state.",
            ))?;
        if directory.is_absolute() {
            Ok(directory)
        } else {
            std::env::current_dir()
                .map(|base| base.join(directory))
                .map_err(|_| Error::Local("Could not resolve managed state directory."))
        }
    }

    pub(super) fn load(&self) -> Result<State, Error> {
        Self::read_state(&self.directory)
    }

    pub(super) fn path(&self) -> &Path {
        &self.directory
    }

    pub(super) fn update_path(&self, id: &str, suffix: &str) -> Result<PathBuf, Error> {
        if !super::valid_id(id) || !matches!(suffix, "bin" | "previous" | "updater.exe") {
            return Err(Error::Invalid);
        }
        Ok(self.directory.join(format!("update-{id}.{suffix}")))
    }

    pub(super) fn load_update_state(&self) -> Result<UpdateState, Error> {
        Self::read_update_state(&self.directory)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn read_update_state_for(
        directory: &Path,
        owner: u32,
    ) -> Result<UpdateState, Error> {
        let path = directory.join("update-state.json");
        if !path.exists() {
            return Ok(UpdateState::default());
        }
        check_private_for(directory, true, owner)?;
        check_private_for(&path, false, owner)?;
        decode_update_state(&read_update_state_bytes(&path)?)
    }

    pub(super) fn read_update_state(directory: &Path) -> Result<UpdateState, Error> {
        let path = directory.join("update-state.json");
        if !path.exists() {
            return Ok(UpdateState::default());
        }
        check_private(directory, true)?;
        check_private(&path, false)?;
        decode_update_state(&read_update_state_bytes(&path)?)
    }

    pub(super) fn save_update_state(&self, state: &UpdateState) -> Result<(), Error> {
        Self::write_update_state(&self.directory, state)
    }

    pub(super) fn clear_update_state(&self) -> Result<(), Error> {
        let state = self.load_update_state()?;
        Self::write_update_state(&self.directory, &UpdateState::default())?;
        let mut ids = state.cleanup_helpers;
        ids.extend(
            [
                state.pending.map(|pending| pending.id),
                state.failed,
                state.rolled_back,
            ]
            .into_iter()
            .flatten(),
        );
        for id in ids {
            for suffix in ["bin", "updater.exe"] {
                let _ = std::fs::remove_file(self.directory.join(format!("update-{id}.{suffix}")));
            }
            let _ = super::install::cleanup_update_artifacts(&self.directory, &id);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn save_update_state_for(
        directory: &Path,
        owner: u32,
        state: &UpdateState,
    ) -> Result<(), Error> {
        check_private_for(directory, true, owner)?;
        let data = serde_json::to_vec(state)
            .map_err(|_| Error::Local("Could not encode private Otter update state."))?;
        let temporary = directory.join(format!("update-{}.tmp", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&temporary)
                .map_err(|_| Error::Local("Could not create private Otter update state."))?;
            file.write_all(&data)
                .and_then(|()| file.sync_all())
                .map_err(|_| Error::Local("Could not persist private Otter update state."))?;
            // SAFETY: this is a regular file descriptor created by this helper; owner is the
            // authenticated real UID, and getgid() is that process's real primary group.
            if unsafe {
                libc::fchown(
                    std::os::fd::AsRawFd::as_raw_fd(&file),
                    owner,
                    libc::getgid(),
                )
            } != 0
            {
                return Err(Error::Local(
                    "Could not assign private update state to its owner.",
                ));
            }
            replace(&temporary, &directory.join("update-state.json"))?;
            File::open(directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| Error::Local("Could not synchronize private Otter update state."))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(temporary);
        }
        result
    }

    fn write_update_state(directory: &Path, state: &UpdateState) -> Result<(), Error> {
        let data = serde_json::to_vec(state)
            .map_err(|_| Error::Local("Could not encode private Otter update state."))?;
        let temporary = directory.join(format!("update-{}.tmp", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&temporary)
                .map_err(|_| Error::Local("Could not create private Otter update state."))?;
            file.write_all(&data)
                .and_then(|()| file.sync_all())
                .map_err(|_| Error::Local("Could not persist private Otter update state."))?;
            replace(&temporary, &directory.join("update-state.json"))?;
            #[cfg(unix)]
            File::open(directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| Error::Local("Could not synchronize private Otter update state."))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(temporary);
        }
        result
    }

    pub(super) fn read_state(directory: &Path) -> Result<State, Error> {
        let path = directory.join("agent-state.json");
        if !path.exists() {
            return Ok(State::default());
        }
        check_private(directory, true)?;
        check_private(&path, false)?;
        let mut data = Vec::new();
        File::open(path)
            .and_then(|file| file.take(1024 * 1024 + 1).read_to_end(&mut data))
            .map_err(|_| Error::Local("Could not read managed scanner state."))?;
        if data.len() > 1024 * 1024 {
            return Err(Error::Invalid);
        }
        let state: State = serde_json::from_slice(&data).map_err(|_| {
            Error::Local("Managed scanner state is invalid; recover by re-enrollment.")
        })?;
        if state
            .assignment
            .as_ref()
            .is_some_and(|run| !super::valid_id(&run.id))
            || state
                .pending_imports
                .iter()
                .any(|i| !super::valid_id(&i.id))
        {
            return Err(Error::Invalid);
        }
        Ok(state)
    }

    pub(super) fn save(&self, state: &State) -> Result<(), Error> {
        let data = serde_json::to_vec(state)
            .map_err(|_| Error::Local("Could not encode managed scanner state."))?;
        let temporary = self.directory.join(format!("{}.tmp", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&temporary)
                .map_err(|_| Error::Local("Could not create private scanner state."))?;
            file.write_all(&data)
                .and_then(|()| file.sync_all())
                .map_err(|_| Error::Local("Could not durably save scanner state."))?;
            replace(&temporary, &self.directory.join("agent-state.json"))?;
            #[cfg(unix)]
            File::open(&self.directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| Error::Local("Could not synchronize scanner state directory."))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(temporary);
        }
        result
    }

    pub(super) fn result_path(&self, id: &str) -> PathBuf {
        self.directory.join(format!("{id}.otserver.json"))
    }

    pub(super) fn sync_result(&self, id: &str) -> Result<(), Error> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(self.result_path(id), std::fs::Permissions::from_mode(0o600))
                .map_err(|_| {
                    Error::Local("Could not restrict retained scan result permissions.")
                })?;
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.result_path(id))
            .and_then(|file| file.sync_all())
            .map_err(|_| Error::Local("Could not durably retain scan result."))?;
        #[cfg(unix)]
        File::open(&self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Error::Local("Could not synchronize result directory."))?;
        Ok(())
    }

    pub(super) fn credential(&self, state: &State) -> Result<String, Error> {
        if let Some(credential) = &state.file_credential {
            super::validate_credential(credential)?;
            return Ok(credential.credential.clone());
        }
        let key = state
            .credential_key
            .as_deref()
            .ok_or(Error::Local("No saved credential; enroll with --enroll."))?;
        keyring::Entry::new("org.otserver.otter.controller", key)
            .and_then(|entry| entry.get_password())
            .map_err(|_| {
                Error::Local("OS credential store unavailable; restore access or re-enroll.")
            })
    }

    pub(super) fn persist_credential(
        &self,
        state: &mut State,
        credential: &Credential,
        force_file: bool,
    ) -> Result<(), Error> {
        super::validate_credential(credential)?;
        let key = uuid::Uuid::new_v4().to_string();
        let entry = keyring::Entry::new("org.otserver.otter.controller", &key);
        let stored = !force_file
            && entry.as_ref().is_ok_and(|entry| {
                entry.set_password(&credential.credential).is_ok()
                    && entry
                        .get_password()
                        .is_ok_and(|saved| saved == credential.credential)
            });
        let old_key = state.credential_key.take();
        state
            .credential_expires_at
            .clone_from(&credential.credential_expires_at);
        if stored {
            state.credential_key = Some(key);
            state.file_credential = None;
        } else {
            if !force_file {
                // Make the downgrade visible; the file copy is only cleared on a
                // later successful keyring write, which may be a rotation away.
                self.log.warn(
                    "The OS credential store is unavailable; the machine credential is retained in the private state file until a later successful keyring write.",
                );
            }
            state.file_credential = Some(Credential {
                credential: credential.credential.clone(),
                credential_expires_at: credential.credential_expires_at.clone(),
            });
        }
        self.save(state)?;
        // Only remove the previous secret after the new credential and reference are durable.
        if let Some(key) = old_key {
            let _ = keyring::Entry::new("org.otserver.otter.controller", &key)
                .and_then(|entry| entry.delete_credential());
        }
        Ok(())
    }
}

fn decode_update_state(data: &[u8]) -> Result<UpdateState, Error> {
    if data.len() > 64 * 1024 {
        return Err(Error::Invalid);
    }
    let state: UpdateState =
        serde_json::from_slice(data).map_err(|_| Error::Local("Otter update state is invalid."))?;
    let mut cleanup_ids = std::collections::BTreeSet::new();
    let cleanup_helpers_valid = state.cleanup_helpers.len() <= 128
        && state
            .cleanup_helpers
            .iter()
            .all(|id| super::valid_id(id) && cleanup_ids.insert(id));
    if !cleanup_helpers_valid
        || state.pending.as_ref().is_some_and(|pending| {
            !super::valid_id(&pending.id)
                || pending.target != otserver_otter::update::BUILD_TARGET
                || !is_digest(&pending.binary_digest)
                || !is_digest(&pending.previous_digest)
                || pending.binary_size == 0
                || pending.binary_size > 512 * 1024 * 1024
        })
        || state
            .rolled_back
            .as_ref()
            .is_some_and(|id| !super::valid_id(id))
        || state.failed.as_ref().is_some_and(|id| !super::valid_id(id))
        || (state.failed.is_none() && state.failed_reason.is_some())
        || (state.rolled_back.is_some() && state.failed.is_some())
    {
        return Err(Error::Invalid);
    }
    Ok(state)
}

fn read_update_state_bytes(path: &Path) -> Result<Vec<u8>, Error> {
    let mut data = Vec::new();
    File::open(path)
        .and_then(|file| file.take(64 * 1024 + 1).read_to_end(&mut data))
        .map_err(|_| Error::Local("Could not read private Otter update state."))?;
    if data.len() > 64 * 1024 {
        return Err(Error::Invalid);
    }
    Ok(data)
}

fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn open_log(directory: &Path) -> Result<File, Error> {
    let path = directory.join("controller.log");
    if path.symlink_metadata().is_ok() {
        check_private(&path, false)?;
        if !path.is_file() {
            return Err(Error::Local(
                "controller.log must be a private regular file.",
            ));
        }
    }
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path)
        .map_err(|_| Error::Local("Could not open controller.log in the state directory. Check file permissions and disk space."))?;
    check_private(&path, false)?;
    Ok(file)
}

fn check_private(path: &Path, directory: bool) -> Result<(), Error> {
    #[cfg(unix)]
    let owner = unsafe { libc::geteuid() };
    #[cfg(windows)]
    let owner = 0;
    check_private_for(path, directory, owner)
}

fn check_private_for(path: &Path, directory: bool, owner: u32) -> Result<(), Error> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| Error::Local("Could not inspect private scanner state."))?;
    if metadata.file_type().is_symlink() || metadata.is_dir() != directory {
        return Err(Error::Local(
            "Scanner state must be a private regular file/directory, not a symlink.",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no arguments or memory preconditions.
        if metadata.mode() & 0o077 != 0 || metadata.uid() != owner {
            return Err(Error::Local(
                "Scanner state must belong to this user with directory mode 0700 and file mode 0600.",
            ));
        }
    }
    #[cfg(windows)]
    {
        let _ = owner;
        restrict_windows(path)?;
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_windows(path: &Path) -> Result<(), Error> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
        SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, EqualSid, OBJECT_INHERIT_ACE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_OWNER, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

    let user = windows_token_user()?;
    let directory = std::fs::metadata(path)
        .map_err(|_| Error::Local("Could not inspect private scanner state."))?
        .is_dir();
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(Error::Invalid);
    }
    name.push(0);
    // SAFETY: windows_token_user returns a successful TOKEN_USER in a pointer-aligned buffer.
    // Its SID storage remains alive until SetEntriesInAclW has copied it into the new ACL.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let default_owner = windows_token_owner()?;
    let default_owner_sid = unsafe { (*default_owner.as_ptr().cast::<TOKEN_OWNER>()).Owner };
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: name is NUL-terminated and output pointers remain valid through LocalFree.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(Error::Local("Could not inspect scanner state owner."));
    }
    // SAFETY: GetNamedSecurityInfoW allocated descriptor; owner points to a valid SID in it.
    // Windows may use the token's default owner (such as Administrators when elevated), while
    // data access remains restricted below to the token's user SID.
    let owned_by_current_token = unsafe {
        !owner.is_null()
            && (EqualSid(owner, sid) != 0 || {
                !default_owner_sid.is_null() && EqualSid(owner, default_owner_sid) != 0
            })
    };
    unsafe { LocalFree(descriptor.cast()) };
    if !owned_by_current_token {
        return Err(Error::Local(
            "Scanner state must belong to the current Windows user.",
        ));
    }
    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS,
        grfAccessMode: SET_ACCESS,
        grfInheritance: if directory {
            CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
        } else {
            0
        },
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: sid.cast(),
        },
    };
    let mut acl = null_mut();
    // SAFETY: access contains a valid SID; a null old ACL builds a user-only ACL.
    if unsafe { SetEntriesInAclW(1, &access, null(), &mut acl) } != 0 {
        return Err(Error::Local(
            "Could not construct private scanner state ACL.",
        ));
    }
    // SAFETY: name is NUL-terminated and acl is owned by this call. The protected DACL removes
    // inherited access from parents.
    let status = unsafe {
        let status = SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        );
        LocalFree(acl.cast());
        status
    };
    if status != 0 {
        return Err(Error::Local("Could not restrict scanner state ACL."));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn restrict_windows_file(path: &Path) -> Result<(), String> {
    restrict_windows(path).map_err(|error| error.to_string())
}

#[cfg(all(windows, test))]
pub(crate) fn current_windows_user() -> Result<Box<[usize; 32]>, String> {
    windows_token_user().map_err(|error| error.to_string())
}

#[cfg(all(windows, test))]
pub(crate) fn current_windows_default_owner() -> Result<Box<[usize; 32]>, String> {
    windows_token_owner().map_err(|error| error.to_string())
}

#[cfg(windows)]
pub(super) fn windows_token_user() -> Result<Box<[usize; 32]>, Error> {
    use windows_sys::Win32::Security::TokenUser;

    windows_token_information(TokenUser)
}

#[cfg(windows)]
fn windows_token_owner() -> Result<Box<[usize; 32]>, Error> {
    use windows_sys::Win32::Security::TokenOwner;

    windows_token_information(TokenOwner)
}

#[cfg(windows)]
fn windows_token_information(
    information_class: windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> Result<Box<[usize; 32]>, Error> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = null_mut();
    // SAFETY: the process pseudo-handle is valid and token points to writable handle storage.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(Error::Local("Could not query scanner state owner token."));
    }
    // Both token records and their SIDs fit this aligned buffer; SID pointers refer into it.
    let mut information = Box::new([0usize; 32]);
    let mut length = 0;
    // SAFETY: the token and buffer are valid; the data stays in this box after CloseHandle.
    let success = unsafe {
        let success = GetTokenInformation(
            token,
            information_class,
            information.as_mut_ptr().cast(),
            std::mem::size_of_val(information.as_ref()) as u32,
            &mut length,
        );
        CloseHandle(token);
        success
    };
    if success == 0 {
        return Err(Error::Local("Could not read scanner state owner SID."));
    }
    Ok(information)
}

#[cfg(not(windows))]
fn replace(source: &Path, destination: &Path) -> Result<(), Error> {
    std::fs::rename(source, destination)
        .map_err(|_| Error::Local("Could not atomically replace scanner state."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::PendingUpdate;

    fn state_dir() -> PathBuf {
        std::env::temp_dir().join(format!("otter-store-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn state_defaults_and_result_sync_require_a_durable_private_file() {
        let directory = state_dir();
        let store = Store::open(Some(directory.clone())).unwrap();
        let loaded = store.load().unwrap();
        assert!(loaded.scanner.is_none());
        assert!(loaded.pending_imports.is_empty());

        std::fs::write(store.result_path("run-1"), b"scan export").unwrap();
        store.sync_result("run-1").unwrap();
        assert!(matches!(store.sync_result("missing"), Err(Error::Local(_))));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(store.result_path("run-1"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn pending_update_state_roundtrips_and_rejects_untrusted_identifiers() {
        let directory = state_dir();
        let store = Store::open(Some(directory.clone())).unwrap();
        let update = UpdateState {
            version_floor: Some("0.9.0".into()),
            pending: Some(PendingUpdate {
                id: "update-1".into(),
                version: "0.9.1".into(),
                target: otserver_otter::update::BUILD_TARGET.into(),
                binary_digest: "a".repeat(64),
                binary_size: 1024,
                previous_version: "0.9.0".into(),
                previous_digest: "b".repeat(64),
            }),
            rolled_back: None,
            failed: None,
            failed_reason: None,
            cleanup_helpers: vec![],
        };
        store.save_update_state(&update).unwrap();
        let loaded = store.load_update_state().unwrap();
        assert_eq!(loaded.version_floor.as_deref(), Some("0.9.0"));
        assert_eq!(
            loaded.pending.as_ref().map(|pending| pending.id.as_str()),
            Some("update-1")
        );

        let mut failed = loaded;
        failed.pending = None;
        failed.failed = Some("update-1".into());
        failed.failed_reason = Some(crate::controller::UpdateFailureReason::SignatureRejected);
        store.save_update_state(&failed).unwrap();
        let loaded = store.load_update_state().unwrap();
        assert_eq!(loaded.failed.as_deref(), Some("update-1"));
        assert!(matches!(
            loaded.failed_reason,
            Some(crate::controller::UpdateFailureReason::SignatureRejected)
        ));

        let mut invalid = update;
        invalid.pending.as_mut().unwrap().id = "../outside".into();
        store.save_update_state(&invalid).unwrap();
        assert!(matches!(store.load_update_state(), Err(Error::Invalid)));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn update_cleanup_identifiers_roundtrip_and_reject_invalid_or_duplicate_values() {
        let update = UpdateState {
            cleanup_helpers: vec!["update-1".into()],
            ..UpdateState::default()
        };
        let encoded = serde_json::to_vec(&update).unwrap();
        assert_eq!(
            decode_update_state(&encoded).unwrap().cleanup_helpers,
            ["update-1"]
        );

        assert!(decode_update_state(br#"{"cleanupHelpers":["../outside"]}"#).is_err());
        assert!(decode_update_state(br#"{"cleanupHelpers":["update-1","update-1"]}"#).is_err());
        let too_many = serde_json::json!({
            "cleanupHelpers": (0..129).map(|index| format!("update-{index}")).collect::<Vec<_>>()
        });
        assert!(decode_update_state(&serde_json::to_vec(&too_many).unwrap()).is_err());
    }

    #[test]
    fn relative_state_directories_resolve_from_the_current_directory() {
        let current = std::env::current_dir().unwrap();

        assert_eq!(
            Store::directory(Some("relative-state".into())).unwrap(),
            current.join("relative-state")
        );
    }

    #[test]
    fn default_state_directory_uses_the_platform_user_state_location() {
        let directory = Store::directory(None).unwrap();

        assert!(directory.is_absolute());
        assert!(directory.ends_with("otserver-otter"));
        #[cfg(target_os = "linux")]
        {
            let base = std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
                })
                .unwrap();
            assert_eq!(directory, base.join("otserver-otter"));
        }
    }

    #[test]
    fn file_credentials_are_validated_and_a_missing_reference_is_an_error() {
        let directory = state_dir();
        let store = Store::open(Some(directory.clone())).unwrap();
        let mut state = State::default();
        assert!(matches!(store.credential(&state), Err(Error::Local(_))));

        let credential = Credential {
            credential: "a234567890123456789012345678901234567890".into(),
            credential_expires_at: "2027-01-01T00:00:00Z".into(),
        };
        store
            .persist_credential(&mut state, &credential, true)
            .unwrap();
        assert_eq!(
            store.credential(&state).unwrap(),
            "a234567890123456789012345678901234567890"
        );

        state.file_credential.as_mut().unwrap().credential.clear();
        assert!(store.credential(&state).is_err());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn malformed_state_is_rejected_instead_of_reset() {
        let directory = state_dir();
        let store = Store::open(Some(directory.clone())).unwrap();
        let path = directory.join("agent-state.json");
        std::fs::write(&path, b"{not-json").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        assert!(matches!(store.load(), Err(Error::Local(_))));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn oversized_state_is_rejected_before_deserialization() {
        let directory = state_dir();
        let store = Store::open(Some(directory.clone())).unwrap();
        let path = directory.join("agent-state.json");
        std::fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        assert!(matches!(store.load(), Err(Error::Invalid)));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn saved_run_and_import_ids_are_validated_on_load() {
        let directory = state_dir();
        let store = Store::open(Some(directory.clone())).unwrap();
        let invalid_run = State {
            assignment: Some(super::super::RunState {
                id: "../run".into(),
                phase: super::super::Phase::Ready,
                status: "completed".into(),
                import_id: None,
                message: None,
                upload_attempts: 0,
            }),
            ..State::default()
        };
        store.save(&invalid_run).unwrap();
        assert!(matches!(store.load(), Err(Error::Invalid)));

        let invalid_import = State {
            pending_imports: vec![super::super::PendingImport {
                id: "bad/id".into(),
                status: "pending".into(),
                retries: 0,
            }],
            ..State::default()
        };
        store.save(&invalid_import).unwrap();
        assert!(matches!(store.load(), Err(Error::Invalid)));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(windows)]
fn replace(source: &Path, destination: &Path) -> Result<(), Error> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: both paths are valid NUL-terminated UTF-16 buffers for the duration of the call.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(Error::Local("Could not atomically replace scanner state."));
    }
    Ok(())
}
