//! Filesystem ownership and lifecycle for local HTTP sockets.
use crate::http_tcp::Runtime;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::{net::UnixListener, sync::watch, task::JoinSet};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub(crate) path: PathBuf,
    #[serde(default = "owner_only")]
    pub(crate) mode: u32,
}

fn owner_only() -> u32 {
    0o600
}

impl Settings {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.path.is_absolute()
                && self.path.file_name().is_some()
                && !self
                    .path
                    .components()
                    .any(|part| part == Component::ParentDir)
                && !self.path.as_os_str().as_bytes().contains(&0)
                && self.path.components().collect::<PathBuf>().as_os_str() == self.path.as_os_str(),
            "HTTP Unix socket path must be absolute and normalized"
        );
        ensure!(self.mode & !0o666 == 0, "invalid HTTP Unix socket mode");
        socket2::SockAddr::unix(&self.path).context("invalid HTTP Unix socket path")?;
        Ok(())
    }
}

fn parent(path: &Path, owner: u32) -> Result<File> {
    for ancestor in path.ancestors() {
        let stat = fs::symlink_metadata(ancestor).context("inspect HTTP Unix socket directory")?;
        ensure!(
            stat.is_dir() && matches!(stat.uid(), uid if uid == 0 || uid == owner)
                && stat.mode() & 0o022 == 0,
            "HTTP Unix socket directory and ancestors must be real directories owned by root or the gateway user, with no group or other write permission"
        );
    }
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .context("open HTTP Unix socket directory")
}

pub(crate) struct BoundPath {
    settings: Settings,
    directory: File,
    name: CString,
    owner: u32,
    group: u32,
    device: libc::dev_t,
    inode: u64,
}

impl BoundPath {
    pub(crate) fn bind(settings: &Settings) -> Result<(Self, UnixListener)> {
        let owner = unsafe { libc::geteuid() };
        let path = &settings.path;
        let parent_path = path.parent().expect("validated Unix socket path");
        let directory = parent(parent_path, owner)?;
        let name = CString::new(path.file_name().unwrap().as_bytes())?;
        // Set permissions before publication. Linking cannot replace an existing entry,
        // even if it is another socket owned by the same user.
        let stage = tempfile::Builder::new()
            .prefix(".u")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent_path)
            .context("create private HTTP Unix socket staging directory")?;
        let staged = stage.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&staged)
            .context("bind staged HTTP Unix socket")?;
        listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(listener)?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(settings.mode))?;
        let source = CString::new(staged.as_os_str().as_bytes())?;
        let stat =
            socket_stat(libc::AT_FDCWD, &source).context("inspect staged HTTP Unix socket")?;
        ensure!(
            stat.st_mode & libc::S_IFMT == libc::S_IFSOCK && stat.st_uid == owner,
            "invalid staged HTTP Unix socket ownership"
        );
        // Bind the destination name to the opened parent, even if an administrator
        // renames the directory while preparing this listener.
        if unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                source.as_ptr(),
                directory.as_raw_fd(),
                name.as_ptr(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error())
                .context("publish HTTP Unix socket (path must be vacant)");
        }
        let bound = Self {
            settings: settings.clone(),
            directory,
            name,
            owner,
            group: stat.st_gid,
            device: stat.st_dev,
            inode: stat.st_ino,
        };
        bound.verify()?;
        Ok((bound, listener))
    }

    fn stat(&self) -> Option<libc::stat> {
        socket_stat(self.directory.as_raw_fd(), &self.name).ok()
    }

    fn owns(&self, stat: &libc::stat) -> bool {
        stat.st_mode & libc::S_IFMT == libc::S_IFSOCK
            && stat.st_uid == self.owner
            && stat.st_gid == self.group
            && stat.st_dev == self.device
            && stat.st_ino == self.inode
    }

    pub(crate) fn verify(&self) -> Result<()> {
        let current = parent(self.settings.path.parent().unwrap(), self.owner)?.metadata()?;
        let retained = self.directory.metadata()?;
        ensure!(
            current.dev() == retained.dev()
                && current.ino() == retained.ino()
                && self.stat().is_some_and(|stat| self.owns(&stat)
                    && u64::from(stat.st_mode & 0o7777) == u64::from(self.settings.mode)),
            "HTTP Unix socket identity or permissions changed"
        );
        Ok(())
    }
}

fn socket_stat(directory: std::os::fd::RawFd, name: &CStr) -> std::io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    let status = unsafe {
        libc::fstatat(
            directory,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if status == 0 {
        Ok(unsafe { stat.assume_init() })
    } else {
        Err(std::io::Error::last_os_error())
    }
}

impl Drop for BoundPath {
    fn drop(&mut self) {
        if self
            .directory
            .metadata()
            .is_ok_and(|directory| directory.mode() & 0o022 == 0)
            && self.stat().is_some_and(|stat| self.owns(&stat))
        {
            // The opened directory is dedicated to trusted operators. Never
            // remove an entry that no longer identifies our own socket.
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) };
        }
    }
}

pub(crate) async fn serve(
    runtime: Arc<Runtime>,
    listener: UnixListener,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let (socket, _) = accepted.context("HTTP Unix listener accept")?;
                runtime.accept_unix(&mut tasks, socket, &shutdown);
            }
        }
    }
    drop(listener);
    while tasks.join_next().await.is_some() {}
    Ok(())
}
