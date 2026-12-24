use crate::{secure_remove_if_identity, KeymanError, Paths, Result, CLEANUP_DELAY_SECONDS};
use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn lock_file(paths: &Paths, name: &str) -> Result<File> {
    paths.ensure_directories("run")?;
    let path = paths.check_fixed_parent(&format!("run/{name}"))?;
    let file = OpenOptions::new().read(true).write(true).create(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW).open(path)
        .map_err(|_| KeymanError::Io("cannot open exchange lock"))?;
    if !file.metadata().map_err(|_| KeymanError::Io("cannot inspect exchange lock"))?.is_file() {
        return Err(KeymanError::Io("exchange lock is not a regular file"));
    }
    Ok(file)
}

pub(crate) fn lock(paths: &Paths) -> Result<File> {
    let file = lock_file(paths, "keyman-exchange.lock")?;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 { return Ok(file); }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(KeymanError::Io("cannot acquire exchange lock"));
        }
    }
}

pub(crate) fn vault_lock(paths: &Paths) -> Result<File> {
    let file = lock_file(paths, "keyman-vault.lock")?;
    if file.metadata().map_err(|_| KeymanError::Io("cannot inspect vault lock"))?.permissions().mode() & 0o7777 != 0o600 {
        return Err(KeymanError::Io("vault lock has unsafe permissions"));
    }
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 { return Ok(file); }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(KeymanError::Io("cannot acquire vault lock"));
        }
    }
}

// Report the topmost mount at the exact path, not a containing filesystem.
fn mount_kind(path: &Path) -> Result<Option<(bool, bool)>> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|_| KeymanError::Io("cannot inspect exchange mounts"))?;
    let target = path.to_string_lossy().replace('\\', "\\134").replace(' ', "\\040")
        .replace('\t', "\\011").replace('\n', "\\012");
    let mut result = None;
    for line in mounts.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(sep) = fields.iter().position(|field| *field == "-") else { continue };
        if fields.get(4).copied() == Some(target.as_str()) {
            result = Some((fields.get(sep + 1) == Some(&"tmpfs"),
                fields.get(5).is_some_and(|options| options.split(',').any(|v| v == "rw"))));
        }
    }
    Ok(result)
}

pub(crate) fn invalidate(paths: &Paths, service: &str) -> Result<()> {
    let _lock = lock(paths)?;
    let directory = paths.fixed("mnt/keyexchange");
    match fs::symlink_metadata(&directory) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        _ => return Err(KeymanError::Io("exchange path is not a directory")),
    }
    if !paths.rooted && mount_kind(&directory)? != Some((true, true)) {
        return Ok(());
    }
    let target = directory.join(service);
    match fs::symlink_metadata(&target) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() => {
            if !secure_remove_if_identity(&target, m.dev(), m.ino())? {
                return Err(KeymanError::Io("exchange entry changed during invalidation"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(_) => {}
        Err(_) => return Err(KeymanError::Io("cannot inspect exchange entry")),
    }
    Ok(())
}

// Caller holds the exchange lock. The boolean records whether this call made
// the scratch directory or mounted the production tmpfs.
pub(crate) fn ensure(paths: &Paths) -> Result<(PathBuf, bool)> {
    paths.ensure_directories("mnt")?;
    let directory = paths.fixed("mnt/keyexchange");
    let existed = match fs::symlink_metadata(&directory) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => true,
        Ok(_) => return Err(KeymanError::Io("exchange path is not a directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err(KeymanError::Io("cannot inspect exchange directory")),
    };
    if !existed {
        fs::create_dir(&directory).map_err(|_| KeymanError::Io("cannot create exchange directory"))?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .map_err(|_| KeymanError::Io("cannot secure exchange directory"))?;
    }
    if paths.rooted { return Ok((directory, !existed)); }
    match mount_kind(&directory)? {
        Some((true, true)) => return Ok((directory, false)),
        Some(_) => return Err(KeymanError::Io("exchange mount is not writable tmpfs")),
        None => {}
    }
    if fs::read_dir(&directory).map_err(|_| KeymanError::Io("cannot inspect exchange directory"))?.next().is_some() {
        return Err(KeymanError::Io("unmounted exchange directory is not empty"));
    }
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .map_err(|_| KeymanError::Io("cannot secure exchange directory"))?;
    let source = CString::new("keyman-exchange").unwrap();
    let target = CString::new(directory.as_os_str().as_encoded_bytes())
        .map_err(|_| KeymanError::Io("invalid exchange path"))?;
    let kind = CString::new("tmpfs").unwrap();
    let options = CString::new("size=100M,mode=700").unwrap();
    if unsafe { libc::mount(source.as_ptr(), target.as_ptr(), kind.as_ptr(),
        (libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC) as libc::c_ulong,
        options.as_ptr().cast()) } != 0 {
        if !existed { let _ = fs::remove_dir(&directory); }
        return Err(KeymanError::Io("cannot mount exchange tmpfs"));
    }
    Ok((directory, true))
}

fn now() -> Result<u64> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 || ts.tv_sec < 0 {
        return Err(KeymanError::Io("cannot read exchange clock"));
    }
    Ok((ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64)
}

fn deadline_path(paths: &Paths) -> PathBuf { paths.fixed("run/keyman-exchange.deadline") }

pub(crate) fn has_deadline(paths: &Paths) -> Result<bool> {
    match fs::symlink_metadata(deadline_path(paths)) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() => Ok(true),
        Ok(_) => Err(KeymanError::Io("invalid exchange deadline")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(KeymanError::Io("cannot inspect exchange deadline")),
    }
}

// The caller holds the exchange lock. A separate inherited flock ensures one
// cleaner owns the entire window, including the interval before exec.
pub(crate) fn schedule(paths: &Paths) -> Result<()> {
    let deadline = now()?.checked_add(CLEANUP_DELAY_SECONDS * 1_000_000_000)
        .ok_or(KeymanError::Io("invalid exchange deadline"))?;
    crate::write_atomic(&deadline_path(paths), deadline.to_string().as_bytes())?;
    let cleaner = lock_file(paths, "keyman-exchange-cleaner.lock")?;
    let fd = cleaner.as_raw_fd();
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) { return Ok(()); }
        return Err(KeymanError::Io("cannot acquire cleaner lock"));
    }
    let exe = env::current_exe().map_err(|_| KeymanError::Io("cannot start export cleaner"))?;
    let mut command = Command::new(exe);
    command.arg("__cleanup_export").arg(fd.to_string())
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 { return Err(std::io::Error::last_os_error()); }
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().map_err(|_| KeymanError::Io("cannot start export cleaner"))?;
    Ok(())
}

pub(crate) fn teardown(paths: &Paths, directory: &Path) -> Result<()> {
    if !paths.rooted {
        match mount_kind(directory)? {
            Some((true, _)) => {
                let target = CString::new(directory.as_os_str().as_encoded_bytes())
                    .map_err(|_| KeymanError::Io("invalid exchange path"))?;
                if unsafe { libc::umount2(target.as_ptr(), 0) } != 0 {
                    return Err(KeymanError::Io("cannot unmount exchange"));
                }
            }
            Some(_) => return Err(KeymanError::Io("exchange mount is not tmpfs")),
            None => {}
        }
    }
    match fs::remove_dir(directory) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(KeymanError::Io("cannot remove exchange directory")),
    }
}

pub(crate) fn cleaner(paths: &Paths, fd: i32) -> Result<()> {
    if fd < 3 { return Err(KeymanError::Usage("invalid cleanup arguments")); }
    // SAFETY: descriptor is explicitly inherited from the spawning export.
    let mut single_cleaner = Some(unsafe { File::from_raw_fd(fd) });
    loop {
        let guard = lock(paths)?;
        let bytes = match crate::read_regular_file(&deadline_path(paths), 32, "cannot read exchange deadline") {
            Ok(bytes) => bytes,
            Err(_) if !has_deadline(paths)? => {
                drop(single_cleaner.take());
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let deadline: u64 = std::str::from_utf8(&bytes).ok().and_then(|s| s.parse().ok())
            .ok_or(KeymanError::Io("invalid exchange deadline"))?;
        let current = now()?;
        if current < deadline {
            drop(guard);
            thread::sleep(Duration::from_nanos(deadline - current));
            continue;
        }
        let directory = paths.fixed("mnt/keyexchange");
        match fs::symlink_metadata(&directory) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::remove_file(deadline_path(paths)).map_err(|_| KeymanError::Io("cannot remove exchange deadline"))?;
                drop(single_cleaner.take());
                return Ok(());
            }
            _ => return Err(KeymanError::Io("exchange path is not a directory")),
        }
        if !paths.rooted && mount_kind(&directory)? != Some((true, true)) {
            return Err(KeymanError::Io("exchange mount is not writable tmpfs"));
        }
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => Some(entries),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(KeymanError::Io("cannot read exchange directory")),
        };
        if let Some(entries) = entries {
            for entry in entries {
                let entry = entry.map_err(|_| KeymanError::Io("cannot inspect exchange entry"))?;
                let metadata = fs::symlink_metadata(entry.path())
                    .map_err(|_| KeymanError::Io("cannot inspect exchange entry"))?;
                if metadata.is_file() && !metadata.file_type().is_symlink() {
                    if !secure_remove_if_identity(&entry.path(), metadata.dev(), metadata.ino())? {
                        return Err(KeymanError::Io("exchange entry changed during cleanup"));
                    }
                }
            }
        }
        teardown(paths, &directory)?;
        fs::remove_file(deadline_path(paths)).map_err(|_| KeymanError::Io("cannot remove exchange deadline"))?;
        // Relinquish singleton ownership while still holding the exchange lock.
        drop(single_cleaner.take());
        return Ok(());
    }
}
