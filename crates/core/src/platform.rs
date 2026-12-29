//! Everything that differs between operating systems. No `cfg(unix)` or
//! `cfg(windows)` belongs anywhere else in the crate.

use std::fs::File;
use std::io;
use std::path::Path;

/// Opens the archive so no second run can change it at the same time.
/// Windows: by share mode, others may read but not write or delete. A
/// byte-range lock there is mandatory and moves every read of our own off
/// the cached fast path. Unix: an advisory lock.
pub fn open_exclusive(path: &Path, writable: bool) -> io::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(writable);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        if writable {
            o.share_mode(FILE_SHARE_READ);
        }
        o.open(path)
    }
    #[cfg(unix)]
    {
        let f = o.open(path)?;
        if writable && f.try_lock().is_err() {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "locked"));
        }
        Ok(f)
    }
}

/// Reads at an absolute offset without sharing a file position, so many
/// threads can read the archive through one handle.
pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
}

pub fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_write(buf, offset)
    }
}

/// Lets ranges that are never written stay unallocated. Unix filesystems do
/// that for any file; NTFS and ReFS only for files marked sparse.
pub fn set_sparse(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        let _ = file;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
        let mut returned = 0u32;
        // SAFETY: a valid handle owned by `file`; no input or output buffers.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

/// Shortens a file and gives the space back at once. Windows otherwise frees
/// it only when the file is closed, and the archive stays open for the whole
/// extraction.
pub fn shorten(file: &File, len: u64) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ALLOCATION_INFO, FileAllocationInfo, SetFileInformationByHandle,
        };
        let info = FILE_ALLOCATION_INFO { AllocationSize: len as i64 };
        // SAFETY: a valid handle owned by `file`; `info` outlives the call.
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileAllocationInfo,
                (&info as *const FILE_ALLOCATION_INFO).cast(),
                size_of::<FILE_ALLOCATION_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // The allocation counts whole clusters; this sets the exact length.
    file.set_len(len)
}

/// Frees the disk space under `[start, end)` of a file, which then reads as
/// zeros; the file keeps its length. Returns false where the filesystem
/// cannot do it (FAT, exFAT, some network shares), so nothing was freed.
pub fn punch_hole(file: &File, start: u64, end: u64) -> io::Result<bool> {
    if end <= start {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_ZERO_DATA};
        // Without the sparse flag, NTFS would write zeros instead of freeing.
        if set_sparse(file).is_err() {
            return Ok(false);
        }
        let info = FILE_ZERO_DATA_INFORMATION { FileOffset: start as i64, BeyondFinalZero: end as i64 };
        let mut returned = 0u32;
        // SAFETY: a valid handle owned by `file`; `info` outlives the call.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_ZERO_DATA,
                (&info as *const FILE_ZERO_DATA_INFORMATION).cast(),
                size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(true) }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: a valid descriptor owned by `file`.
        let r = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                start as libc::off_t,
                (end - start) as libc::off_t,
            )
        };
        if r == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EOPNOTSUPP) { Ok(false) } else { Err(e) }
    }
    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::AsRawFd;
        // F_PUNCHHOLE needs block-aligned ranges; the unaligned edges stay.
        const ALIGN: u64 = 4096;
        let (s, e) = (start.div_ceil(ALIGN) * ALIGN, end / ALIGN * ALIGN);
        if e <= s {
            return Ok(true);
        }
        let arg = libc::fpunchhole_t { fp_flags: 0, reserved: 0, fp_offset: s as libc::off_t, fp_length: (e - s) as libc::off_t };
        // SAFETY: a valid descriptor; `arg` outlives the call.
        let r = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &arg) };
        if r == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTSUP) { Ok(false) } else { Err(err) }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = file;
        Ok(false)
    }
}

/// Whether the disk holding `path` can free parts of a file. Used to plan;
/// the extraction copes if the answer turns out wrong.
pub fn can_punch(path: &Path) -> bool {
    #[cfg(windows)]
    {
        const FILE_SUPPORTS_SPARSE_FILES: u32 = 0x40;
        volume_flags(path).is_some_and(|f| f & FILE_SUPPORTS_SPARSE_FILES != 0)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        cfg!(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
    }
}

/// Creates a symbolic link. Where the system refuses (Windows without
/// Developer Mode or admin rights), writes a small file holding the target
/// instead, as Git does, and returns false.
pub fn symlink(target: &str, dest: &Path, to_dir: bool) -> io::Result<bool> {
    #[cfg(unix)]
    {
        let _ = to_dir;
        std::os::unix::fs::symlink(target, dest).map(|()| true)
    }
    #[cfg(windows)]
    {
        let t = target.replace('/', "\\");
        let made = if to_dir {
            std::os::windows::fs::symlink_dir(&t, dest)
        } else {
            std::os::windows::fs::symlink_file(&t, dest)
        };
        match made {
            Ok(()) => Ok(true),
            // ERROR_PRIVILEGE_NOT_HELD
            Err(e) if e.raw_os_error() == Some(1314) => {
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(dest)?;
                io::Write::write_all(&mut f, target.as_bytes())?;
                f.sync_all()?;
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}

/// The system's per-user state folder for MoltZip, outside any archive's
/// folder. `MOLTZIP_STATE_DIR` overrides it.
pub fn default_state_dir() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("MoltZip"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support/MoltZip"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .map(|d| d.join("moltzip"))
    }
}

/// Makes a rename or a new entry in `dir` durable. Windows can't open a
/// folder for flushing; NTFS journals the rename, and the renamed file
/// itself is flushed by the caller.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(windows)]
    {
        let _ = dir;
        Ok(())
    }
}

/// Whether the filesystem holding `dir` logs renames in order with later
/// flushes, so a rename needs no flush of its own before the journal save.
/// True for NTFS and ReFS, whose metadata log orders them; false elsewhere,
/// where each rename is flushed (Unix flushes the folders instead).
pub fn renames_ordered(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        let _ = dir;
        false
    }
    #[cfg(windows)]
    {
        volume_info(dir).is_some_and(|(name, _)| name.eq_ignore_ascii_case("NTFS") || name.eq_ignore_ascii_case("ReFS"))
    }
}

#[cfg(windows)]
fn volume_flags(path: &Path) -> Option<u32> {
    volume_info(path).map(|(_, flags)| flags)
}

/// The filesystem name and flags of the volume holding `path`.
#[cfg(windows)]
fn volume_info(path: &Path) -> Option<(String, u32)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut root = [0u16; 1024];
    let mut fs_name = [0u16; 64];
    let mut flags = 0u32;
    // SAFETY: buffers are valid for the lengths passed.
    unsafe {
        if GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), root.len() as u32) == 0 {
            return None;
        }
        if GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        ) == 0
        {
            return None;
        }
    }
    let end = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
    Some((String::from_utf16_lossy(&fs_name[..end]), flags))
}

/// Makes the renames of a batch durable. Unix: every folder that gained an
/// entry, from each file's folder up to `out`'s parent, once each. Windows,
/// where a folder can't be flushed: each renamed file, unless `ordered`.
pub fn flush_renames(out: &Path, dests: &[&Path], ordered: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        let _ = ordered;
        let mut dirs = std::collections::BTreeSet::new();
        for d in dests {
            let mut p = d.parent();
            while let Some(dir) = p {
                if !dirs.insert(dir.to_path_buf()) || !dir.starts_with(out) {
                    break;
                }
                p = dir.parent();
            }
        }
        dirs.iter().try_for_each(|d| sync_dir(d))
    }
    #[cfg(windows)]
    {
        let _ = out;
        if ordered {
            return Ok(());
        }
        dests
            .iter()
            .try_for_each(|d| std::fs::OpenOptions::new().write(true).open(d)?.sync_all())
    }
}

/// Whether both paths, which exist, are on one volume. When that cannot be
/// told, no: a plan then asks for too much space, never too little.
#[cfg(windows)]
pub fn same_disk(a: &Path, b: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;
    let volume = |p: &Path| {
        let full = std::fs::canonicalize(p).ok()?;
        let name: Vec<u16> = full.as_os_str().encode_wide().chain([0]).collect();
        let mut root = vec![0u16; name.len() + 260];
        // SAFETY: both buffers are valid for the lengths given.
        let ok = unsafe { GetVolumePathNameW(name.as_ptr(), root.as_mut_ptr(), root.len() as u32) } != 0;
        ok.then(|| String::from_utf16_lossy(&root).trim_end_matches('\0').to_lowercase())
    };
    volume(a).is_some_and(|v| volume(b) == Some(v))
}

#[cfg(unix)]
pub fn same_disk(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &Path| std::fs::metadata(p).map(|m| m.dev()).ok();
    dev(a).is_some_and(|d| dev(b) == Some(d))
}

/// Held by the one window that has an archive open; dropping it lets another
/// window open that archive.
pub struct Claim(#[cfg(windows)] usize);

#[cfg(windows)]
impl Drop for Claim {
    fn drop(&mut self) {
        // SAFETY: the handle made in `claim_window`, closed only here.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0 as _) };
    }
}

/// Claims `archive` for a window, or returns None if another window has it.
/// Explorer starts one program for every selected file, and people click
/// again when a slow computer shows nothing yet; without this, each start
/// opens a window, and the windows lock each other out of the archive.
pub fn claim_window(archive: &Path) -> Option<Claim> {
    #[cfg(windows)]
    {
        use std::hash::{DefaultHasher, Hash, Hasher};
        use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let full = std::fs::canonicalize(archive).unwrap_or_else(|_| archive.to_path_buf());
        let mut h = DefaultHasher::new();
        full.to_string_lossy().to_lowercase().hash(&mut h);
        let name = wide(&format!("Local\\MoltZip-{:016x}", h.finish()));
        // SAFETY: `name` ends with a zero and outlives the call; the error is
        // read right after it.
        let (handle, error) = unsafe { (CreateMutexW(std::ptr::null(), 0, name.as_ptr()), GetLastError()) };
        // A null handle is harmless to close, and no reason to refuse.
        let claim = Claim(handle as usize);
        (handle.is_null() || error != ERROR_ALREADY_EXISTS).then_some(claim)
    }
    #[cfg(unix)]
    {
        let _ = archive;
        Some(Claim())
    }
}

/// Brings the window with this exact title to the front, if there is one.
pub fn show_window(title: &str) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            FindWindowW, IsIconic, SW_RESTORE, SetForegroundWindow, ShowWindow,
        };
        let title = wide(title);
        // SAFETY: `title` ends with a zero and outlives the calls, which cope
        // with a window that has just closed.
        unsafe {
            let w = FindWindowW(std::ptr::null(), title.as_ptr());
            if !w.is_null() {
                if IsIconic(w) != 0 {
                    ShowWindow(w, SW_RESTORE);
                }
                SetForegroundWindow(w);
            }
        }
    }
    #[cfg(unix)]
    let _ = title;
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn available_space(dir: &Path) -> io::Result<u64> {
    fs4::available_space(dir)
}

/// Applies the permission bits an archive recorded. Setuid, setgid and
/// sticky are never restored. No bits at all means that the archive did not
/// record any, as some RAR files do; the file then keeps the usual ones, or
/// nobody could open it. Windows has no such bits.
pub fn set_mode(file: &File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match mode & 0o777 {
            0 => Ok(()),
            bits => file.set_permissions(std::fs::Permissions::from_mode(bits)),
        }
    }
    #[cfg(windows)]
    {
        let _ = (file, mode);
        Ok(())
    }
}

/// Whether one path component can be created on this system under the same
/// name it has in the archive.
pub fn name_ok(name: &str) -> bool {
    if name.is_empty() || name.chars().any(|c| c.is_control()) {
        return false;
    }
    #[cfg(windows)]
    {
        if name.ends_with('.') || name.ends_with(' ') {
            return false;
        }
        if name.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')) {
            return false;
        }
        let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = ["CON", "PRN", "AUX", "NUL"];
        if reserved.contains(&stem.as_str()) {
            return false;
        }
        if (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit()
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Disk space in use, for comparing before and after. Unix counts the
    /// file's own blocks, because APFS returns freed space to the disk only
    /// some time later. Windows counts the whole disk, because the file's
    /// size there shrinks before its space is really given back.
    fn space_used(file: &File, dir: &Path) -> i64 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = dir;
            file.metadata().unwrap().blocks() as i64 * 512
        }
        #[cfg(windows)]
        {
            let _ = file;
            -(available_space(dir).unwrap() as i64)
        }
    }

    #[test]
    fn shortening_frees_space_while_the_file_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = File::create(dir.path().join("a")).unwrap();
        f.write_all(&vec![1u8; 64 << 20]).unwrap();
        f.sync_all().unwrap();
        let before = space_used(&f, dir.path());
        shorten(&f, 1000).unwrap();
        let after = space_used(&f, dir.path());
        assert!(before - after >= 32 << 20, "space used went from {before} to {after}");
        assert_eq!(f.metadata().unwrap().len(), 1000);

        // Also with its start already freed, which must not be allocated again.
        f.write_all(&vec![1u8; 64 << 20]).unwrap();
        f.sync_all().unwrap();
        if punch_hole(&f, 0, 40 << 20).unwrap() {
            let before = space_used(&f, dir.path());
            shorten(&f, 48 << 20).unwrap();
            let after = space_used(&f, dir.path());
            assert!(before - after >= 8 << 20, "space used went from {before} to {after}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_without_recorded_permissions_stays_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = File::create(dir.path().join("a")).unwrap();
        let bits = || f.metadata().unwrap().permissions().mode() & 0o7777;
        let usual = bits();
        set_mode(&f, 0).unwrap();
        assert_eq!(bits(), usual);
        set_mode(&f, 0o4750).unwrap();
        assert_eq!(bits(), 0o750);
    }

    #[cfg(windows)]
    #[test]
    fn an_archive_is_claimed_until_its_window_lets_go() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a.rar"), dir.path().join("b.rar"));
        std::fs::write(&a, "").unwrap();
        let first = claim_window(&a);
        assert!(first.is_some());
        assert!(claim_window(&dir.path().join("A.RAR")).is_none(), "the same file in other letters");
        assert!(claim_window(&b).is_some());
        drop(first);
        assert!(claim_window(&a).is_some());
    }

    #[test]
    fn a_folder_is_on_its_own_disk() {
        let dir = tempfile::tempdir().unwrap();
        assert!(same_disk(dir.path(), &dir.path().join("..")));
        assert!(!same_disk(dir.path(), &dir.path().join("missing")));
    }
}
