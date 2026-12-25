//! Embeds the icon and version details in MoltZipApp.exe on Windows, so
//! Explorer, the taskbar and the right-click menu show it.

fn main() {
    println!("cargo:rerun-if-changed=assets/moltzip.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/moltzip.ico")
            .set("ProductName", "MoltZip")
            .set("FileDescription", "MoltZip: extract archives in place")
            .set("LegalCopyright", "MIT OR Apache-2.0");
        // The GNU toolchain needs windres; this machine has it with the
        // existing MinGW install (only read, never changed).
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
            let bin = std::env::var("MOLTZIP_MINGW_BIN").unwrap_or_else(|_| "C:/TDM-GCC-64/bin".into());
            res.set_windres_path(&format!("{bin}/windres.exe")).set_ar_path(&format!("{bin}/ar.exe"));
        }
        res.compile().expect("cannot embed the icon");
    }
}
