# Dot-source before building: . .\env.ps1
# Keeps the Rust toolchain, the crate cache and temp files on E:, not C:.
$env:RUSTUP_HOME = 'E:\Tools\rust\rustup'
$env:CARGO_HOME  = 'E:\Tools\rust\cargo'
$env:TEMP        = 'E:\Tools\rust\tmp'
$env:TMP         = $env:TEMP
# MoltZip's ownership records (default would be %LOCALAPPDATA%, on C:).
$env:MOLTZIP_STATE_DIR = 'E:\Tools\moltzip\state'
# The old TDM-GCC on PATH fails to link; without it rustc uses its bundled
# mingw linker. TDM's dlltool is still used, by full path, in .cargo/config.toml.
$env:Path = ($env:Path -split ';' | Where-Object { $_ -notlike '*TDM-GCC*' }) -join ';'
if (-not ($env:Path -like '*E:\Tools\rust\cargo\bin*')) {
    $env:Path = "E:\Tools\rust\cargo\bin;$env:Path"
}
