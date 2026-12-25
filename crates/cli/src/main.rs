use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use moltzip_core::{Extraction, NoSpace, Options, PasswordNeeded, human};
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "moltzip", version, about = "Extract huge archives in place: the archive is shed as your files come out")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show the space plan without changing anything
    Check {
        archive: PathBuf,
        #[command(flatten)]
        common: Common,
    },
    /// List the entries of an archive
    List {
        archive: PathBuf,
        #[command(flatten)]
        pw: Pw,
    },
    /// Extract an archive, removing it as the files come out
    #[command(visible_alias = "x")]
    Extract {
        archive: PathBuf,
        #[command(flatten)]
        common: Common,
        /// Skip the confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },
    /// Stop an unfinished extraction for good: what is left of the archive
    /// becomes a normal archive again
    Restore {
        archive: PathBuf,
        /// The output folder the extraction was started with, if not the default
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[command(flatten)]
        pw: Pw,
    },
}

#[derive(clap::Args)]
struct Pw {
    /// Password of an encrypted ZIP, 7z or RAR (or set MOLTZIP_PASSWORD). Asked
    /// for when needed and not given.
    #[arg(short, long)]
    password: Option<String>,
}

impl Pw {
    fn get(&self) -> Option<String> {
        self.password.clone().or_else(|| std::env::var("MOLTZIP_PASSWORD").ok())
    }
}

/// Opens the archive, asking for a password if it turns out to need one.
fn open(archive: &std::path::Path, mut opts: Options) -> Result<Extraction> {
    match Extraction::open(archive, &opts) {
        Err(e) if e.is::<PasswordNeeded>() && opts.password.is_none() && std::io::stdin().is_terminal() => {
            opts.password = Some(rpassword::prompt_password("Password: ")?);
            Extraction::open(archive, &opts)
        }
        r => r,
    }
}

#[derive(clap::Args)]
struct Common {
    /// Output folder [default: a folder named after the archive, next to it]
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Free space never used, such as 500MB or 10GB
    #[arg(long, default_value = "2GB", value_parser = parse_size)]
    keep_free: u64,
    /// Keep the archive: a normal extraction that removes nothing
    #[arg(long)]
    keep_archive: bool,
    /// Write long zero runs out in full instead of leaving them as holes
    #[arg(long)]
    no_sparse: bool,
    #[command(flatten)]
    pw: Pw,
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim().to_ascii_uppercase();
    let split = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: f64 = num.parse().map_err(|_| format!("not a size: {s}"))?;
    let mult = match unit.trim() {
        "" | "B" => 1.0,
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "KIB" => 1024.0,
        "MIB" => 1024.0 * 1024.0,
        "GIB" => 1024.0 * 1024.0 * 1024.0,
        u => return Err(format!("unknown unit {u}")),
    };
    Ok((n * mult) as u64)
}

fn options(c: &Common) -> Options {
    Options {
        output: c.output.clone(),
        keep_free: c.keep_free,
        keep_archive: c.keep_archive,
        sparse: !c.no_sparse,
        password: c.pw.get(),
        stop: None,
    }
}

fn about(size: String, estimated: bool) -> String {
    if estimated { format!("about {size}") } else { size }
}

fn print_plan(archive: &std::path::Path, x: &Extraction, exact: bool) -> Result<bool> {
    let p = if exact { x.plan_exact()? } else { x.plan()? };
    let state = if p.resuming { ", resuming" } else { "" };
    println!(
        "{}  {} {}{}, {} to extract in {} entries",
        archive.display(),
        human(p.archive_len),
        p.format,
        state,
        human(p.remaining),
        p.entries
    );
    println!("  output                       {}", x.output().display());
    println!("  available                    {}", human(p.available));
    if !p.keep {
        println!("  standard extraction needs    {}", human(p.kept_needs));
    }
    println!("  required                     {} (+{} reserved)", about(human(p.needed), p.estimated), human(p.reserved));
    if !p.keep && !p.resuming {
        println!(
            "  disk used afterwards         {} (normal extraction: {}, as the archive stays)",
            human(p.kept_needs),
            human(p.kept_needs + p.archive_len)
        );
        println!("  free space saved during run  {}", about(human(p.kept_needs.saturating_sub(p.needed)), p.estimated));
    }
    let after = p.available as i128 - p.needed as i128;
    println!("  available after              {}", if after >= 0 { human(after as u64) } else { "not enough".into() });
    Ok(p.fits())
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::List { archive, pw } => {
            let x = open(&archive, Options { keep_archive: true, password: pw.get(), ..Options::default() })?;
            for item in x.units().iter().flat_map(|u| &u.items) {
                println!("{:>14}  {}", item.size, item.path.display());
            }
        }
        Command::Check { archive, common } => {
            let x = open(&archive, options(&common))?;
            if !print_plan(&archive, &x, true)? {
                return Err(NoSpace("not enough free space".into()).into());
            }
        }
        Command::Extract { archive, common, yes } => {
            let x = open(&archive, options(&common))?;
            if !print_plan(&archive, &x, false)? {
                return Err(NoSpace("not enough free space; nothing was changed".into()).into());
            }
            if !common.keep_archive && !yes {
                if !std::io::stdin().is_terminal() {
                    bail!("extracting in place removes the archive; pass --yes to confirm");
                }
                print!("The archive is removed as files are extracted. Continue? [y/N] ");
                std::io::stdout().flush()?;
                let mut line = String::new();
                std::io::stdin().lock().read_line(&mut line)?;
                if !line.trim().eq_ignore_ascii_case("y") {
                    bail!("cancelled; nothing was changed");
                }
            }
            let s = x.run(&|done, total| {
                if total > 0 {
                    eprint!("\r  {:>5.1}%  {} of {}", done as f64 * 100.0 / total as f64, human(done), human(total));
                }
            })?;
            eprintln!();
            println!("Done: {} files, {}.", s.files, human(s.bytes));
            if s.links > 0 {
                println!("{} links made.", s.links);
            }
            if s.links_as_files > 0 {
                println!(
                    "{} symbolic links were written as small files holding the target, because Windows refused to \
                     create links (turn on Developer Mode to allow them).",
                    s.links_as_files
                );
            }
            if s.sparse_saved > 0 {
                println!("{} of zeros left unallocated on disk (the files read back identical).", human(s.sparse_saved));
            }
        }
        Command::Restore { archive, output, pw } => {
            let x = open(&archive, Options { output, password: pw.get(), ..Options::default() })?;
            let left = x.restore()?;
            println!("{} is a normal archive again, holding the {left} entries not yet extracted.", archive.display());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            if e.downcast_ref::<NoSpace>().is_some() { ExitCode::from(3) } else { ExitCode::from(1) }
        }
    }
}
