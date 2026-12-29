//! MoltZip desktop app. Drop an archive on the window (or on MoltZipApp.exe, or
//! use "Extract with MoltZip" in Explorer's right-click menu), check the
//! space plan, click Extract.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod look;

use eframe::egui;
use moltzip_core::{platform, Extraction, NoSpace, Options, PasswordNeeded, Stopped, default_output, human};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

fn main() -> eframe::Result<()> {
    let archive = std::env::args_os().nth(1).map(|a| first_piece(PathBuf::from(a)));
    // One window per archive, also when all pieces of a split archive were
    // selected, or the menu was clicked again before the window showed.
    let claim = archive.as_deref().and_then(platform::claim_window);
    if let Some(a) = &archive
        && claim.is_none()
    {
        platform::show_window(&window_title(a));
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("MoltZip")
            .with_inner_size([720.0, 700.0])
            .with_min_inner_size([560.0, 480.0])
            .with_drag_and_drop(true)
            .with_icon(egui::IconData {
                rgba: include_bytes!("../assets/icon64.rgba").to_vec(),
                width: 64,
                height: 64,
            }),
        ..Default::default()
    };
    eframe::run_native(
        "MoltZip",
        options,
        Box::new(move |cc| {
            look::install(&cc.egui_ctx);
            let mut app = App::default();
            if let Some(a) = archive {
                app.open(a, claim, &cc.egui_ctx);
            }
            Ok(Box::new(app))
        }),
    )
}

/// The file to open when any piece of a split archive was picked.
fn first_piece(p: PathBuf) -> PathBuf {
    moltzip_core::storage::first_piece(&p).unwrap_or(p)
}

/// Names the archive, so that another start of MoltZip finds its window.
fn window_title(archive: &Path) -> String {
    format!("{} - MoltZip", archive.file_name().unwrap_or_default().to_string_lossy())
}

/// What the plan says, copied out of the worker thread.
#[derive(Clone)]
struct Info {
    format: &'static str,
    archive_len: u64,
    entries: usize,
    remaining: u64,
    needed: u64,
    kept_needs: u64,
    own_disk_needs: Option<u64>,
    available: u64,
    reserved: u64,
    resuming: bool,
    output: PathBuf,
    fits: bool,
    /// `needed` is close, but not exact.
    estimated: bool,
}

enum Msg {
    Planned(Info),
    NeedPassword,
    Failed(String),
    Done(String),
}

enum Stage {
    Empty,
    Busy(&'static str),
    Ready(Info),
    Running(Info),
    Done(String),
    Failed(String),
    /// Waiting for a password; true when the last one was wrong.
    Locked(bool),
}

struct App {
    archive: Option<PathBuf>,
    claim: Option<platform::Claim>,
    output: Option<PathBuf>,
    keep_archive: bool,
    sparse: bool,
    keep_free_gb: f64,
    password: String,
    show_password: bool,
    stage: Stage,
    rx: Option<Receiver<Msg>>,
    done: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    started: Instant,
    started_at: u64,
    #[cfg_attr(not(windows), allow(dead_code))]
    menu_note: String,
}

impl Default for App {
    fn default() -> Self {
        Self {
            archive: None,
            claim: None,
            output: None,
            keep_archive: false,
            sparse: true,
            keep_free_gb: 2.0,
            password: String::new(),
            show_password: false,
            stage: Stage::Empty,
            rx: None,
            done: Arc::default(),
            total: Arc::default(),
            stop: Arc::default(),
            started: Instant::now(),
            started_at: 0,
            menu_note: String::new(),
        }
    }
}

fn describe(e: &anyhow::Error) -> String {
    if e.is::<NoSpace>() {
        format!("{e}\n\nFree some space on that disk, or choose an output folder on another disk.")
    } else {
        format!("{e:#}")
    }
}

impl App {
    fn options(&self) -> Options {
        Options {
            output: self.output.clone(),
            keep_free: (self.keep_free_gb * 1e9) as u64,
            keep_archive: self.keep_archive,
            sparse: self.sparse,
            password: (!self.password.is_empty()).then(|| self.password.clone()),
            stop: Some(self.stop.clone()),
        }
    }

    fn choose(&mut self, archive: PathBuf, ctx: &egui::Context) {
        let archive = first_piece(archive);
        let same = self.archive.as_ref() == Some(&archive);
        let claim = self.claim.take_if(|_| same).or_else(|| platform::claim_window(&archive));
        if claim.is_none() {
            platform::show_window(&window_title(&archive));
            return;
        }
        self.open(archive, claim, ctx);
    }

    fn open(&mut self, archive: PathBuf, claim: Option<platform::Claim>, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(window_title(&archive)));
        self.archive = Some(archive);
        self.claim = claim;
        self.output = None;
        self.password.clear();
        self.done.store(0, Ordering::Relaxed);
        self.total.store(0, Ordering::Relaxed);
        // Test hooks, debug builds only: states that need typing.
        if cfg!(debug_assertions) {
            self.password = std::env::var("MOLTZIP_GUI_PASSWORD").unwrap_or_default();
            if let Some(gb) = std::env::var("MOLTZIP_GUI_KEEP_FREE").ok().and_then(|v| v.parse().ok()) {
                self.keep_free_gb = gb;
            }
            self.output = std::env::var_os("MOLTZIP_GUI_OUTPUT").map(PathBuf::from);
        }
        self.plan(ctx);
    }

    /// Opens the archive in a worker thread and reads its space plan.
    fn plan(&mut self, ctx: &egui::Context) {
        let Some(archive) = self.archive.clone() else { return };
        let opts = self.options();
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let msg = match Extraction::open(&archive, &opts).and_then(|x| {
                Ok((x.plan()?, x.output().to_path_buf()))
            }) {
                Ok((p, output)) => Msg::Planned(Info {
                    estimated: p.estimated,
                    format: p.format,
                    archive_len: p.archive_len,
                    entries: p.entries,
                    remaining: p.remaining,
                    needed: p.needed,
                    kept_needs: p.kept_needs,
                    own_disk_needs: p.own_disk_needs,
                    available: p.available,
                    reserved: p.reserved,
                    resuming: p.resuming,
                    output,
                    fits: p.fits(),
                }),
                Err(e) if e.is::<PasswordNeeded>() => Msg::NeedPassword,
                Err(e) => Msg::Failed(describe(&e)),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.stage = Stage::Busy("Reading the archive…");
    }

    fn extract(&mut self, info: Info, ctx: &egui::Context) {
        let Some(archive) = self.archive.clone() else { return };
        let opts = self.options();
        self.stop.store(false, Ordering::Relaxed);
        let (done, total) = (self.done.clone(), self.total.clone());
        done.store(0, Ordering::Relaxed);
        total.store(0, Ordering::Relaxed);
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let repaint = ctx.clone();
            let result = Extraction::open(&archive, &opts).and_then(|x| {
                x.run(&|d, t| {
                    done.store(d, Ordering::Relaxed);
                    total.store(t, Ordering::Relaxed);
                    repaint.request_repaint();
                })
            });
            let msg = match result {
                Ok(s) => {
                    let mut text = format!("Done: {} files, {}.", s.files, human(s.bytes));
                    if s.links > 0 {
                        text += &format!("\n{} links made.", s.links);
                    }
                    if s.links_as_files > 0 {
                        text += &format!(
                            "\n{} symbolic links were saved as small files holding their target, because Windows \
                             refused to create links (Developer Mode allows them).",
                            s.links_as_files
                        );
                    }
                    if s.sparse_saved > 0 {
                        text += &format!("\n{} of zeros left unallocated on disk.", human(s.sparse_saved));
                    }
                    Msg::Done(text)
                }
                Err(e) if e.is::<Stopped>() => Msg::Failed(
                    "Stopped. Progress is saved: extract again to carry on, or use \"Turn the rest back into an \
                     archive\"."
                        .into(),
                ),
                Err(e) => Msg::Failed(describe(&e)),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.started = Instant::now();
        self.started_at = 0;
        self.stage = Stage::Running(info);
    }

    fn restore(&mut self, ctx: &egui::Context) {
        let Some(archive) = self.archive.clone() else { return };
        let opts = self.options();
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let msg = match Extraction::open(&archive, &opts).and_then(|x| x.restore()) {
                Ok(left) => Msg::Done(format!(
                    "{} is a normal archive again, holding the {left} entries not yet extracted. The files already \
                     extracted stay where they are.",
                    archive.display()
                )),
                Err(e) => Msg::Failed(describe(&e)),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.stage = Stage::Busy("Restoring…");
    }

    fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        if let Ok(msg) = rx.try_recv() {
            self.rx = None;
            if matches!(msg, Msg::Done(_)) {
                // The same name may be downloaded again and opened anew.
                self.claim = None;
            }
            self.stage = match msg {
                Msg::Planned(info) => {
                    Stage::Ready(info)
                }
                Msg::NeedPassword => Stage::Locked(false),
                Msg::Failed(e) if !self.password.is_empty() && e.contains("password") => Stage::Locked(true),
                Msg::Failed(e) => Stage::Failed(e),
                Msg::Done(text) => Stage::Done(text),
            };
        }
    }

    fn pick_archive(&mut self, ctx: &egui::Context) {
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(p) = rfd::FileDialog::new()
            .set_title("Choose an archive")
            .add_filter(
                "Archives",
                &["zip", "7z", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "tzst", "rar", "001"],
            )
            .add_filter("All files", &["*"])
            .pick_file()
        {
            self.choose(p, ctx);
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        let _ = ctx;
    }

    fn pick_output(&mut self, ctx: &egui::Context) {
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(p) = rfd::FileDialog::new().set_title("Extract into").pick_folder() {
            let name = self
                .archive
                .as_deref()
                .and_then(|a| Some(default_output(a).file_name()?.to_os_string()))
                .unwrap_or_else(|| "extracted".into());
            self.output = Some(p.join(name));
            self.plan(ctx);
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        let _ = ctx;
    }
}

fn time_left(secs: f64) -> String {
    match secs as u64 {
        0 => "1 s".into(),
        s @ 1..=90 => format!("{s} s"),
        s @ 91..=5400 => format!("{} min", s.div_ceil(60)),
        s => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}

impl eframe::App for App {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &root.ctx().clone();
        self.poll();
        let running = matches!(self.stage, Stage::Running(_) | Stage::Busy(_));
        let dropped = ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()));
        if let Some(p) = dropped
            && !running
        {
            self.choose(p, ctx);
        }
        // Test hook, debug builds only: press Extract by itself.
        if cfg!(debug_assertions)
            && std::env::var_os("MOLTZIP_GUI_AUTOSTART").is_some()
            && let Stage::Ready(i) = &self.stage
            && i.fits
        {
            self.extract(i.clone(), ctx);
        }

        self.band(root, ctx);
        let margin = egui::Margin { left: 28, right: 28, top: 22, bottom: 20 };
        let frame = egui::Frame::new().fill(root.visuals().panel_fill).inner_margin(margin);
        egui::CentralPanel::default().frame(frame).show(root, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match &self.stage {
                Stage::Empty => self.shell_menu(ui),
                Stage::Busy(what) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(*what);
                    });
                }
                Stage::Ready(i) => {
                    let i = i.clone();
                    self.ready(ui, ctx, i);
                }
                Stage::Running(i) => {
                    ui.label(format!("Extracting to {}", i.output.display()));
                    ui.add_space(6.0);
                    ui.label(look::weak(
                        ui,
                        if self.keep_archive {
                            "The archive is not changed."
                        } else {
                            "Each file is checked on the disk before its part of the archive is removed. Stopping is \
                             safe: open the archive again to carry on."
                        },
                    ));
                    ui.add_space(16.0);
                    let stopping = self.stop.load(Ordering::Relaxed);
                    let label = if stopping { "Stopping…" } else { "Stop" };
                    if ui.add_enabled(!stopping, look::secondary(label)).clicked() {
                        self.stop.store(true, Ordering::Relaxed);
                    }
                }
                Stage::Done(text) => {
                    let text = text.clone();
                    self.done(ui, ctx, &text);
                }
                Stage::Locked(wrong) => {
                    let wrong = *wrong;
                    self.locked(ui, ctx, wrong);
                }
                Stage::Failed(e) => {
                    let e = e.clone();
                    ui.label(egui::RichText::new(e).color(ui.visuals().error_fg_color));
                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        if ui.add(look::primary(ui, "Try again")).clicked() {
                            self.plan(ctx);
                        }
                        if ui.add(look::secondary("Choose another archive…").min_size(egui::vec2(0.0, look::TALL))).clicked() {
                            self.pick_archive(ctx);
                        }
                    });
                    ui.add_space(14.0);
                    self.more(ui, ctx);
                }
            });
        });
    }
}

impl App {
    /// The coloured band: what is open, and the zipper that shows how far it is.
    fn band(&mut self, root: &mut egui::Ui, ctx: &egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let (d, t) = (self.done.load(Ordering::Relaxed), self.total.load(Ordering::Relaxed));
        let frac = if t == 0 { 0.0 } else { (d as f32 / t as f32).min(1.0) };
        let (title, sub, status, target) = match (&self.stage, &self.archive) {
            (Stage::Empty, _) | (_, None) => (
                if hovering { "Let go to open it" } else { "Drop an archive here" }.to_string(),
                "ZIP, RAR, 7z, tar, .tar.gz, .bz2, .xz, .zst, and split archives".to_string(),
                String::new(),
                if hovering { 0.3 } else { 0.0 },
            ),
            (stage, Some(a)) => {
                let name = a.file_name().unwrap_or(a.as_os_str()).to_string_lossy().into_owned();
                let folder = a.parent().map(|p| p.display().to_string()).unwrap_or_default();
                let (status, target) = match stage {
                    Stage::Ready(i) => {
                        let verb = if i.resuming { "still to extract" } else { "to extract" };
                        let kind = i.format.trim_start_matches('.').to_uppercase();
                        let status = format!(
                            "{kind}, {}. {} {verb} in {} entries",
                            human(i.archive_len),
                            human(i.remaining),
                            i.entries
                        );
                        (status, 0.1)
                    }
                    Stage::Running(_) => {
                        if self.started_at == 0 && d > 0 {
                            self.started_at = d;
                            self.started = Instant::now();
                        }
                        let secs = self.started.elapsed().as_secs_f64();
                        let rate = if secs > 0.5 { d.saturating_sub(self.started_at) as f64 / secs } else { 0.0 };
                        let mut status = format!("{} of {}", human(d), human(t));
                        if rate > 0.0 {
                            let left = time_left(t.saturating_sub(d) as f64 / rate);
                            status += &format!(", {}/s, about {left} left", human(rate as u64));
                        }
                        (status, 0.1 + 0.9 * frac)
                    }
                    Stage::Done(_) => ("All files are out".into(), 1.0),
                    Stage::Locked(_) => ("Locked with a password".into(), 0.0),
                    Stage::Failed(_) if t == 0 => ("Nothing was extracted".into(), 0.0),
                    Stage::Failed(_) => ("Stopped part of the way".into(), 0.1 + 0.9 * frac),
                    _ => (String::new(), 0.04),
                };
                (name, folder, status, target)
            }
        };
        let running = matches!(self.stage, Stage::Running(_));
        let empty = matches!(self.stage, Stage::Empty);
        let can_choose = matches!(self.stage, Stage::Empty | Stage::Ready(_) | Stage::Locked(_));
        let open = ctx.animate_value_with_time(egui::Id::new("zipper"), target, 0.3);
        let mut pick = false;
        egui::Panel::top("band").exact_size(look::BAND).frame(egui::Frame::NONE).show(root, |ui| {
            let rect = ui.max_rect();
            look::band(ui.painter(), rect);
            look::zipper(ui.painter(), rect, open, running.then(|| ctx.input(|i| i.time) as f32));
            let left = rect.left() + 28.0;
            let button = egui::vec2(if empty { 160.0 } else { 104.0 }, if empty { 40.0 } else { 32.0 });
            let at = if empty {
                egui::pos2(left, rect.bottom() - 24.0 - button.y)
            } else {
                egui::pos2(rect.right() - 28.0 - button.x, rect.top() + 24.0)
            };
            let width = if empty || !can_choose { rect.right() - 28.0 - left } else { at.x - 16.0 - left };
            look::line(ui, egui::pos2(left, rect.top() + 20.0), width, &title, look::bold(25.0), egui::Color32::WHITE);
            look::line(ui, egui::pos2(left, rect.top() + 55.0), width, &sub, look::body(14.0), look::ON_BAND);
            if running {
                let size = look::line(
                    ui,
                    egui::pos2(left, rect.bottom() - 54.0),
                    90.0,
                    &format!("{:.0}%", (frac * 100.0).floor()),
                    look::bold(27.0),
                    egui::Color32::WHITE,
                );
                let x = left + size.max(58.0) + 14.0;
                look::line(ui, egui::pos2(x, rect.bottom() - 43.0), rect.right() - 28.0 - x, &status, look::body(14.5), look::ON_BAND);
            } else if !empty {
                let w = rect.right() - 28.0 - left;
                look::line(ui, egui::pos2(left, rect.bottom() - 44.0), w, &status, look::body(15.0), egui::Color32::WHITE);
            }
            if can_choose {
                let label = if empty { "Choose archive…" } else { "Change…" };
                pick = look::on_band(ui, egui::Rect::from_min_size(at, button), label).clicked();
            }
        });
        if running {
            ctx.request_repaint_after(std::time::Duration::from_millis(33));
        }
        if pick {
            self.pick_archive(ctx);
        }
    }

    fn ready(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, i: Info) {
        ui.label(egui::RichText::new("Free space needed").font(look::bold(16.0)));
        ui.add_space(6.0);
        let about = if i.estimated { "about " } else { "" };
        let scale = i.kept_needs.max(i.needed);
        if !self.keep_archive {
            look::bar(ui, "Normal extraction", i.kept_needs, scale, human(i.kept_needs), false);
        }
        look::bar(ui, "MoltZip", i.needed, scale, format!("{about}{}", human(i.needed)), true);
        ui.add_space(4.0);
        let room = format!("{} is free, and {} of it is always left alone.", human(i.available), human(i.reserved));
        ui.label(look::weak(ui, room));
        if !self.keep_archive && !i.resuming {
            let size = human(i.archive_len);
            let after = match i.own_disk_needs {
                Some(n) if n < i.needed => format!(
                    "The archive is on another drive, so removing it frees {size} there, not here. Extracted on the \
                     archive's own drive, it would need only about {}.",
                    human(n)
                ),
                Some(_) => format!("The archive is on another drive; its {size} is free again there at the end."),
                None => format!("The archive's own {size} is free again at the end."),
            };
            ui.label(look::weak(ui, after));
        }
        if !i.fits {
            let short = (i.needed + i.reserved).saturating_sub(i.available);
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(format!(
                    "{} short. Free some space, choose an output folder on another disk, or lower the space left \
                     alone under More options.",
                    human(short)
                ))
                .color(ui.visuals().error_fg_color),
            );
        }

        ui.add_space(18.0);
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(look::secondary("Change…")).clicked() {
                    self.pick_output(ctx);
                }
                if self.output.is_some() && ui.add(look::secondary("Default")).clicked() {
                    self.output = None;
                    self.plan(ctx);
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new("Extract to").font(look::bold(14.5)));
                    ui.add(egui::Label::new(i.output.display().to_string()).truncate());
                });
            });
        });

        if !i.resuming {
            ui.add_space(12.0);
            let before = self.keep_archive;
            ui.radio_value(&mut self.keep_archive, false, "Remove the archive as the files come out");
            ui.radio_value(&mut self.keep_archive, true, "Keep the archive");
            if self.keep_archive != before {
                self.plan(ctx);
            }
        }

        ui.add_space(18.0);
        ui.horizontal(|ui| {
            let label = if i.resuming {
                "Carry on extracting"
            } else if self.keep_archive {
                "Extract"
            } else {
                "Extract and remove archive"
            };
            if ui.add_enabled(i.fits, look::primary(ui, label)).clicked() {
                self.extract(i.clone(), ctx);
            }
            if i.resuming && ui.add(look::secondary("Turn the rest back into an archive").min_size(egui::vec2(0.0, look::TALL))).clicked() {
                self.restore(ctx);
            }
        });
        ui.add_space(14.0);
        self.more(ui, ctx);
    }

    fn locked(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, wrong: bool) {
        ui.label(egui::RichText::new("Password").font(look::bold(16.0)));
        ui.add_space(6.0);
        let mut go = false;
        ui.horizontal(|ui| {
            let edit = egui::TextEdit::singleline(&mut self.password)
                .password(!self.show_password)
                .margin(egui::Margin::symmetric(12, 10))
                .desired_width(300.0);
            let r = ui.add(edit);
            // Ready to type at once, and again after a wrong try.
            if ui.memory(|m| m.focused().is_none()) && !r.lost_focus() {
                r.request_focus();
            }
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let ready = !self.password.is_empty();
            go = (ui.add_enabled(ready, look::primary(ui, "Unlock")).clicked() || enter) && ready;
        });
        ui.add_space(4.0);
        ui.checkbox(&mut self.show_password, "Show password");
        if wrong {
            ui.add_space(8.0);
            let text = "That password doesn't open this archive. Check capital letters and spaces, then try again.";
            ui.label(egui::RichText::new(text).color(ui.visuals().error_fg_color));
        }
        if go {
            self.plan(ctx);
        }
    }

    fn done(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, text: &str) {
        let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
        ui.label(egui::RichText::new(first).font(look::bold(16.0)));
        if !rest.is_empty() {
            ui.add_space(4.0);
            ui.label(look::weak(ui, rest));
        }
        let archive = self.archive.clone().unwrap_or_default();
        let out = self.output.clone().unwrap_or_else(|| default_output(&archive));
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            if out.is_dir() && ui.add(look::primary(ui, "Open folder")).clicked() {
                open_folder(&out);
            }
            if ui.add(look::secondary("Extract another…").min_size(egui::vec2(0.0, look::TALL))).clicked() {
                self.pick_archive(ctx);
            }
        });
    }

    fn more(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.collapsing("More options", |ui| {
            ui.checkbox(&mut self.sparse, "Store long runs of zeros without using disk space (files stay identical)");
            ui.horizontal(|ui| {
                ui.label("Always leave free:");
                let drag = egui::DragValue::new(&mut self.keep_free_gb).range(0.0..=1000.0).speed(0.1).suffix(" GB");
                let r = ui.add(drag);
                if r.drag_stopped() || r.lost_focus() {
                    self.plan(ctx);
                }
            });
            ui.add_space(8.0);
            self.shell_menu(ui);
        });
    }

    /// The buttons for Explorer's right-click menu.
    fn shell_menu(&mut self, ui: &mut egui::Ui) {
        #[cfg(windows)]
        {
            ui.label(egui::RichText::new("Right-click menu").font(look::bold(14.5)));
            ui.label(look::weak(ui, "Open archives from Explorer with \"Extract with MoltZip\"."));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.add(look::secondary("Add to Explorer")).clicked() {
                    self.menu_note = context_menu(true);
                }
                if ui.add(look::secondary("Remove")).clicked() {
                    self.menu_note = context_menu(false);
                }
            });
            if !self.menu_note.is_empty() {
                ui.add_space(4.0);
                ui.label(look::weak(ui, &self.menu_note));
            }
        }
        #[cfg(not(windows))]
        let _ = ui;
    }
}

fn open_folder(p: &Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(p).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(p).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(p).spawn();
}

/// Adds or removes "Extract with MoltZip" in Explorer's right-click menu,
/// for the current user only (HKCU), pointing at this program.
#[cfg(windows)]
fn context_menu(add: bool) -> String {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;
    let exe = match std::env::current_exe() {
        Ok(e) => e.display().to_string(),
        Err(e) => return format!("Cannot find this program: {e}"),
    };
    let reg = |args: &[&str]| {
        std::process::Command::new("reg").args(args).creation_flags(NO_WINDOW).output().is_ok_and(|o| o.status.success())
    };
    let mut ok = true;
    for ext in [".zip", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".tzst", ".rar", ".001"] {
        let key = format!(r"HKCU\Software\Classes\SystemFileAssociations\{ext}\shell\MoltZip");
        if add {
            let cmd = format!("\"{exe}\" \"%1\"");
            let icon = format!("\"{exe}\"");
            ok &= reg(&["add", &key, "/ve", "/d", "Extract with MoltZip", "/f"]);
            ok &= reg(&["add", &key, "/v", "Icon", "/d", &icon, "/f"]);
            ok &= reg(&["add", &format!(r"{key}\command"), "/ve", "/d", &cmd, "/f"]);
        } else {
            reg(&["delete", &key, "/f"]);
        }
    }
    match (add, ok) {
        (true, true) => "Added. Right-click an archive (on Windows 11: \"Show more options\") and choose \"Extract with \
                         MoltZip\". If you move MoltZipApp.exe, add it again."
            .into(),
        (true, false) => "Could not add every entry; try again.".into(),
        (false, _) => "Removed.".into(),
    }
}
