//! How MoltZip looks: colours, type, and the zipper from its icon.

use eframe::egui::{
    self, Align2, Button, Color32, CornerRadius, FontFamily, FontId, Mesh, Painter, Pos2, Rect, RichText, Sense, Stroke,
    Theme, Ui, Vec2, pos2, vec2,
};
use std::sync::Arc;

/// Height of the coloured band.
pub const BAND: f32 = 224.0;
/// Height of the main button and those beside it.
pub const TALL: f32 = 42.0;
/// Quieter text on the band.
pub const ON_BAND: Color32 = Color32::from_rgb(0xE2, 0xF3, 0xF7);

// The band runs between the icon's two colours, a little deeper so that white
// text stays readable.
const TEAL: Color32 = Color32::from_rgb(0x0B, 0x78, 0x7C);
const BLUE: Color32 = Color32::from_rgb(0x1E, 0x4F, 0xC4);
const INSIDE: Color32 = Color32::from_rgb(0x0A, 0x24, 0x52);

const fn rgb(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

fn accent(dark: bool) -> Color32 {
    if dark { rgb(0x2A6FDB) } else { rgb(0x1E5BCB) }
}

pub fn body(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

pub fn weak(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).color(ui.visuals().weak_text_color())
}

pub fn install(ctx: &egui::Context) {
    // The system's own typeface, read from where it is installed; egui's
    // where that is missing.
    let mut fonts = egui::FontDefinitions::default();
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    let (regular, semibold) = if cfg!(target_os = "macos") {
        // One file holds every weight.
        let file = std::path::PathBuf::from("/System/Library/Fonts/SFNS.ttf");
        (file.clone(), file)
    } else {
        let dir = std::path::PathBuf::from(std::env::var_os("WINDIR").unwrap_or_default()).join("Fonts");
        (dir.join("segoeui.ttf"), dir.join("seguisb.ttf"))
    };
    for (family, name, file, weight) in [
        (FontFamily::Proportional, "ui", regular, 400.0),
        (FontFamily::Name("bold".into()), "ui-bold", semibold, 600.0),
    ] {
        let mut order = fallback.clone();
        if let Ok(b) = std::fs::read(file) {
            let mut data = egui::FontData::from_owned(b);
            if cfg!(target_os = "macos") {
                data.tweak.coords = eframe::epaint::text::VariationCoords::new([(b"wght", weight)]);
            }
            fonts.font_data.insert(name.into(), Arc::new(data));
            order.insert(0, name.into());
        }
        fonts.families.insert(family, order);
    }
    ctx.set_fonts(fonts);

    // Debug builds only: look at one theme whatever the system uses.
    if cfg!(debug_assertions)
        && let Ok(t) = std::env::var("MOLTZIP_GUI_THEME")
    {
        ctx.set_theme(if t == "dark" { Theme::Dark } else { Theme::Light });
    }

    for theme in [Theme::Light, Theme::Dark] {
        let dark = theme == Theme::Dark;
        let mut v = theme.default_visuals();
        let (panel, field, text, quiet, line, hover) = if dark {
            (rgb(0x0F1B28), rgb(0x0A131D), rgb(0xE7EFF6), rgb(0xA3B5C6), rgb(0x31465B), rgb(0x22364A))
        } else {
            (rgb(0xF5F8FB), rgb(0xFFFFFF), rgb(0x11243A), rgb(0x4B5F75), rgb(0xBCCAD7), rgb(0xDFE8F0))
        };
        let rest = if dark { rgb(0x1A2B3C) } else { rgb(0xE9EFF5) };
        v.panel_fill = panel;
        v.window_fill = panel;
        v.extreme_bg_color = field;
        v.text_edit_bg_color = Some(field);
        v.weak_text_color = Some(quiet);
        v.error_fg_color = if dark { rgb(0xFF9C90) } else { rgb(0xB3261E) };
        v.selection.bg_fill = if dark { rgb(0x2A5FB0) } else { rgb(0xB9D3FA) };
        v.selection.stroke = Stroke::new(1.5, if dark { rgb(0x8FBBFF) } else { accent(false) });
        let w = &mut v.widgets;
        for (state, fill, edge) in [
            (&mut w.noninteractive, panel, line),
            (&mut w.inactive, rest, line),
            (&mut w.hovered, hover, quiet),
            (&mut w.active, line, quiet),
            (&mut w.open, rest, line),
        ] {
            state.bg_fill = fill;
            state.weak_bg_fill = fill;
            state.bg_stroke = Stroke::new(1.0, edge);
            state.fg_stroke = Stroke::new(1.5, text);
            state.corner_radius = CornerRadius::same(7);
            state.expansion = 0.0;
        }
        ctx.set_visuals_of(theme, v);
    }
    ctx.all_styles_mut(|s| {
        use egui::TextStyle::{Body, Button, Heading, Small};
        s.text_styles.insert(Body, body(14.5));
        s.text_styles.insert(Button, body(14.5));
        s.text_styles.insert(Small, body(13.0));
        s.text_styles.insert(Heading, bold(16.0));
        s.spacing.item_spacing = vec2(10.0, 6.0);
        s.spacing.button_padding = vec2(14.0, 7.0);
        s.spacing.interact_size.y = 28.0;
        s.spacing.icon_width = 18.0;
    });
}

pub fn primary(ui: &Ui, label: &str) -> Button<'static> {
    let text = RichText::new(label).font(bold(15.0)).color(Color32::WHITE);
    Button::new(text).fill(accent(ui.visuals().dark_mode)).stroke(Stroke::NONE).min_size(vec2(0.0, TALL))
}

pub fn secondary(label: &str) -> Button<'static> {
    Button::new(label.to_string()).min_size(vec2(0.0, 32.0))
}

/// The white button on the band.
pub fn on_band(ui: &mut Ui, rect: Rect, label: &str) -> egui::Response {
    let r = ui.allocate_rect(rect, Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    let fill = if r.is_pointer_button_down_on() {
        rgb(0xC9DDF2)
    } else if r.hovered() {
        rgb(0xE3EFFA)
    } else {
        Color32::WHITE
    };
    ui.painter().rect_filled(rect, 7.0, fill);
    if r.has_focus() {
        ui.painter().rect_stroke(rect.expand(3.0), 10.0, Stroke::new(2.0, Color32::WHITE), egui::StrokeKind::Middle);
    }
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, label, bold(14.5), rgb(0x123F9C));
    r
}

/// One line of text, cut with "…" at `width`. Returns the width used.
pub fn line(ui: &Ui, at: Pos2, width: f32, text: &str, font: FontId, color: Color32) -> f32 {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(0.0));
    let galley = ui.painter().layout_job(job);
    let used = galley.size().x;
    ui.painter().galley(at, galley, color);
    used
}

/// A labelled amount, drawn to the same scale as the others.
pub fn bar(ui: &mut Ui, label: &str, value: u64, scale: u64, text: String, strong: bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::hover());
    let color = ui.visuals().text_color();
    let font = if strong { bold(14.5) } else { body(14.5) };
    let p = ui.painter();
    p.text(rect.left_center(), Align2::LEFT_CENTER, label, font.clone(), color);
    p.text(rect.right_center(), Align2::RIGHT_CENTER, text, font, color);
    let track = Rect::from_min_max(pos2(rect.left() + 138.0, rect.center().y - 8.0), pos2(rect.right() - 128.0, rect.center().y + 8.0));
    p.rect_filled(track, 4.0, ui.visuals().widgets.inactive.bg_fill);
    let share = if scale == 0 { 0.0 } else { value as f32 / scale as f32 };
    let fill = Rect::from_min_size(track.min, vec2((track.width() * share).max(4.0), track.height()));
    let quiet = if ui.visuals().dark_mode { rgb(0x6B8299) } else { rgb(0x8CA0B3) };
    p.rect_filled(fill, 4.0, if strong { accent(ui.visuals().dark_mode) } else { quiet });
}

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

pub fn band(p: &Painter, rect: Rect) {
    let mut m = Mesh::default();
    for (at, t) in
        [(rect.left_top(), 0.0), (rect.right_top(), 0.8), (rect.right_bottom(), 1.0), (rect.left_bottom(), 0.2)]
    {
        m.colored_vertex(at, mix(TEAL, BLUE, t));
    }
    m.add_triangle(0, 1, 2);
    m.add_triangle(0, 2, 3);
    p.add(m);
}

/// The zipper, open up to `open` (0 to 1) from the left, with the files
/// showing inside. `time` moves them out while an extraction runs.
pub fn zipper(p: &Painter, rect: Rect, open: f32, time: Option<f32>) {
    const TOOTH: Vec2 = vec2(8.0, 9.0);
    const PITCH: f32 = 8.0;
    const GAP: f32 = 27.0;
    let p = &p.with_clip_rect(rect);
    let y = rect.top() + 122.0;
    let slider = egui::lerp(rect.left() + 28.0..=rect.right() - 28.0, open.clamp(0.0, 1.0));
    // Half the opening at `x`: shut at the slider, easing out to its left.
    let gap = |x: f32| {
        let t = ((slider - x) / 130.0).clamp(0.0, 1.0);
        GAP * t * t * (3.0 - 2.0 * t)
    };

    let mut inside = Mesh::default();
    let steps = 64;
    for i in 0..=steps {
        let x = egui::lerp(rect.left()..=slider, i as f32 / steps as f32);
        inside.colored_vertex(pos2(x, y - gap(x)), INSIDE);
        inside.colored_vertex(pos2(x, y + gap(x)), INSIDE);
        if i > 0 {
            let n = i as u32 * 2;
            inside.add_triangle(n - 2, n - 1, n);
            inside.add_triangle(n - 1, n, n + 1);
        }
    }
    p.add(inside);

    // The icon's files: squares, larger towards the open end.
    let shift = time.map_or(0.0, |t| (t * 46.0) % 34.0);
    let mut x = slider - 62.0 - shift;
    while x > rect.left() - 34.0 {
        let room = gap(x);
        let size = room * 0.62;
        let row = ((x + shift - slider) / 34.0).round() as i32;
        let dy = [-0.32f32, 0.3, -0.05, 0.36, -0.28][row.rem_euclid(5) as usize] * room;
        let alpha = [235u8, 150, 200, 120, 175][(row + 2).rem_euclid(5) as usize];
        let square = Rect::from_center_size(pos2(x, y + dy), Vec2::splat(size));
        p.rect_filled(square, size * 0.2, Color32::from_white_alpha(alpha));
        x -= 34.0;
    }

    let mut i = 0;
    let mut x = rect.left();
    while x < rect.right() {
        let up = i % 2 == 0;
        let g = gap(x + TOOTH.x / 2.0);
        let top = if up { y - g - TOOTH.y } else { y + g };
        p.rect_filled(Rect::from_min_size(pos2(x, top), TOOTH), 1.5, Color32::WHITE);
        x += PITCH;
        i += 1;
    }

    let pull = Rect::from_center_size(pos2(slider, y), vec2(46.0, 34.0));
    p.rect_filled(pull, 11.0, BLUE);
    p.rect_filled(pull.shrink(3.0), 8.5, Color32::WHITE);
    p.rect_filled(Rect::from_center_size(pos2(slider + 6.0, y), vec2(14.0, 10.0)), 3.0, BLUE);
}
