//! The crop editor for an account picture: a square preview over a dimmed window, with a zoom
//! slider and -/+ buttons, dragging in the preview to pan, and Save / Cancel. Owned by `Shell`
//! while it is open; it takes all pointer and key events until it is answered (`Step`).
use super::super::kit::{self, Ix, Role};
use super::super::tokens as tk;
use crate::avatars::{CropSource, CROP_ZOOM_MAX, CROP_ZOOM_MIN};
use crate::ui_types::Raster;
use mdshared_ui::gfx::{Face, Painter, Rect};
use mdshared_ui::host::{Button, Event, KeyPress};
use mdshared_ui::keys::KeyName;
use mdshared_ui::theme::Palette;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Btn { Cancel, Save, Minus, Plus }

/// What the editor asks the shell to do after an event.
pub enum Step { None, Redraw, Cancel, Save(Result<Vec<u8>, String>) }

pub struct AvatarCrop {
    /// The account picture key the result is saved under.
    pub key: String,
    /// The account name, for the heading.
    pub account: String,
    src: CropSource,
    zoom: f32,
    cx: f32,
    cy: f32,
    preview: Raster,
    pointer: (f32, f32),
    drag: Option<(f32, f32, f32, f32)>,
    slider_drag: bool,
    down: Option<Btn>,
    focus: Btn,
}

struct Layout {
    card: Rect,
    preview: Rect,
    minus: Rect,
    plus: Rect,
    track: Rect,
    cancel: Rect,
    save: Rect,
}

fn layout(win: Rect) -> Layout {
    let cw = 380.0_f32.min(win.w - 32.0).max(260.0);
    let ch = 520.0_f32.min(win.h - 32.0).max(340.0);
    let card = Rect::new(win.cx() - cw / 2.0, win.cy() - ch / 2.0, cw, ch);
    let pad = 24.0;
    let pv = (cw - 2.0 * pad).min(ch - 196.0).max(110.0);
    let preview = Rect::new(card.cx() - pv / 2.0, card.y + 76.0, pv, pv);
    let zy = preview.bottom() + 18.0;
    let bh = 28.0;
    let minus = Rect::new(card.x + pad, zy, bh, bh);
    let plus = Rect::new(card.right() - pad - bh, zy, bh, bh);
    let track = Rect::new(minus.right() + 12.0, zy + bh / 2.0 - 2.0, (plus.x - 12.0 - (minus.right() + 12.0)).max(40.0), 4.0);
    let bw = 88.0;
    let by = card.bottom() - 52.0;
    let cancel = Rect::new(card.right() - pad - 2.0 * bw - 8.0, by, bw, 32.0);
    let save = Rect::new(card.right() - pad - bw, by, bw, 32.0);
    Layout { card, preview, minus, plus, track, cancel, save }
}

impl AvatarCrop {
    /// Decode `bytes` into the editor at zoom 1, centred on the picture.
    pub fn open(key: String, account: String, bytes: &[u8]) -> Result<AvatarCrop, String> {
        let src = CropSource::decode(bytes)?;
        let (cx, cy) = (src.width() / 2.0, src.height() / 2.0);
        let preview = src.render(CROP_ZOOM_MIN, cx, cy, 320);
        Ok(AvatarCrop {
            key, account, src, zoom: CROP_ZOOM_MIN, cx, cy, preview,
            pointer: (-1.0, -1.0), drag: None, slider_drag: false, down: None, focus: Btn::Save,
        })
    }

    fn refresh(&mut self) {
        let (cx, cy) = self.src.clamp_center(self.zoom, self.cx, self.cy);
        self.cx = cx;
        self.cy = cy;
        self.preview = self.src.render(self.zoom, cx, cy, 320);
    }

    fn set_zoom(&mut self, z: f32) {
        let z = if z.is_finite() { z.clamp(CROP_ZOOM_MIN, CROP_ZOOM_MAX) } else { self.zoom };
        if z != self.zoom {
            self.zoom = z;
            self.refresh();
        }
    }

    fn zoom_fraction(&self) -> f32 {
        (self.zoom - CROP_ZOOM_MIN) / (CROP_ZOOM_MAX - CROP_ZOOM_MIN)
    }

    fn set_from_track(&mut self, x: f32, l: &Layout) {
        let f = ((x - l.track.x) / l.track.w.max(1.0)).clamp(0.0, 1.0);
        self.set_zoom(CROP_ZOOM_MIN + f * (CROP_ZOOM_MAX - CROP_ZOOM_MIN));
    }

    fn hit(btn: Btn, x: f32, y: f32, l: &Layout) -> bool {
        let r = match btn { Btn::Cancel => l.cancel, Btn::Save => l.save, Btn::Minus => l.minus, Btn::Plus => l.plus };
        r.contains(x, y)
    }

    fn over_button(&self, btn: Btn, l: &Layout) -> bool {
        Self::hit(btn, self.pointer.0, self.pointer.1, l)
    }

    fn on_track(&self, l: &Layout) -> bool {
        let (x, y) = self.pointer;
        x >= l.track.x - 10.0 && x <= l.track.right() + 10.0 && y >= l.track.y - 16.0 && y <= l.track.bottom() + 16.0
    }

    fn save(&self) -> Step { Step::Save(self.src.png(self.zoom, self.cx, self.cy)) }

    fn on_key(&mut self, k: &KeyPress) -> Step {
        let name = k.name.clone();
        let arrows = matches!(name, Some(KeyName::Left | KeyName::Right | KeyName::Up | KeyName::Down));
        let plus = matches!(name, Some(KeyName::Char('+') | KeyName::Char('=')));
        let minus = matches!(name, Some(KeyName::Char('-')));
        if k.repeat && !(arrows || plus || minus) { return Step::None; }
        match name {
            Some(KeyName::Escape) => return Step::Cancel,
            Some(KeyName::Enter) | Some(KeyName::Space) if !k.repeat => {
                return match self.focus { Btn::Cancel => Step::Cancel, _ => self.save() };
            }
            Some(KeyName::Tab) => {
                self.focus = if self.focus == Btn::Save { Btn::Cancel } else { Btn::Save };
                return Step::Redraw;
            }
            _ if plus => { self.set_zoom(self.zoom * 1.15); return Step::Redraw; }
            _ if minus => { self.set_zoom(self.zoom / 1.15); return Step::Redraw; }
            _ if arrows => {
                let step = self.src.side(self.zoom) * 0.08;
                let (dx, dy) = match name {
                    Some(KeyName::Left) => (step, 0.0),
                    Some(KeyName::Right) => (-step, 0.0),
                    Some(KeyName::Up) => (0.0, step),
                    _ => (0.0, -step),
                };
                self.cx += dx;
                self.cy += dy;
                self.refresh();
                return Step::Redraw;
            }
            _ => {}
        }
        Step::None
    }

    pub fn event(&mut self, ev: &Event, win: Rect) -> Step {
        let l = layout(win);
        match ev {
            Event::PointerMove { x, y } => {
                self.pointer = (*x, *y);
                if let Some((sx, sy, scx, scy)) = self.drag {
                    let side = self.src.side(self.zoom);
                    let scale = side / l.preview.w.max(1.0);
                    self.cx = scx - (*x - sx) * scale;
                    self.cy = scy - (*y - sy) * scale;
                    self.refresh();
                    return Step::Redraw;
                }
                if self.slider_drag {
                    self.set_from_track(*x, &l);
                    return Step::Redraw;
                }
                Step::Redraw
            }
            Event::Press { x, y, button: Button::Left, .. } => {
                self.pointer = (*x, *y);
                self.drag = None;
                self.slider_drag = false;
                if Self::hit(Btn::Save, *x, *y, &l) { self.down = Some(Btn::Save); return Step::Redraw; }
                if Self::hit(Btn::Cancel, *x, *y, &l) { self.down = Some(Btn::Cancel); return Step::Redraw; }
                if Self::hit(Btn::Minus, *x, *y, &l) { self.set_zoom(self.zoom / 1.25); return Step::Redraw; }
                if Self::hit(Btn::Plus, *x, *y, &l) { self.set_zoom(self.zoom * 1.25); return Step::Redraw; }
                if self.on_track(&l) {
                    self.slider_drag = true;
                    self.set_from_track(*x, &l);
                    return Step::Redraw;
                }
                if l.preview.contains(*x, *y) {
                    self.drag = Some((*x, *y, self.cx, self.cy));
                    return Step::Redraw;
                }
                Step::Redraw
            }
            Event::Release { x, y, button: Button::Left } => {
                self.pointer = (*x, *y);
                self.drag = None;
                self.slider_drag = false;
                let down = self.down.take();
                if let Some(btn) = down {
                    let ok = Self::hit(btn, *x, *y, &l);
                    if ok && btn == Btn::Cancel { return Step::Cancel; }
                    if ok && btn == Btn::Save { return self.save(); }
                }
                Step::Redraw
            }
            Event::Wheel { dy, .. } => {
                if l.preview.contains(self.pointer.0, self.pointer.1) {
                    let factor = (1.0 + dy * 0.01).clamp(0.75, 1.3);
                    self.set_zoom(self.zoom * factor);
                    return Step::Redraw;
                }
                Step::None
            }
            Event::Key(k) => self.on_key(k),
            _ => Step::None,
        }
    }

    pub fn draw(&self, p: &mut Painter, pal: &Palette, win: Rect) {
        let l = layout(win);
        p.fill_a(win, tk::SCRIM, tk::scrim_alpha(pal.dark));
        super::super::elevation::dialog_card(p, pal, l.card);
        let pad = 24.0;
        p.text(Face::Semibold, 16.0, l.card.x + pad, l.card.y + 32.0, "Crop account picture", pal.text, l.card.w - 2.0 * pad - 70.0);
        let zoom_text = format!("{:.1}\u{00d7}", self.zoom);
        let zw = p.measure(Face::Ui, 12.0, &zoom_text);
        p.text(Face::Ui, 12.0, l.card.right() - pad - zw, l.card.y + 32.0, &zoom_text, pal.muted, zw);
        let sub = if self.account.is_empty() { "Drag to move, slider or scroll to zoom".to_string() } else { format!("{} \u{b7} drag to move, scroll or slider to zoom", self.account) };
        p.text(Face::Ui, 12.0, l.card.x + pad, l.card.y + 56.0, &sub, pal.muted, l.card.w - 2.0 * pad);

        // the square preview: the rendered crop, rounded like the avatar itself
        p.rbox(l.preview.inset(-1.0), 15.0, pal.line);
        p.image(self.preview.as_raw(), self.preview.width(), self.preview.height(), l.preview, 14.0, 1.0);

        // zoom minus / track / plus
        for (btn, r, text) in [(Btn::Minus, l.minus, "\u{2212}"), (Btn::Plus, l.plus, "+")] {
            let hover = self.over_button(btn, &l);
            p.rbox(r, 7.0, if hover { pal.hover } else { pal.field });
            p.outline(r, 7.0, pal.line);
            p.text_center(Face::Semibold, 16.0, r, text, pal.text);
        }
        p.rbox(l.track, 2.0, pal.line);
        let frac = self.zoom_fraction();
        let thumb_x = l.track.x + l.track.w * frac;
        if thumb_x > l.track.x { p.rbox(Rect::new(l.track.x, l.track.y, thumb_x - l.track.x, l.track.h), 2.0, pal.accent); }
        p.rbox(Rect::new(thumb_x - 7.0, l.track.cy() - 7.0, 14.0, 14.0), 7.0, pal.accent);

        // Cancel / Save
        for (btn, r, label, role) in [
            (Btn::Cancel, l.cancel, "Cancel", Role::Secondary),
            (Btn::Save, l.save, "Save", Role::Primary),
        ] {
            let hover = self.over_button(btn, &l);
            let pressed = hover && self.down == Some(btn);
            let focus = self.focus == btn;
            let ix = Ix::of(hover, pressed).focused(focus);
            kit::button(p, pal, kit::key(("avatar-crop", label)), r, None, label, role, ix);
        }
    }
}


impl super::Shell {
    /// Open the crop editor for an account picture (the file picker has already returned).
    pub(super) fn open_avatar_crop(&mut self, cx: &mut mdshared_ui::host::Cx<'_, crate::ui::Msg>, key: String, account: String, bytes: &[u8]) {
        match AvatarCrop::open(key, account, bytes) {
            Ok(crop) => {
                self.crop = Some(crop);
                self.status.clear();
            }
            Err(e) => { self.status = super::status::Status::error(e); }
        }
        cx.request_redraw_all();
    }

    pub(super) fn avatar_crop_event(&mut self, cx: &mut mdshared_ui::host::Cx<'_, crate::ui::Msg>, event: &Event) {
        if matches!(event, Event::Resize { .. } | Event::Scale(_)) { cx.request_redraw_all(); return; }
        let (w, h) = cx.size();
        let win = Rect::new(0.0, 0.0, w, h);
        let Some(crop) = self.crop.as_mut() else { return; };
        let step = crop.event(event, win);
        match step {
            Step::None => {}
            Step::Redraw => cx.request_redraw_all(),
            Step::Cancel => { self.crop = None; cx.request_redraw_all(); }
            Step::Save(result) => {
                let crop = self.crop.take().expect("crop editor open");
                let saved = result.and_then(|bytes| crate::avatars::set_account_avatar(&crop.key, &bytes));
                self.status = match saved {
                    Ok(()) => super::status::Status::success("Account picture updated."),
                    Err(e) => super::status::Status::error(e),
                };
                if let Some(page) = self.settings_page.as_mut() {
                    page.managed_pictures = super::settings_view::managed_pictures(&self.accounts);
                }
                cx.request_redraw_all();
            }
        }
    }

    pub(super) fn draw_avatar_crop(&self, p: &mut Painter, win: Rect) {
        if let Some(crop) = self.crop.as_ref() { crop.draw(p, &self.col.pal, win); }
    }
}
