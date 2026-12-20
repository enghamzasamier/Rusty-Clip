use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// System tray controller and menu event receiver for Rusty Clips.
pub struct AppTray {
    _tray: TrayIcon,
    pub popup_id: MenuId,
    pub show_id: MenuId,
    pub pause_id: MenuId,
    pub queue_id: MenuId,
    pub quit_id: MenuId,
}

impl AppTray {
    /// Build and register the Windows notification area icon and context menu.
    pub fn new() -> Result<Self, String> {
        let menu = Menu::new();
        let popup_item = MenuItem::new("Quick Picker (Win+V)", true, None);
        let show_item = MenuItem::new("Open Rusty Clips Studio", true, None);
        let pause_item = MenuItem::new("Pause / Resume Monitoring", true, None);
        let queue_item = MenuItem::new("Toggle Paste Queue (Ctrl+Shift+Q)", true, None);
        let separator = PredefinedMenuItem::separator();
        let quit_item = MenuItem::new("Quit Rusty Clips", true, None);

        let popup_id = popup_item.id().clone();
        let show_id = show_item.id().clone();
        let pause_id = pause_item.id().clone();
        let queue_id = queue_item.id().clone();
        let quit_id = quit_item.id().clone();

        menu.append(&popup_item).map_err(|e| e.to_string())?;
        menu.append(&show_item).map_err(|e| e.to_string())?;
        menu.append(&pause_item).map_err(|e| e.to_string())?;
        menu.append(&queue_item).map_err(|e| e.to_string())?;
        menu.append(&separator).map_err(|e| e.to_string())?;
        menu.append(&quit_item).map_err(|e| e.to_string())?;

        let (rgba, w, h) = build_app_icon_rgba(32);
        let icon = Icon::from_rgba(rgba, w, h).map_err(|e| format!("Icon error: {e}"))?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("Rusty Clips — Encrypted Clipboard Manager")
            .with_icon(icon)
            .build()
            .map_err(|e| format!("Tray build error: {e}"))?;

        Ok(Self {
            _tray: tray,
            popup_id,
            show_id,
            pause_id,
            queue_id,
            quit_id,
        })
    }

    /// Poll for the next tray context menu item selection without blocking.
    pub fn try_recv_event(&self) -> Option<MenuEvent> {
        MenuEvent::receiver().try_recv().ok()
    }

    /// Drain tray icon mouse events and return true on left-click release or double-click.
    pub fn poll_activate(&self) -> bool {
        let mut activated = false;
        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            match ev {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => {
                    activated = true;
                }
                _ => {}
            }
        }
        activated
    }
}

const LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");

/// Render crisp 4x-supersampled glowing clipboard icon (from `assets/logo.png` squircle, with vector fallback).
pub fn build_app_icon_rgba(size: u32) -> (Vec<u8>, u32, u32) {
    let target = size.max(1);
    if let Some(rgba) = logo_squircle_rgba(target) {
        return (rgba, target, target);
    }
    fallback_app_icon_rgba(target)
}

fn logo_squircle_rgba(size: u32) -> Option<Vec<u8>> {
    use image::imageops::FilterType;
    let dyn_img = image::load_from_memory(LOGO_PNG).ok()?;
    let rgba_img = dyn_img.to_rgba8();
    let (w, h) = rgba_img.dimensions();
    let pad_x = ((w as f32) * 0.19).round() as u32;
    let pad_y = ((h as f32) * 0.19).round() as u32;
    let cw = w.saturating_sub(pad_x * 2).max(1);
    let ch = h.saturating_sub(pad_y * 2).max(1);
    let cropped = image::imageops::crop_imm(&rgba_img, pad_x, pad_y, cw, ch).to_image();
    let mut resized = image::imageops::resize(&cropped, size, size, FilterType::Lanczos3);

    // Apply smooth anti-aliased rounded squircle alpha mask for transparent taskbar/tray edges.
    let half = size as f32 * 0.5;
    let radius = size as f32 * 0.24;
    let hx = half - 0.5;
    for y in 0..size {
        for x in 0..size {
            let px = x as f32 + 0.5 - half;
            let py = y as f32 + 0.5 - half;
            let dist = sd_rounded_rect(px, py, hx, hx, radius);
            let cov = (0.5 - dist).clamp(0.0, 1.0);
            let p = resized.get_pixel_mut(x, y);
            p[3] = ((p[3] as f32) * cov).round().clamp(0.0, 255.0) as u8;
        }
    }
    Some(resized.into_raw())
}

fn sd_rounded_rect(x: f32, y: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let qx = x.abs() - hx + r;
    let qy = y.abs() - hy + r;
    let out = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    out + qx.max(qy).min(0.0) - r
}

/// Procedural fallback icon matching the obsidian + molten orange Rusty aesthetic.
fn fallback_app_icon_rgba(size: u32) -> (Vec<u8>, u32, u32) {
    let s = size as usize;
    let ss = 4usize;
    let scale = size as f32 / 32.0;
    let half = size as f32 * 0.5;
    let mut rgba = vec![0u8; s * s * 4];

    for y in 0..s {
        for x in 0..s {
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;
            let mut acc_a = 0.0f32;

            for sy in 0..ss {
                for sx in 0..ss {
                    let px = (x as f32 + (sx as f32 + 0.5) / ss as f32 - half) / scale;
                    let py = (y as f32 + (sy as f32 + 0.5) / ss as f32 - half) / scale;

                    let d_bg = sd_rounded_rect(px, py, 14.5, 14.5, 7.2);
                    if d_bg <= 0.0 {
                        let t = ((py + 14.5) / 29.0).clamp(0.0, 1.0);
                        let dist_c = (px * px + (py - 1.0) * (py - 1.0)).sqrt();
                        let glow = (1.0 - dist_c / 16.5).clamp(0.0, 1.0).powi(2);

                        let mut r = 26.0 + (10.0 - 26.0) * t + glow * 34.0;
                        let mut g = 26.0 + (10.0 - 26.0) * t + glow * 13.0;
                        let mut b = 32.0 + (14.0 - 32.0) * t + glow * 4.0;

                        if d_bg > -1.15 {
                            r += 42.0 * (1.0 - t * 0.55);
                            g += 24.0 * (1.0 - t * 0.65);
                            b += 18.0 * (1.0 - t * 0.75);
                        }

                        // Clipboard board outline & top clip bar
                        let d_board = sd_rounded_rect(px, py - 1.2, 7.2, 8.6, 2.2);
                        let d_inner = sd_rounded_rect(px, py - 1.2, 5.2, 6.6, 1.4);
                        let d_clip = sd_rounded_rect(px, py + 7.4, 3.6, 1.5, 0.8);
                        if (d_board <= 0.0 && d_inner > 0.0) || d_clip <= 0.0 {
                            let bt = ((py + 9.0) / 18.0).clamp(0.0, 1.0);
                            r = 255.0;
                            g = 148.0 - 44.0 * bt;
                            b = 66.0 - 32.0 * bt;
                        }

                        acc_r += r;
                        acc_g += g;
                        acc_b += b;
                        acc_a += 1.0;
                    }
                }
            }

            let samples = (ss * ss) as f32;
            let idx = (y * s + x) * 4;
            if acc_a > 0.0 {
                rgba[idx] = (acc_r / acc_a).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 1] = (acc_g / acc_a).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 2] = (acc_b / acc_a).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 3] = ((acc_a / samples) * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    (rgba, size, size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_rgba_has_expected_dimensions_and_alpha() {
        for size in [16u32, 32, 64] {
            let (rgba, w, h) = build_app_icon_rgba(size);
            assert_eq!(w, size);
            assert_eq!(h, size);
            assert_eq!(rgba.len(), (size as usize) * (size as usize) * 4);
            assert!(rgba.chunks_exact(4).any(|px| px[3] > 0));
        }
    }

    #[test]
    fn fallback_icon_renders_valid_buffer() {
        let (rgba, w, h) = fallback_app_icon_rgba(32);
        assert_eq!((w, h), (32, 32));
        assert_eq!(rgba.len(), 32 * 32 * 4);
        assert!(rgba.chunks_exact(4).any(|px| px[3] == 255));
    }
}
