#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod hotkey;
mod link_preview;
mod server;
mod tray;
mod vault;
mod win32_clip;

use crate::config::{AnchorMode, AppConfig};
use crate::server::{SharedApp, WinAction};
use crate::tray::{AppTray, build_app_icon_rgba};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tao::dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
use tao::window::{Icon as WinIcon, Window, WindowBuilder};
use wry::{WebView, WebViewBuilder};

const STUDIO_W: f64 = 980.0;
const STUDIO_H: f64 = 608.0;
const STUDIO_MIN_W: f64 = 820.0;
const STUDIO_MIN_H: f64 = 520.0;
const POPUP_W: f64 = 740.0;
const POPUP_H: f64 = 472.0;
const TOAST_W: f64 = 332.0;
const TOAST_H: f64 = 74.0;

/// Append a timestamped diagnostic line to `%LOCALAPPDATA%\rusty-clips\app.log`.
pub fn log_line(msg: &str) {
    let dir = AppConfig::local_data_dir();
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("app.log"))
    {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

fn instance_port_file() -> PathBuf {
    AppConfig::local_data_dir().join("instance.port")
}

/// If another Rusty Clips process is already running, forward the requested activation action and return `true`.
fn try_focus_existing_instance(start_popup: bool) -> bool {
    let pf = instance_port_file();
    let Ok(raw) = fs::read_to_string(&pf) else {
        return false;
    };
    let Ok(port) = raw.trim().parse::<u16>() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(250),
    ) else {
        return false;
    };
    let body = if start_popup {
        r#"{"action":"popup_show"}"#
    } else {
        r#"{"action":"show"}"#
    };
    let req = format!(
        "POST /api/win HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(req.as_bytes());
    true
}

#[cfg(windows)]
fn work_area_for_point(x: i32, y: i32) -> Option<(i32, i32, i32, i32)> {
    use std::mem::size_of;
    use windows::Win32::Foundation::POINT;
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
    };

    let hmon = unsafe { MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST) };
    if hmon.is_invalid() {
        return None;
    }
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if unsafe { GetMonitorInfoW(hmon, &mut info) }.as_bool() {
        let rc = info.rcWork;
        Some((rc.left, rc.top, rc.right, rc.bottom))
    } else {
        None
    }
}

#[cfg(not(windows))]
fn work_area_for_point(_x: i32, _y: i32) -> Option<(i32, i32, i32, i32)> {
    None
}

fn scale_for_point(win: &Window, x: i32, y: i32) -> f64 {
    for mon in win.available_monitors() {
        let pos = mon.position();
        let sz = mon.size();
        if x >= pos.x
            && x < pos.x + sz.width as i32
            && y >= pos.y
            && y < pos.y + sz.height as i32
        {
            return mon.scale_factor();
        }
    }
    win.current_monitor()
        .or_else(|| win.primary_monitor())
        .map(|m| m.scale_factor())
        .unwrap_or(1.0)
}

fn clamp_work_area(win: &Window, hint_x: i32, hint_y: i32) -> (i32, i32, i32, i32, f64) {
    let scale = scale_for_point(win, hint_x, hint_y);
    if let Some((l, t, r, b)) = work_area_for_point(hint_x, hint_y) {
        return (l, t, r, b, scale);
    }
    if let Some(mon) = win.current_monitor().or_else(|| win.primary_monitor()) {
        let pos = mon.position();
        let sz = mon.size();
        let taskbar_pad = (48.0 * mon.scale_factor()).round() as i32;
        return (
            pos.x,
            pos.y,
            pos.x + sz.width as i32,
            pos.y + sz.height as i32 - taskbar_pad,
            mon.scale_factor(),
        );
    }
    (0, 0, 1920, 1032, 1.0)
}

#[cfg(windows)]
unsafe fn strip_caption_chrome_styles(hwnd: windows::Win32::Foundation::HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{
        GWL_STYLE, GetWindowLongW, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
        SWP_NOZORDER, SetWindowLongW, SetWindowPos, WS_CAPTION, WS_SYSMENU,
    };
    unsafe {
        let cur = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let next = cur & !(WS_CAPTION.0 | WS_SYSMENU.0);
        if next != cur {
            let _ = SetWindowLongW(hwnd, GWL_STYLE, next as i32);
            let _ = SetWindowPos(
                hwnd,
                None,
                0,
                0,
                0,
                0,
                SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
}

fn apply_window_material(hwnd_raw: isize, cfg: &AppConfig) {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows::Win32::Foundation::{BOOL, HWND};
        use windows::Win32::Graphics::Dwm::{
            DWM_SYSTEMBACKDROP_TYPE, DWM_WINDOW_CORNER_PREFERENCE, DWMSBT_MAINWINDOW, DWMSBT_NONE,
            DWMSBT_TABBEDWINDOW, DWMSBT_TRANSIENTWINDOW, DWMWA_SYSTEMBACKDROP_TYPE,
            DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
            DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
        };
        use windows::Win32::UI::Controls::MARGINS;

        if hwnd_raw == 0 {
            return;
        }
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        let is_transparent = !cfg.surface_mode.eq_ignore_ascii_case("opaque");
        let dark = BOOL(1);
        let margins = if is_transparent {
            MARGINS {
                cxLeftWidth: -1,
                cxRightWidth: -1,
                cyTopHeight: -1,
                cyBottomHeight: -1,
            }
        } else {
            MARGINS {
                cxLeftWidth: 0,
                cxRightWidth: 0,
                cyTopHeight: 0,
                cyBottomHeight: 0,
            }
        };
        unsafe {
            strip_caption_chrome_styles(hwnd);
            let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&dark as *const BOOL).cast(),
                size_of::<BOOL>() as u32,
            );
            let corner = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&corner as *const DWM_WINDOW_CORNER_PREFERENCE).cast(),
                size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
            );
            let backdrop = if !is_transparent || cfg.backdrop_material.eq_ignore_ascii_case("solid")
            {
                DWMSBT_NONE
            } else {
                match cfg.backdrop_material.as_str() {
                    "mica" => DWMSBT_MAINWINDOW,
                    "mica_alt" | "micaalt" => DWMSBT_TABBEDWINDOW,
                    _ => DWMSBT_TRANSIENTWINDOW,
                }
            };
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_SYSTEMBACKDROP_TYPE,
                (&backdrop as *const DWM_SYSTEMBACKDROP_TYPE).cast(),
                size_of::<DWM_SYSTEMBACKDROP_TYPE>() as u32,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd_raw, cfg);
    }
}

fn refresh_window_chrome_and_material(app: &SharedApp, hwnd_raw: isize) {
    if let Ok(cfg) = app.config.lock() {
        apply_window_material(hwnd_raw, &cfg);
    } else {
        #[cfg(windows)]
        if hwnd_raw != 0 {
            unsafe {
                strip_caption_chrome_styles(windows::Win32::Foundation::HWND(
                    hwnd_raw as *mut core::ffi::c_void,
                ));
            }
        }
    }
}

fn position_popup(app: &SharedApp, popup: &Window, w_logical: f64, h_logical: f64) {
    let anchor_mode = app
        .config
        .lock()
        .map(|c| c.anchor_mode)
        .unwrap_or(AnchorMode::Center);
    let anchor = app.last_anchor.lock().map(|a| *a).unwrap_or_default();

    if anchor_mode == AnchorMode::Center {
        let (wl, wt, wr, wb, scale) = clamp_work_area(popup, anchor.x, anchor.y);
        let pw = (w_logical * scale).round() as i32;
        let ph = (h_logical * scale).round() as i32;
        let x = wl + ((wr - wl - pw) / 2).max(0);
        let y = wt + ((wb - wt - ph) / 2).max(0);
        popup.set_outer_position(PhysicalPosition::new(x, y));
        return;
    }

    let has_anchor = anchor.from_caret || anchor.x != 0 || anchor.y != 0;
    if anchor_mode == AnchorMode::Cursor && has_anchor {
        let (wl, wt, wr, wb, scale) = clamp_work_area(popup, anchor.x, anchor.y);
        let pw = (w_logical * scale).round() as i32;
        let ph = (h_logical * scale).round() as i32;
        let margin = (10.0 * scale).round() as i32;
        let offset = (8.0 * scale).round() as i32;

        let mut x = anchor.x + offset;
        if x + pw > wr - margin {
            x = anchor.x - pw - offset;
        }
        let min_x = wl + margin;
        let max_x = (wr - pw - margin).max(min_x);
        x = x.clamp(min_x, max_x);

        let mut y = anchor.y + offset;
        if y + ph > wb - margin {
            y = anchor.y - ph - offset;
        }
        let min_y = wt + margin;
        let max_y = (wb - ph - margin).max(min_y);
        y = y.clamp(min_y, max_y);

        popup.set_outer_position(PhysicalPosition::new(x, y));
        return;
    }

    let (wl, wt, wr, wb, scale) = clamp_work_area(popup, 0, 0);
    let pw = (w_logical * scale).round() as i32;
    let ph = (h_logical * scale).round() as i32;
    let margin = (14.0 * scale).round() as i32;
    let x = (wr - pw - margin).max(wl + margin);
    let y = (wb - ph - margin).max(wt + margin);
    popup.set_outer_position(PhysicalPosition::new(x, y));
}

fn position_toast(
    toast: &Window,
    popup: &Window,
    popup_w_logical: f64,
    popup_h_logical: f64,
) {
    let (wl, wt, wr, wb, scale) = clamp_work_area(toast, 0, 0);
    let tw = (TOAST_W * scale).round() as i32;
    let th = (TOAST_H * scale).round() as i32;
    let margin = (14.0 * scale).round() as i32;

    let x = (wr - tw - margin).max(wl + margin);
    let mut y = (wb - th - margin).max(wt + margin);

    if popup.is_visible()
        && let Ok(ppos) = popup.outer_position()
    {
        let pw = (popup_w_logical * scale).round() as i32;
        let ph = (popup_h_logical * scale).round() as i32;
        let horiz_overlap = x < ppos.x + pw + margin && x + tw + margin > ppos.x;
        let vert_overlap = y < ppos.y + ph + margin && y + th + margin > ppos.y;
        if horiz_overlap && vert_overlap {
            y = (ppos.y - th - (10.0 * scale).round() as i32).max(wt + margin);
        }
    }

    toast.set_outer_position(PhysicalPosition::new(x, y));
}

fn show_toast(
    app: &SharedApp,
    toast: &Window,
    popup: &Window,
    popup_w_logical: f64,
    popup_h_logical: f64,
    duration_ms: u64,
    toast_hide_at: &mut Option<Instant>,
    toast_remaining: &mut Option<Duration>,
    toast_hovered: bool,
) {
    position_toast(toast, popup, popup_w_logical, popup_h_logical);
    refresh_window_chrome_and_material(app, toast.hwnd());
    toast.set_visible(true);
    toast.set_always_on_top(true);
    refresh_window_chrome_and_material(app, toast.hwnd());
    // Deliberately never call set_focus() on toast so typing & active windows stay undisturbed.
    if duration_ms > 0 {
        let dur = Duration::from_millis(duration_ms + 320);
        if toast_hovered {
            *toast_remaining = Some(dur);
            *toast_hide_at = None;
        } else {
            *toast_remaining = None;
            *toast_hide_at = Some(Instant::now() + dur);
        }
    } else {
        *toast_remaining = None;
        *toast_hide_at = None;
    }
}

fn hide_toast(
    toast: &Window,
    toast_hide_at: &mut Option<Instant>,
    toast_remaining: &mut Option<Duration>,
    toast_hovered: &mut bool,
) {
    *toast_hide_at = None;
    *toast_remaining = None;
    *toast_hovered = false;
    if toast.is_visible() {
        toast.set_visible(false);
    }
}

fn open_popup_picker(
    app: &SharedApp,
    popup: &Window,
    popup_webview: &WebView,
    popup_cur_w: f64,
    popup_cur_h: f64,
    popup_shown_at: &mut Option<Instant>,
    popup_was_focused: &mut bool,
) {
    app.capture_target_context();
    position_popup(app, popup, popup_cur_w, popup_cur_h);
    refresh_window_chrome_and_material(app, popup.hwnd());
    app.popup_open_seq.fetch_add(1, Ordering::SeqCst);
    *popup_was_focused = false;
    popup.set_visible(true);
    popup.set_minimized(false);
    let _ = popup.set_skip_taskbar(false);
    popup.set_always_on_top(true);
    refresh_window_chrome_and_material(app, popup.hwnd());
    popup.set_focus();
    let _ = popup_webview.evaluate_script("if(window.onPickerOpened)window.onPickerOpened();");
    *popup_shown_at = Some(Instant::now());
}

fn hide_popup(
    popup: &Window,
    popup_hidden_at: &mut Option<Instant>,
    popup_was_focused: &mut bool,
) {
    *popup_was_focused = false;
    if popup.is_visible() {
        popup.set_visible(false);
        *popup_hidden_at = Some(Instant::now());
    }
}

fn show_studio(
    app: &SharedApp,
    studio: &Window,
    popup: &Window,
    popup_hidden_at: &mut Option<Instant>,
    popup_was_focused: &mut bool,
) {
    hide_popup(popup, popup_hidden_at, popup_was_focused);
    refresh_window_chrome_and_material(app, studio.hwnd());
    studio.set_visible(true);
    studio.set_minimized(false);
    let _ = studio.set_skip_taskbar(false);
    refresh_window_chrome_and_material(app, studio.hwnd());
    studio.set_focus();
}

fn main() {
    let start_in_tray = std::env::args().any(|a| a == "--tray" || a == "--background");
    let start_popup = std::env::args().any(|a| a == "--popup");

    if try_focus_existing_instance(start_popup) {
        log_line("Focused existing Rusty Clips instance and exited.");
        return;
    }

    let config = AppConfig::load();
    let _ = AppConfig::set_windows_autostart(config.auto_start_windows);

    let event_loop = EventLoopBuilder::<WinAction>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let app = SharedApp::new(config, proxy.clone()).expect("initialize Rusty Clips vault");

    let retention_days = app.config.lock().map(|c| c.retention_days).unwrap_or(30);
    if retention_days > 0 {
        match app.vault.purge_expired(retention_days) {
            Ok(purged) if purged > 0 => {
                log_line(&format!(
                    "Purged {purged} expired clip(s) older than {retention_days} day(s)."
                ));
            }
            Err(err) => log_line(&format!("Startup retention purge warning: {err}")),
            _ => {}
        }
    }

    let port = server::start_server(app.clone());
    let pf = instance_port_file();
    if let Some(parent) = pf.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&pf, port.to_string());
    log_line(&format!(
        "Started Rusty Clips v0.1.0 on 127.0.0.1:{port} (tray={start_in_tray}, popup={start_popup})"
    ));

    app.start_services();

    let (rgba, iw, ih) = build_app_icon_rgba(64);
    let studio_icon = WinIcon::from_rgba(rgba.clone(), iw, ih).ok();
    let studio_taskbar_icon = WinIcon::from_rgba(rgba.clone(), iw, ih).ok();
    let popup_icon = WinIcon::from_rgba(rgba.clone(), iw, ih).ok();
    let popup_taskbar_icon = WinIcon::from_rgba(rgba.clone(), iw, ih).ok();
    let toast_icon = WinIcon::from_rgba(rgba, iw, ih).ok();

    let studio = WindowBuilder::new()
        .with_title("Rusty Clips")
        .with_window_icon(studio_icon)
        .with_taskbar_icon(studio_taskbar_icon)
        .with_skip_taskbar(false)
        .with_decorations(false)
        .with_transparent(true)
        .with_no_redirection_bitmap(true)
        .with_visible(!start_in_tray && !start_popup)
        .with_inner_size(LogicalSize::new(STUDIO_W, STUDIO_H))
        .with_min_inner_size(LogicalSize::new(STUDIO_MIN_W, STUDIO_MIN_H))
        .build(&event_loop)
        .expect("build studio window");
    {
        let (wl, wt, wr, wb, scale) = clamp_work_area(&studio, 0, 0);
        let sw = (STUDIO_W * scale).round() as i32;
        let sh = (STUDIO_H * scale).round() as i32;
        let sx = wl + ((wr - wl - sw) / 2).max(0);
        let sy = wt + ((wb - wt - sh) / 2).max(0);
        studio.set_outer_position(PhysicalPosition::new(sx, sy));
    }

    let popup = WindowBuilder::new()
        .with_title("Rusty Clips Quick Picker")
        .with_window_icon(popup_icon)
        .with_taskbar_icon(popup_taskbar_icon)
        .with_decorations(false)
        .with_transparent(true)
        .with_no_redirection_bitmap(true)
        .with_resizable(false)
        .with_minimizable(false)
        .with_maximizable(false)
        .with_closable(false)
        .with_always_on_top(true)
        .with_skip_taskbar(false)
        .with_visible(false)
        .with_inner_size(LogicalSize::new(POPUP_W, POPUP_H))
        .build(&event_loop)
        .expect("build popup window");
    position_popup(&app, &popup, POPUP_W, POPUP_H);

    let toast = WindowBuilder::new()
        .with_title("Rusty Clips Toast")
        .with_window_icon(toast_icon)
        .with_decorations(false)
        .with_transparent(true)
        .with_no_redirection_bitmap(true)
        .with_resizable(false)
        .with_minimizable(false)
        .with_maximizable(false)
        .with_closable(false)
        .with_always_on_top(true)
        .with_skip_taskbar(true)
        .with_visible(false)
        .with_inner_size(LogicalSize::new(TOAST_W, TOAST_H))
        .build(&event_loop)
        .expect("build toast window");
    position_toast(&toast, &popup, POPUP_W, POPUP_H);

    if let Ok(cfg) = app.config.lock() {
        apply_window_material(studio.hwnd(), &cfg);
        apply_window_material(popup.hwnd(), &cfg);
        apply_window_material(toast.hwnd(), &cfg);
    }

    app.set_own_hwnds(vec![studio.hwnd(), popup.hwnd(), toast.hwnd()]);

    let studio_url = format!("http://127.0.0.1:{port}/");
    let popup_url = format!("http://127.0.0.1:{port}/popup");
    let toast_url = format!("http://127.0.0.1:{port}/toast");

    let _studio_webview = WebViewBuilder::new()
        .with_transparent(true)
        .with_background_color((0, 0, 0, 0))
        .with_url(&studio_url)
        .build(&studio)
        .expect("build studio webview");

    let popup_webview = WebViewBuilder::new()
        .with_transparent(true)
        .with_background_color((0, 0, 0, 0))
        .with_url(&popup_url)
        .build(&popup)
        .expect("build popup webview");

    let _toast_webview = WebViewBuilder::new()
        .with_transparent(true)
        .with_background_color((0, 0, 0, 0))
        .with_url(&toast_url)
        .build(&toast)
        .expect("build toast webview");

    let studio_id = studio.id();
    let popup_id = popup.id();
    let toast_id = toast.id();
    let mut popup_shown_at: Option<Instant> = None;
    let mut popup_hidden_at: Option<Instant> = None;
    let mut popup_was_focused = false;
    let mut popup_cur_w = POPUP_W;
    let mut popup_cur_h = POPUP_H;
    let mut toast_hide_at: Option<Instant> = None;
    let mut toast_remaining: Option<Duration> = None;
    let mut toast_hovered = false;
    let mut tray: Option<AppTray> = None;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(60));

        match event {
            Event::NewEvents(StartCause::Init) => {
                refresh_window_chrome_and_material(&app, studio.hwnd());
                refresh_window_chrome_and_material(&app, popup.hwnd());
                refresh_window_chrome_and_material(&app, toast.hwnd());
                match AppTray::new() {
                    Ok(t) => {
                        log_line("System Tray initialized OK.");
                        tray = Some(t);
                    }
                    Err(e) => {
                        log_line(&format!("System Tray init FAILED: {e}"));
                    }
                }

                if start_popup {
                    open_popup_picker(
                        &app,
                        &popup,
                        &popup_webview,
                        popup_cur_w,
                        popup_cur_h,
                        &mut popup_shown_at,
                        &mut popup_was_focused,
                    );
                } else if !start_in_tray {
                    let total = app
                        .vault
                        .stats(Some(&AppConfig::db_path()))
                        .map(|s| s.total_items)
                        .unwrap_or(0);
                    let hk_hint = app
                        .config
                        .lock()
                        .map(|c| {
                            if c.win_v_override {
                                format!("Win+V & {} ready", c.fallback_hotkey)
                            } else {
                                format!("{} ready", c.fallback_hotkey)
                            }
                        })
                        .unwrap_or_else(|_| "Win+V ready".to_string());
                    app.notify_toast(
                        "ready",
                        "READY",
                        "Rusty Clips is listening",
                        format!("{hk_hint} · AES-256-GCM vault ({total} clips)"),
                        None,
                        3200,
                    );
                }
            }
            Event::UserEvent(action) => match action {
                WinAction::Show => {
                    show_studio(
                        &app,
                        &studio,
                        &popup,
                        &mut popup_hidden_at,
                        &mut popup_was_focused,
                    );
                }
                WinAction::Hide => {
                    studio.set_visible(false);
                }
                WinAction::Minimize => {
                    studio.set_minimized(true);
                }
                WinAction::ToggleMaximize => {
                    studio.set_maximized(!studio.is_maximized());
                    refresh_window_chrome_and_material(&app, studio.hwnd());
                }
                WinAction::Drag => {
                    let _ = studio.drag_window();
                }
                WinAction::TogglePopup | WinAction::OpenPickerGlobal => {
                    if popup.is_visible() {
                        hide_popup(&popup, &mut popup_hidden_at, &mut popup_was_focused);
                    } else {
                        open_popup_picker(
                            &app,
                            &popup,
                            &popup_webview,
                            popup_cur_w,
                            popup_cur_h,
                            &mut popup_shown_at,
                            &mut popup_was_focused,
                        );
                    }
                }
                WinAction::ShowPopup => {
                    open_popup_picker(
                        &app,
                        &popup,
                        &popup_webview,
                        popup_cur_w,
                        popup_cur_h,
                        &mut popup_shown_at,
                        &mut popup_was_focused,
                    );
                }
                WinAction::HidePopup => {
                    hide_popup(&popup, &mut popup_hidden_at, &mut popup_was_focused);
                }
                WinAction::SetPopupHeight(h) => {
                    if (h - popup_cur_h).abs() > 2.0 {
                        popup_cur_h = h;
                        let scale = popup
                            .current_monitor()
                            .or_else(|| popup.primary_monitor())
                            .map(|m| m.scale_factor())
                            .unwrap_or(1.0);
                        popup.set_inner_size(PhysicalSize::new(
                            (popup_cur_w * scale).round() as u32,
                            (h * scale).round() as u32,
                        ));
                        position_popup(&app, &popup, popup_cur_w, h);
                        refresh_window_chrome_and_material(&app, popup.hwnd());
                    }
                }
                WinAction::SetPopupSize(w, h) => {
                    if (w - popup_cur_w).abs() > 2.0 || (h - popup_cur_h).abs() > 2.0 {
                        popup_cur_w = w;
                        popup_cur_h = h;
                        let scale = popup
                            .current_monitor()
                            .or_else(|| popup.primary_monitor())
                            .map(|m| m.scale_factor())
                            .unwrap_or(1.0);
                        popup.set_inner_size(PhysicalSize::new(
                            (w * scale).round() as u32,
                            (h * scale).round() as u32,
                        ));
                        position_popup(&app, &popup, w, h);
                        refresh_window_chrome_and_material(&app, popup.hwnd());
                    }
                }
                WinAction::ShowToast(dur_ms) => {
                    show_toast(
                        &app,
                        &toast,
                        &popup,
                        popup_cur_w,
                        popup_cur_h,
                        dur_ms,
                        &mut toast_hide_at,
                        &mut toast_remaining,
                        toast_hovered,
                    );
                }
                WinAction::HideToast => {
                    hide_toast(
                        &toast,
                        &mut toast_hide_at,
                        &mut toast_remaining,
                        &mut toast_hovered,
                    );
                }
                WinAction::ToastHover(hovered) => {
                    toast_hovered = hovered;
                    if hovered {
                        if let Some(deadline) = toast_hide_at.take() {
                            toast_remaining =
                                Some(deadline.saturating_duration_since(Instant::now()));
                        }
                    } else if let Some(rem) = toast_remaining.take() {
                        toast_hide_at =
                            Some(Instant::now() + rem.max(Duration::from_millis(1200)));
                    }
                }
                WinAction::PasteQueueNext => {
                    if let Err(err) = app.paste_queue_next() {
                        log_line(&format!("Paste queue next failed: {err}"));
                        app.notify_toast("error", "ERROR", "Paste Queue failed", err, None, 3200);
                    }
                }
                WinAction::TogglePause => {
                    app.set_monitoring_paused(None);
                }
                WinAction::ApplyWindowTheme => {
                    if let Ok(cfg) = app.config.lock() {
                        apply_window_material(studio.hwnd(), &cfg);
                        apply_window_material(popup.hwnd(), &cfg);
                        apply_window_material(toast.hwnd(), &cfg);
                    }
                    if popup.is_visible() {
                        position_popup(&app, &popup, popup_cur_w, popup_cur_h);
                    }
                }
                WinAction::Quit => {
                    if let Ok(mut ctrl) = app.hotkey_ctrl.lock() {
                        *ctrl = None;
                    }
                    let _ = fs::remove_file(instance_port_file());
                    *control_flow = ControlFlow::Exit;
                }
            },
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if window_id == popup_id {
                    hide_popup(&popup, &mut popup_hidden_at, &mut popup_was_focused);
                } else if window_id == toast_id {
                    hide_toast(
                        &toast,
                        &mut toast_hide_at,
                        &mut toast_remaining,
                        &mut toast_hovered,
                    );
                } else if window_id == studio_id {
                    studio.set_visible(false);
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(focused),
                ..
            } => {
                if window_id == popup_id && popup.is_visible() {
                    if focused {
                        popup_was_focused = true;
                    } else {
                        let just_opened = popup_shown_at
                            .map(|t| t.elapsed() < Duration::from_millis(220))
                            .unwrap_or(false);
                        let stay_open = app.popup_pinned_open.load(Ordering::SeqCst);
                        if popup_was_focused && !just_opened && !stay_open {
                            hide_popup(&popup, &mut popup_hidden_at, &mut popup_was_focused);
                        }
                    }
                }
            }
            _ => {}
        }

        if !toast_hovered
            && let Some(deadline) = toast_hide_at
            && Instant::now() >= deadline
        {
            hide_toast(
                &toast,
                &mut toast_hide_at,
                &mut toast_remaining,
                &mut toast_hovered,
            );
        }

        if let Some(t) = &tray {
            if t.poll_activate() {
                let just_hidden = popup_hidden_at
                    .map(|dt| dt.elapsed() < Duration::from_millis(220))
                    .unwrap_or(false);
                if popup.is_visible() {
                    hide_popup(&popup, &mut popup_hidden_at, &mut popup_was_focused);
                } else if !just_hidden {
                    open_popup_picker(
                        &app,
                        &popup,
                        &popup_webview,
                        popup_cur_w,
                        popup_cur_h,
                        &mut popup_shown_at,
                        &mut popup_was_focused,
                    );
                }
            }
            if let Some(ev) = t.try_recv_event() {
                if ev.id == t.popup_id {
                    open_popup_picker(
                        &app,
                        &popup,
                        &popup_webview,
                        popup_cur_w,
                        popup_cur_h,
                        &mut popup_shown_at,
                        &mut popup_was_focused,
                    );
                } else if ev.id == t.show_id {
                    show_studio(
                        &app,
                        &studio,
                        &popup,
                        &mut popup_hidden_at,
                        &mut popup_was_focused,
                    );
                } else if ev.id == t.pause_id {
                    let _ = proxy.send_event(WinAction::TogglePause);
                } else if ev.id == t.queue_id {
                    app.set_queue_mode(None);
                } else if ev.id == t.quit_id {
                    let _ = proxy.send_event(WinAction::Quit);
                }
            }
        }
    });
}
