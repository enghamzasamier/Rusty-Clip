use crate::config::{AnchorMode, AppConfig};
use crate::hotkey::{HotkeyAction, HotkeyConfigState, HotkeyController};
use crate::vault::{
    ClipPayload, ClipQuery, ClipSummary, NewClipInput, Vault, apply_transform,
    expand_snippet_macros, load_or_create_master_key,
};
use crate::win32_clip::{
    CaretAnchor, ClipboardEvent, SelfWriteState, capture_foreground_context,
    restore_focus_and_paste, start_clipboard_listener, window_process_label,
    write_payload_to_clipboard,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tao::event_loop::EventLoopProxy;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");
const MASCOT_PNG: &[u8] = include_bytes!("../assets/mascot.png");

/// Cross-thread commands dispatched to the `tao` main event loop.
#[derive(Debug, Clone, Copy)]
pub enum WinAction {
    Show,
    Hide,
    Minimize,
    ToggleMaximize,
    Drag,
    TogglePopup,
    ShowPopup,
    HidePopup,
    SetPopupHeight(f64),
    SetPopupSize(f64, f64),
    ShowToast(u64),
    HideToast,
    ToastHover(bool),
    OpenPickerGlobal,
    PasteQueueNext,
    TogglePause,
    ApplyWindowTheme,
    Quit,
}

/// Payload polled by `toast.html` to display floating non-focus-stealing mascot toasts.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToastPayload {
    pub seq: u64,
    pub kind: String,
    pub badge: String,
    pub title: String,
    pub subtitle: String,
    pub item_id: Option<i64>,
    pub duration_ms: u64,
}

/// Central shared application state accessed by the HTTP server, clipboard listener, hotkeys, and event loop.
pub struct SharedApp {
    pub config: Mutex<AppConfig>,
    pub vault: Arc<Vault>,
    pub self_write: Arc<SelfWriteState>,
    pub monitoring_paused: Arc<AtomicBool>,
    pub privacy_auto_skip: Arc<AtomicBool>,
    pub blacklist: Arc<Mutex<Vec<String>>>,
    pub hotkey_state: Arc<Mutex<HotkeyConfigState>>,
    pub hotkey_ctrl: Mutex<Option<HotkeyController>>,
    pub paste_queue: Mutex<VecDeque<i64>>,
    pub queue_mode: AtomicBool,
    pub popup_pinned_open: AtomicBool,
    pub prev_hwnd: AtomicIsize,
    pub prev_app: Mutex<String>,
    pub last_anchor: Mutex<CaretAnchor>,
    pub own_hwnds: Mutex<Vec<isize>>,
    pub latest_seq: AtomicU64,
    pub popup_open_seq: AtomicU64,
    pub theme_seq: AtomicU64,
    pub toast_seq: AtomicU64,
    pub toast_state: Mutex<ToastPayload>,
    pub proxy: EventLoopProxy<WinAction>,
    pub port: AtomicU16,
}

impl SharedApp {
    /// Initialize encrypted vault, master key, and runtime synchronization primitives.
    pub fn new(config: AppConfig, proxy: EventLoopProxy<WinAction>) -> Result<Arc<Self>, String> {
        let master_key = load_or_create_master_key()?;
        let db_path = AppConfig::db_path();
        let vault = Arc::new(Vault::open(&db_path, master_key)?);
        let initial_queue: VecDeque<i64> = vault
            .load_encrypted_queue()
            .unwrap_or_default()
            .into_iter()
            .collect();

        let monitoring_paused = Arc::new(AtomicBool::new(config.monitoring_paused));
        let privacy_auto_skip = Arc::new(AtomicBool::new(config.privacy_auto_skip));
        let blacklist = Arc::new(Mutex::new(config.blacklisted_processes.clone()));
        let hotkey_state = Arc::new(Mutex::new(hotkey_state_from_config(&config)));
        let queue_mode = AtomicBool::new(config.queue_mode);

        Ok(Arc::new(Self {
            config: Mutex::new(config),
            vault,
            self_write: Arc::new(SelfWriteState::new()),
            monitoring_paused,
            privacy_auto_skip,
            blacklist,
            hotkey_state,
            hotkey_ctrl: Mutex::new(None),
            paste_queue: Mutex::new(initial_queue),
            queue_mode,
            popup_pinned_open: AtomicBool::new(false),
            prev_hwnd: AtomicIsize::new(0),
            prev_app: Mutex::new(String::new()),
            last_anchor: Mutex::new(CaretAnchor::default()),
            own_hwnds: Mutex::new(Vec::new()),
            latest_seq: AtomicU64::new(1),
            popup_open_seq: AtomicU64::new(0),
            theme_seq: AtomicU64::new(1),
            toast_seq: AtomicU64::new(0),
            toast_state: Mutex::new(ToastPayload::default()),
            proxy,
            port: AtomicU16::new(0),
        }))
    }

    /// Register all Rusty Clips window HWNDs so foreground capture never targets our own UI.
    pub fn set_own_hwnds(&self, hwnds: Vec<isize>) {
        if let Ok(mut guard) = self.own_hwnds.lock() {
            *guard = hwnds;
        }
    }

    /// Start global hotkeys (`Win+V` hook + `RegisterHotKey`) and Win32 clipboard listener thread.
    pub fn start_services(self: &Arc<Self>) {
        let hk_proxy = self.proxy.clone();
        let ctrl = HotkeyController::start(Arc::clone(&self.hotkey_state), move |action| {
            let ev = match action {
                HotkeyAction::OpenPicker => WinAction::OpenPickerGlobal,
                HotkeyAction::PasteQueueNext => WinAction::PasteQueueNext,
            };
            let _ = hk_proxy.send_event(ev);
        });
        if let Ok(mut slot) = self.hotkey_ctrl.lock() {
            *slot = Some(ctrl);
        }

        let app_clip = Arc::clone(self);
        start_clipboard_listener(
            Arc::clone(&self.monitoring_paused),
            Arc::clone(&self.privacy_auto_skip),
            Arc::clone(&self.blacklist),
            Arc::clone(&self.self_write),
            move |event| handle_clipboard_event(&app_clip, event),
        );
    }

    /// Signal the hotkey thread to re-read `hotkey_state` and re-register fallback/queue shortcuts.
    pub fn reload_hotkeys(&self) {
        if let Ok(guard) = self.hotkey_ctrl.lock()
            && let Some(ctrl) = guard.as_ref()
        {
            ctrl.reload();
        }
    }

    /// Capture external foreground HWND and caret/cursor anchor before showing Quick Picker.
    pub fn capture_target_context(&self) {
        let own = self
            .own_hwnds
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let (hwnd, anchor) = capture_foreground_context(&own);
        if hwnd != 0 {
            self.prev_hwnd.store(hwnd, Ordering::SeqCst);
            let label = window_process_label(hwnd);
            if let Ok(mut pa) = self.prev_app.lock() {
                *pa = label;
            }
        }
        if let Ok(mut a) = self.last_anchor.lock() {
            *a = anchor;
        }
    }

    /// Publish a new toast notification and ask the main loop to display the floating toast window.
    pub fn notify_toast(
        &self,
        kind: &str,
        badge: &str,
        title: impl Into<String>,
        subtitle: impl Into<String>,
        item_id: Option<i64>,
        duration_ms: u64,
    ) {
        let seq = self.toast_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let payload = ToastPayload {
            seq,
            kind: kind.to_string(),
            badge: badge.to_string(),
            title: title.into(),
            subtitle: subtitle.into(),
            item_id,
            duration_ms,
        };
        if let Ok(mut state) = self.toast_state.lock() {
            *state = payload;
        }
        let _ = self.proxy.send_event(WinAction::ShowToast(duration_ms));
    }

    /// Toggle or explicitly set clipboard monitoring pause state and persist configuration.
    pub fn set_monitoring_paused(&self, explicit: Option<bool>) -> bool {
        let next = match explicit {
            Some(v) => {
                self.monitoring_paused.store(v, Ordering::SeqCst);
                v
            }
            None => !self.monitoring_paused.fetch_xor(true, Ordering::SeqCst),
        };
        if let Ok(mut cfg) = self.config.lock() {
            cfg.monitoring_paused = next;
            cfg.save();
        }
        if next {
            self.notify_toast(
                "skipped",
                "PAUSED",
                "Clipboard monitoring paused",
                "Copies are ignored until you resume Rusty Clips",
                None,
                2600,
            );
        } else {
            self.notify_toast(
                "ready",
                "LIVE",
                "Clipboard monitoring resumed",
                "AES-256-GCM vault is actively capturing",
                None,
                2400,
            );
        }
        next
    }

    /// Toggle or explicitly set Paste Queue mode and persist configuration.
    pub fn set_queue_mode(&self, explicit: Option<bool>) -> (bool, usize) {
        let next = match explicit {
            Some(v) => {
                self.queue_mode.store(v, Ordering::SeqCst);
                v
            }
            None => !self.queue_mode.fetch_xor(true, Ordering::SeqCst),
        };
        if let Ok(mut cfg) = self.config.lock() {
            cfg.queue_mode = next;
            cfg.save();
        }
        let count = self.paste_queue.lock().map(|q| q.len()).unwrap_or(0);
        if next {
            self.notify_toast(
                "queue",
                "QUEUE",
                "Paste Queue enabled",
                format!("New copies stack FIFO ({count} queued) · Ctrl+Shift+Q to paste"),
                None,
                3000,
            );
        } else {
            self.notify_toast(
                "ready",
                "QUEUE OFF",
                "Paste Queue disabled",
                format!("{count} item(s) still waiting in queue"),
                None,
                2400,
            );
        }
        (next, count)
    }

    /// Pop the next valid clip from the FIFO paste queue, paste it into the target window, and show a toast.
    pub fn paste_queue_next(&self) -> Result<(usize, Option<i64>), String> {
        self.capture_target_context();
        loop {
            let next_id = {
                let mut q = self
                    .paste_queue
                    .lock()
                    .map_err(|_| "Queue lock poisoned".to_string())?;
                q.pop_front()
            };
            let Some(id) = next_id else {
                self.persist_queue();
                self.notify_toast(
                    "queue",
                    "QUEUE",
                    "Queue empty",
                    "Copy items with Queue Mode ON or click +Queue",
                    None,
                    2400,
                );
                return Ok((0, None));
            };

            let Some(summary) = self.vault.get_clip_summary(id)? else {
                // Clip was deleted since being queued; skip to the next queued entry.
                continue;
            };
            let Some(payload) = self.vault.get_clip_payload(id)? else {
                continue;
            };

            self.persist_queue();
            trigger_paste_payload(self, &payload, false, true)?;
            let remaining = self.paste_queue.lock().map(|q| q.len()).unwrap_or(0);
            let title = if remaining > 0 {
                format!("Paste Queue ({remaining} left)")
            } else {
                "Queue empty".to_string()
            };
            self.notify_toast(
                "queue",
                "QUEUE",
                title,
                truncate_preview(&summary.preview, 72),
                Some(id),
                2400,
            );
            return Ok((remaining, Some(id)));
        }
    }

    fn bump_latest_seq(&self) -> u64 {
        self.latest_seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn persist_queue(&self) {
        if let Ok(q) = self.paste_queue.lock() {
            let ids: Vec<i64> = q.iter().copied().collect();
            let _ = self.vault.save_encrypted_queue(&ids);
        }
    }

    fn remove_from_queue_by_id(&self, clip_id: i64) {
        if let Ok(mut q) = self.paste_queue.lock() {
            q.retain(|&id| id != clip_id);
        }
        self.persist_queue();
    }
}

fn hotkey_state_from_config(cfg: &AppConfig) -> HotkeyConfigState {
    HotkeyConfigState {
        win_v_override: cfg.win_v_override,
        fallback_hotkey: cfg.fallback_hotkey.clone(),
        queue_hotkey: cfg.queue_hotkey.clone(),
    }
}

fn handle_clipboard_event(app: &Arc<SharedApp>, event: ClipboardEvent) {
    match event {
        ClipboardEvent::Captured(cap) => {
            let (max_items, link_preview_enabled, show_capture_toasts) = app
                .config
                .lock()
                .map(|c| (c.max_items, c.link_preview_enabled, c.show_capture_toasts))
                .unwrap_or((500, true, false));
            let captured_url = if cap.kind == crate::vault::ClipKind::Url {
                cap.payload.text.clone()
            } else {
                None
            };
            let input = NewClipInput {
                kind: cap.kind,
                sha256: cap.sha256,
                preview: cap.preview,
                payload: cap.payload,
                source_app: cap.source_app,
                source_title: cap.source_title,
                image_width: cap.image_width,
                image_height: cap.image_height,
                color_hex: cap.color_hex,
                domain: cap.domain,
            };
            match app.vault.insert_or_bump(input, max_items) {
                Ok((summary, _is_new)) => {
                    app.bump_latest_seq();
                    if link_preview_enabled
                        && let Some(url) = captured_url
                        && (!summary.has_thumbnail || summary.link_description.is_none())
                    {
                        let app_bg = Arc::clone(app);
                        let clip_id = summary.id;
                        thread::spawn(move || {
                            if let Some(meta) = crate::link_preview::fetch_link_preview(&url)
                                && app_bg
                                    .vault
                                    .update_link_preview(
                                        clip_id,
                                        meta.title,
                                        meta.description,
                                        meta.site_name,
                                        meta.thumbnail_png,
                                    )
                                    .unwrap_or(false)
                            {
                                app_bg.bump_latest_seq();
                            }
                        });
                    }
                    let source = if summary.source_app.trim().is_empty() {
                        "Clipboard".to_string()
                    } else {
                        summary.source_app.clone()
                    };
                    if app.queue_mode.load(Ordering::SeqCst) {
                        let count = if let Ok(mut q) = app.paste_queue.lock() {
                            q.push_back(summary.id);
                            q.len()
                        } else {
                            0
                        };
                        app.persist_queue();
                        app.notify_toast(
                            "queue",
                            "QUEUE",
                            format!("Queued #{count} from {source}"),
                            truncate_preview(&summary.preview, 76),
                            Some(summary.id),
                            2600,
                        );
                    } else if show_capture_toasts {
                        app.notify_toast(
                            "copied",
                            "COPIED",
                            format!("Captured from {source}"),
                            truncate_preview(&summary.preview, 76),
                            Some(summary.id),
                            2000,
                        );
                    }
                }
                Err(err) => {
                    crate::log_line(&format!("Vault capture error: {err}"));
                    app.notify_toast(
                        "error",
                        "ERROR",
                        "Failed to store clip",
                        err,
                        None,
                        3800,
                    );
                }
            }
        }
        ClipboardEvent::SkippedSensitive { reason, source_app } => {
            if app.config.lock().map(|c| c.show_skipped_toasts).unwrap_or(true) {
                let app_lbl = if source_app.trim().is_empty() {
                    "Protected app".to_string()
                } else {
                    source_app
                };
                app.notify_toast(
                    "skipped",
                    "SKIPPED",
                    format!("Protected clip skipped ({app_lbl})"),
                    reason,
                    None,
                    3400,
                );
            }
        }
    }
}

fn trigger_paste_payload(
    app: &SharedApp,
    payload: &ClipPayload,
    plain: bool,
    hide_picker: bool,
) -> Result<(), String> {
    write_payload_to_clipboard(payload, plain, &app.self_write)?;
    if hide_picker {
        let _ = app.proxy.send_event(WinAction::HidePopup);
    }
    let target_hwnd = app.prev_hwnd.load(Ordering::SeqCst);
    if !hide_picker && target_hwnd == 0 {
        return Ok(());
    }
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(if hide_picker { 38 } else { 15 }));
        if let Err(err) = restore_focus_and_paste(target_hwnd) {
            crate::log_line(&format!("Paste restore warning: {err}"));
        }
    });
    Ok(())
}

/// Start the localhost HTTP server on an ephemeral loopback port and return the bound port.
pub fn start_server(app: Arc<SharedApp>) -> u16 {
    let server = Server::http("127.0.0.1:0").expect("bind Rusty Clips HTTP server");
    let port = server.server_addr().to_ip().unwrap().port();
    app.port.store(port, Ordering::SeqCst);
    thread::spawn(move || {
        for req in server.incoming_requests() {
            let app_c = Arc::clone(&app);
            thread::spawn(move || handle_request(app_c, req));
        }
    });
    port
}

fn handle_request(app: Arc<SharedApp>, mut req: Request) {
    let full_url = req.url().to_string();
    let path = full_url.split('?').next().unwrap_or("/").to_string();
    let method = req.method().clone();

    // ── Embedded UI & Assets ──
    if method == Method::Get {
        match path.as_str() {
            "/" | "/index.html" => {
                let _ = req.respond(html_response(include_str!("ui.html")));
                return;
            }
            "/popup" | "/popup.html" => {
                let _ = req.respond(html_response(include_str!("popup.html")));
                return;
            }
            "/toast" | "/toast.html" => {
                let _ = req.respond(html_response(include_str!("toast.html")));
                return;
            }
            "/assets/logo.png" => {
                let _ = req.respond(bytes_response(200, b"image/png", LOGO_PNG.to_vec(), Vec::new()));
                return;
            }
            "/assets/mascot.png" => {
                let _ = req.respond(bytes_response(200, b"image/png", MASCOT_PNG.to_vec(), Vec::new()));
                return;
            }
            _ => {}
        }
    }

    // ── Health & Live State ──
    if path == "/api/health" && method == Method::Get {
        let port = app.port.load(Ordering::SeqCst);
        let _ = req.respond(json_response(
            200,
            &serde_json::json!({
                "ok": true,
                "app": "rusty-clips",
                "version": "0.1.0",
                "port": port,
            }),
        ));
        return;
    }

    if path == "/api/state" && method == Method::Get {
        let cfg = app.config.lock().map(|c| c.clone()).unwrap_or_default();
        let stats = app.vault.stats(Some(&AppConfig::db_path())).ok();
        let total_items = stats.as_ref().map_or(0, |s| s.total_items);
        let pinned_items = stats.as_ref().map_or(0, |s| s.pinned_items);
        let snippet_count = stats.as_ref().map_or(0, |s| s.snippet_count);
        let queue_len = app.paste_queue.lock().map(|q| q.len()).unwrap_or(0);
        let target_app = app.prev_app.lock().map(|s| s.clone()).unwrap_or_default();
        let _ = req.respond(json_response(
            200,
            &serde_json::json!({
                "monitoring_paused": app.monitoring_paused.load(Ordering::SeqCst),
                "queue_mode": app.queue_mode.load(Ordering::SeqCst),
                "queue_len": queue_len,
                "popup_pinned": app.popup_pinned_open.load(Ordering::SeqCst),
                "target_app": target_app,
                "win_v_override": cfg.win_v_override,
                "plain_paste_shift_enter": cfg.plain_paste_shift_enter,
                "anchor_mode": anchor_mode_str(cfg.anchor_mode),
                "theme": cfg.theme,
                "surface_mode": cfg.surface_mode,
                "surface_opacity": cfg.surface_opacity,
                "backdrop_material": cfg.backdrop_material,
                "custom_theme": cfg.custom_theme,
                "total_items": total_items,
                "pinned_items": pinned_items,
                "snippet_count": snippet_count,
                "encryption": "AES-256-GCM + HMAC-SHA256",
                "key_storage": "Windows Credential Manager",
                "latest_seq": app.latest_seq.load(Ordering::SeqCst),
                "popup_open_seq": app.popup_open_seq.load(Ordering::SeqCst),
                "theme_seq": app.theme_seq.load(Ordering::SeqCst),
            }),
        ));
        return;
    }

    // ── Clips Collection & Clear ──
    if path == "/api/clips" && method == Method::Get {
        let limit = query_param(&full_url, "limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(100)
            .clamp(1, 500);
        let offset = query_param(&full_url, "offset")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let all_query = ClipQuery {
            search: query_param(&full_url, "q").filter(|s| !s.trim().is_empty()),
            filter: query_param(&full_url, "filter").filter(|s| !s.trim().is_empty()),
            source_app: query_param(&full_url, "app").filter(|s| !s.trim().is_empty()),
            tag: query_param(&full_url, "tag").filter(|s| !s.trim().is_empty()),
            limit: 0,
            offset: 0,
        };
        match app.vault.list_clips(&all_query) {
            Ok(all) => {
                let total = all.len();
                let items: Vec<ClipSummary> =
                    all.into_iter().skip(offset).take(limit).collect();
                let _ = req.respond(json_response(
                    200,
                    &serde_json::json!({ "items": items, "total": total }),
                ));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    if path == "/api/clips/clear" && method == Method::Post {
        match app.vault.clear_unpinned() {
            Ok(deleted) => {
                app.bump_latest_seq();
                if let Ok(mut q) = app.paste_queue.lock() {
                    q.retain(|&id| app.vault.get_clip_summary(id).ok().flatten().is_some());
                }
                app.persist_queue();
                let _ = req.respond(json_response(
                    200,
                    &serde_json::json!({ "ok": true, "deleted": deleted }),
                ));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    // ── Clip Item Routes (/api/clips/:id[/action]) ──
    if let Some(rest) = path.strip_prefix("/api/clips/") {
        handle_clip_item_route(&app, req, method, rest);
        return;
    }

    // ── Paste Queue Routes ──
    if path == "/api/queue" && method == Method::Get {
        let enabled = app.queue_mode.load(Ordering::SeqCst);
        let ids: Vec<i64> = app
            .paste_queue
            .lock()
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default();
        let mut items: Vec<ClipSummary> = Vec::with_capacity(ids.len());
        for id in ids {
            if let Ok(Some(summary)) = app.vault.get_clip_summary(id) {
                items.push(summary);
            }
        }
        let _ = req.respond(json_response(
            200,
            &serde_json::json!({ "enabled": enabled, "items": items }),
        ));
        return;
    }

    if path == "/api/queue/toggle" && method == Method::Post {
        let body = read_json_body(&mut req);
        let explicit = body.get("enabled").and_then(|v| v.as_bool());
        let (enabled, count) = app.set_queue_mode(explicit);
        let _ = req.respond(json_response(
            200,
            &serde_json::json!({ "enabled": enabled, "count": count }),
        ));
        return;
    }

    if path == "/api/queue/enqueue" && method == Method::Post {
        let body = read_json_body(&mut req);
        let Some(id) = body.get("id").and_then(|v| v.as_i64()) else {
            let _ = req.respond(error_response(400, "Missing clip id"));
            return;
        };
        match app.vault.get_clip_summary(id) {
            Ok(Some(_)) => {
                let count = if let Ok(mut q) = app.paste_queue.lock() {
                    q.push_back(id);
                    q.len()
                } else {
                    0
                };
                app.persist_queue();
                let _ = req.respond(json_response(
                    200,
                    &serde_json::json!({ "ok": true, "count": count }),
                ));
            }
            Ok(None) => {
                let _ = req.respond(error_response(404, "Clip not found"));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    if path == "/api/queue/remove" && method == Method::Post {
        let body = read_json_body(&mut req);
        let count = if let Ok(mut q) = app.paste_queue.lock() {
            if let Some(idx) = body.get("index").and_then(|v| v.as_u64()) {
                let idx = idx as usize;
                if idx < q.len() {
                    q.remove(idx);
                }
            } else if let Some(id) = body.get("id").and_then(|v| v.as_i64()) {
                if let Some(pos) = q.iter().position(|&x| x == id) {
                    q.remove(pos);
                }
            }
            q.len()
        } else {
            0
        };
        app.persist_queue();
        let _ = req.respond(json_response(
            200,
            &serde_json::json!({ "ok": true, "count": count }),
        ));
        return;
    }

    if path == "/api/queue/clear" && method == Method::Post {
        if let Ok(mut q) = app.paste_queue.lock() {
            q.clear();
        }
        app.persist_queue();
        let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true })));
        return;
    }

    if path == "/api/queue/paste_next" && method == Method::Post {
        match app.paste_queue_next() {
            Ok((remaining, pasted_id)) => {
                let _ = req.respond(json_response(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "remaining": remaining,
                        "pasted_id": pasted_id,
                    }),
                ));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    // ── Snippets Routes ──
    if path == "/api/snippets" && method == Method::Get {
        let q_raw = query_param(&full_url, "q");
        let q_opt = q_raw.as_deref().map(str::trim).filter(|s| !s.is_empty());
        match app.vault.list_snippets(q_opt) {
            Ok(snippets) => {
                let _ = req.respond(json_response(
                    200,
                    &serde_json::json!({ "snippets": snippets }),
                ));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    if path == "/api/snippets" && method == Method::Post {
        #[derive(Deserialize)]
        struct SnippetReq {
            id: Option<i64>,
            #[serde(default)]
            title: String,
            #[serde(default)]
            category: String,
            #[serde(default)]
            shortcut: String,
            #[serde(default)]
            body: String,
        }
        let body = read_json_body(&mut req);
        let Ok(parsed) = serde_json::from_value::<SnippetReq>(body) else {
            let _ = req.respond(error_response(400, "Invalid snippet payload"));
            return;
        };
        if parsed.title.trim().is_empty() && parsed.body.trim().is_empty() {
            let _ = req.respond(error_response(400, "Snippet title or body is required"));
            return;
        }
        match app.vault.upsert_snippet(
            parsed.id,
            parsed.title.trim(),
            parsed.category.trim(),
            parsed.shortcut.trim(),
            &parsed.body,
        ) {
            Ok(snippet) => {
                let _ = req.respond(json_response(200, &snippet));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    if let Some(rest) = path.strip_prefix("/api/snippets/") {
        handle_snippet_item_route(&app, req, method, rest);
        return;
    }

    // ── Configuration & Monitoring Pause ──
    if path == "/api/config" && method == Method::Get {
        let cfg = app.config.lock().map(|c| c.clone()).unwrap_or_default();
        let _ = req.respond(json_response(200, &cfg));
        return;
    }

    if path == "/api/config" && method == Method::Post {
        let patch = read_json_body(&mut req);
        if !patch.is_object() {
            let _ = req.respond(error_response(400, "Config payload must be a JSON object"));
            return;
        }
        let prev_cfg = app.config.lock().map(|c| c.clone()).unwrap_or_default();
        let mut merged_val = serde_json::to_value(&prev_cfg).unwrap_or_default();
        merge_json(&mut merged_val, &patch);
        let mut new_cfg: AppConfig = match serde_json::from_value(merged_val) {
            Ok(c) => c,
            Err(err) => {
                let _ = req.respond(error_response(400, format!("Invalid config field: {err}")));
                return;
            }
        };
        if new_cfg.fallback_hotkey.trim().is_empty() {
            new_cfg.fallback_hotkey = "Ctrl+Shift+V".to_string();
        }
        if new_cfg.queue_hotkey.trim().is_empty() {
            new_cfg.queue_hotkey = "Ctrl+Shift+Q".to_string();
        }
        if new_cfg.max_items == 0 {
            new_cfg.max_items = 500;
        }
        if new_cfg.theme.trim().is_empty() {
            new_cfg.theme = "graphite".to_string();
        }
        if new_cfg.surface_mode != "opaque" && new_cfg.surface_mode != "transparent" {
            new_cfg.surface_mode = "transparent".to_string();
        }
        new_cfg.surface_opacity = new_cfg.surface_opacity.clamp(35, 100);
        if new_cfg.backdrop_material.trim().is_empty() {
            new_cfg.backdrop_material = "mica_alt".to_string();
        }
        new_cfg.save();

        app.monitoring_paused
            .store(new_cfg.monitoring_paused, Ordering::SeqCst);
        app.privacy_auto_skip
            .store(new_cfg.privacy_auto_skip, Ordering::SeqCst);
        app.queue_mode.store(new_cfg.queue_mode, Ordering::SeqCst);
        if let Ok(mut bl) = app.blacklist.lock() {
            *bl = new_cfg.blacklisted_processes.clone();
        }
        if let Ok(mut hk) = app.hotkey_state.lock() {
            *hk = hotkey_state_from_config(&new_cfg);
        }
        if prev_cfg.auto_start_windows != new_cfg.auto_start_windows {
            let _ = AppConfig::set_windows_autostart(new_cfg.auto_start_windows);
        }
        app.reload_hotkeys();

        let appearance_changed = prev_cfg.theme != new_cfg.theme
            || prev_cfg.surface_mode != new_cfg.surface_mode
            || prev_cfg.surface_opacity != new_cfg.surface_opacity
            || prev_cfg.backdrop_material != new_cfg.backdrop_material
            || prev_cfg.custom_theme != new_cfg.custom_theme
            || prev_cfg.anchor_mode != new_cfg.anchor_mode;

        if let Ok(mut cfg_guard) = app.config.lock() {
            *cfg_guard = new_cfg.clone();
        }
        if appearance_changed {
            app.theme_seq.fetch_add(1, Ordering::SeqCst);
            let _ = app.proxy.send_event(WinAction::ApplyWindowTheme);
        }
        let _ = req.respond(json_response(200, &new_cfg));
        return;
    }

    if path == "/api/pause" && method == Method::Post {
        let body = read_json_body(&mut req);
        let explicit = body.get("paused").and_then(|v| v.as_bool());
        let paused = app.set_monitoring_paused(explicit);
        let _ = req.respond(json_response(
            200,
            &serde_json::json!({ "monitoring_paused": paused }),
        ));
        return;
    }

    // ── Vault Stats & Export ──
    if path == "/api/vault/stats" && method == Method::Get {
        match app.vault.stats(Some(&AppConfig::db_path())) {
            Ok(stats) => {
                let _ = req.respond(json_response(200, &stats));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    if path == "/api/vault/export" && method == Method::Get {
        match app.vault.export_decrypted_json() {
            Ok(json_str) => {
                let disp = Header::from_bytes(
                    &b"Content-Disposition"[..],
                    &b"attachment; filename=\"rusty-clips-export.json\""[..],
                )
                .unwrap();
                let _ = req.respond(bytes_response(
                    200,
                    b"application/json; charset=utf-8",
                    json_str.into_bytes(),
                    vec![disp],
                ));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    if path == "/api/vault/export_encrypted" && method == Method::Get {
        match app.vault.export_encrypted_vault() {
            Ok(bundle_bytes) => {
                let disp = Header::from_bytes(
                    &b"Content-Disposition"[..],
                    &b"attachment; filename=\"rusty-clips-backup.rcvault\""[..],
                )
                .unwrap();
                let _ = req.respond(bytes_response(
                    200,
                    b"application/json; charset=utf-8",
                    bundle_bytes,
                    vec![disp],
                ));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    if path == "/api/vault/import_encrypted" && method == Method::Post {
        let mut buf = Vec::new();
        let _ = req.as_reader().take(16 * 1024 * 1024).read_to_end(&mut buf);
        let max_items = app.config.lock().map(|c| c.max_items).unwrap_or(500);
        match app.vault.import_encrypted_vault(&buf, max_items) {
            Ok((clips_imported, snippets_imported)) => {
                app.bump_latest_seq();
                let _ = req.respond(json_response(
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "clips_imported": clips_imported,
                        "snippets_imported": snippets_imported,
                    }),
                ));
            }
            Err(err) => {
                let _ = req.respond(error_response(400, err));
            }
        }
        return;
    }

    // ── Toast & Window Actions ──
    if path == "/api/toast" && method == Method::Get {
        let payload = app.toast_state.lock().map(|t| t.clone()).unwrap_or_default();
        let _ = req.respond(json_response(200, &payload));
        return;
    }

    if path == "/api/toast/test" && method == Method::Post {
        let body = read_json_body(&mut req);
        let kind = body
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("ready");
        let (badge, title, subtitle, dur) = match kind {
            "copied" => (
                "COPIED",
                "Clip captured locally",
                "Encrypted with AES-256-GCM in SQLite vault",
                3200,
            ),
            "queue" => (
                "QUEUE",
                "Paste Queue (3 left)",
                "Press Ctrl+Shift+Q to paste items sequentially",
                3600,
            ),
            "skipped" => (
                "SKIPPED",
                "Protected clip skipped (Bitwarden.exe)",
                "Honored Windows privacy clipboard flag",
                3800,
            ),
            "snippet" => (
                "SNIPPET",
                "Snippet macros expanded",
                "Inserted {{date}}, {{time}}, and {{clip}} cleanly",
                3400,
            ),
            "vault" => (
                "VAULT",
                "Master key verified",
                "Stored in Windows Credential Manager (RustyClips/MasterKey)",
                3600,
            ),
            "error" => (
                "ERROR",
                "Clipboard write warning",
                "Another process held the Windows clipboard lock",
                4000,
            ),
            _ => (
                "READY",
                "Rusty Clips is listening",
                "Press Win+V anytime for instant encrypted clipboard history",
                3400,
            ),
        };
        let title = body
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or(title)
            .to_string();
        let subtitle = body
            .get("subtitle")
            .and_then(|v| v.as_str())
            .unwrap_or(subtitle)
            .to_string();
        let item_id = body.get("item_id").and_then(|v| v.as_i64());
        app.notify_toast(kind, badge, title, subtitle, item_id, dur);
        let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true })));
        return;
    }

    if path == "/api/win" && method == Method::Post {
        let body = read_json_body(&mut req);
        let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let ev = match action {
            "show" => Some(WinAction::Show),
            "hide" => Some(WinAction::Hide),
            "min" => Some(WinAction::Minimize),
            "max" => Some(WinAction::ToggleMaximize),
            "drag" => Some(WinAction::Drag),
            "popup_show" => Some(WinAction::ShowPopup),
            "popup_hide" => Some(WinAction::HidePopup),
            "popup_toggle" | "popup" => Some(WinAction::TogglePopup),
            "popup_pin" => {
                let next = match body.get("pinned").and_then(|v| v.as_bool()) {
                    Some(v) => {
                        app.popup_pinned_open.store(v, Ordering::SeqCst);
                        v
                    }
                    None => !app.popup_pinned_open.fetch_xor(true, Ordering::SeqCst),
                };
                let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true, "pinned": next })));
                return;
            }
            "popup_h" => body
                .get("h")
                .and_then(|v| v.as_f64())
                .map(|h| WinAction::SetPopupHeight(h.clamp(340.0, 620.0))),
            "popup_size" => {
                let w = body.get("w").and_then(|v| v.as_f64()).unwrap_or(740.0);
                let h = body.get("h").and_then(|v| v.as_f64()).unwrap_or(472.0);
                Some(WinAction::SetPopupSize(w.clamp(360.0, 960.0), h.clamp(360.0, 640.0)))
            }
            "toast_hide" => Some(WinAction::HideToast),
            "toast_hover" => Some(WinAction::ToastHover(
                body.get("hovered").and_then(|v| v.as_bool()).unwrap_or(false),
            )),
            "toggle_pause" => Some(WinAction::TogglePause),
            "quit" => Some(WinAction::Quit),
            _ => None,
        };
        if let Some(win_ev) = ev {
            let _ = app.proxy.send_event(win_ev);
        }
        let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true })));
        return;
    }

    let _ = req.respond(error_response(404, "Not found"));
}

fn handle_clip_item_route(app: &Arc<SharedApp>, mut req: Request, method: Method, rest: &str) {
    let parts: Vec<&str> = rest.split('/').collect();
    let Ok(id) = parts[0].parse::<i64>() else {
        let _ = req.respond(error_response(400, "Invalid clip ID"));
        return;
    };

    if parts.len() == 1 {
        if method == Method::Get {
            match app.vault.get_clip_detail(id) {
                Ok(Some(detail)) => {
                    let _ = req.respond(json_response(200, &detail));
                }
                Ok(None) => {
                    let _ = req.respond(error_response(404, "Clip not found"));
                }
                Err(err) => {
                    let _ = req.respond(error_response(500, err));
                }
            }
            return;
        }
        if method == Method::Delete {
            match app.vault.delete_clip(id) {
                Ok(deleted) => {
                    if deleted {
                        app.remove_from_queue_by_id(id);
                        app.bump_latest_seq();
                    }
                    let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true })));
                }
                Err(err) => {
                    let _ = req.respond(error_response(500, err));
                }
            }
            return;
        }
        let _ = req.respond(error_response(405, "Method not allowed"));
        return;
    }

    if parts.len() != 2 {
        let _ = req.respond(error_response(404, "Not found"));
        return;
    }

    match (parts[1], method) {
        ("thumb", Method::Get) => {
            let thumb = app.vault.get_clip_thumbnail(id).ok().flatten();
            let bytes = match thumb {
                Some(b) if !b.is_empty() => Some(b),
                _ => app.vault.get_clip_image(id).ok().flatten(),
            };
            match bytes {
                Some(png) if !png.is_empty() => {
                    let _ = req.respond(bytes_response(200, b"image/png", png, Vec::new()));
                }
                _ => {
                    let _ = req.respond(error_response(404, "Thumbnail not found"));
                }
            }
        }
        ("image", Method::Get) => match app.vault.get_clip_image(id) {
            Ok(Some(png)) if !png.is_empty() => {
                let _ = req.respond(bytes_response(200, b"image/png", png, Vec::new()));
            }
            Ok(_) => {
                let _ = req.respond(error_response(404, "Image not found"));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        },
        ("paste", Method::Post) => {
            let body = read_json_body(&mut req);
            let plain = body.get("plain").and_then(|v| v.as_bool()).unwrap_or(false);
            let hide_picker = body
                .get("hide_picker")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            match app.vault.get_clip_payload(id) {
                Ok(Some(payload)) => match trigger_paste_payload(app, &payload, plain, hide_picker) {
                    Ok(()) => {
                        let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true })));
                    }
                    Err(err) => {
                        let _ = req.respond(error_response(500, err));
                    }
                },
                Ok(None) => {
                    let _ = req.respond(error_response(404, "Clip not found"));
                }
                Err(err) => {
                    let _ = req.respond(error_response(500, err));
                }
            }
        }
        ("copy", Method::Post) => {
            let body = read_json_body(&mut req);
            let plain = body.get("plain").and_then(|v| v.as_bool()).unwrap_or(false);
            match app.vault.get_clip_payload(id) {
                Ok(Some(payload)) => match write_payload_to_clipboard(&payload, plain, &app.self_write) {
                    Ok(()) => {
                        let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true })));
                    }
                    Err(err) => {
                        let _ = req.respond(error_response(500, err));
                    }
                },
                Ok(None) => {
                    let _ = req.respond(error_response(404, "Clip not found"));
                }
                Err(err) => {
                    let _ = req.respond(error_response(500, err));
                }
            }
        }
        ("pin", Method::Post) => {
            let body = read_json_body(&mut req);
            let pinned = body.get("pinned").and_then(|v| v.as_bool()).unwrap_or(true);
            match app.vault.set_pinned(id, pinned) {
                Ok(actual) => {
                    app.bump_latest_seq();
                    let _ = req.respond(json_response(
                        200,
                        &serde_json::json!({ "ok": true, "pinned": actual }),
                    ));
                }
                Err(err) => {
                    let _ = req.respond(error_response(500, err));
                }
            }
        }
        ("tags", Method::Post) => {
            let body = read_json_body(&mut req);
            let tags: Vec<String> = body
                .get("tags")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            match app.vault.set_tags(id, tags) {
                Ok(_) => {
                    app.bump_latest_seq();
                    let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true })));
                }
                Err(err) => {
                    let _ = req.respond(error_response(500, err));
                }
            }
        }
        ("text", Method::Post) => {
            let body = read_json_body(&mut req);
            let Some(text) = body.get("text").and_then(|v| v.as_str()) else {
                let _ = req.respond(error_response(400, "Missing text field"));
                return;
            };
            match app.vault.update_clip_text(id, text) {
                Ok(summary) => {
                    app.bump_latest_seq();
                    let _ = req.respond(json_response(200, &summary));
                }
                Err(err) => {
                    let _ = req.respond(error_response(500, err));
                }
            }
        }
        ("transform", Method::Post) => {
            let body = read_json_body(&mut req);
            let op = body
                .get("op")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let paste = body.get("paste").and_then(|v| v.as_bool()).unwrap_or(false);
            let save = body.get("save").and_then(|v| v.as_bool()).unwrap_or(false);
            let hide_picker = body
                .get("hide_picker")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if op.is_empty() {
                let _ = req.respond(error_response(400, "Missing transform operation"));
                return;
            }
            match app.vault.get_clip_payload(id) {
                Ok(Some(payload)) => {
                    let Some(src_text) = extract_plain_text(&payload) else {
                        let _ = req.respond(error_response(400, "Clip does not contain text"));
                        return;
                    };
                    let transformed = match apply_transform(&src_text, op) {
                        Ok(t) => t,
                        Err(err) => {
                            let _ = req.respond(error_response(400, err));
                            return;
                        }
                    };
                    let saved_item = if save {
                        match app.vault.update_clip_text(id, &transformed) {
                            Ok(summary) => {
                                app.bump_latest_seq();
                                Some(summary)
                            }
                            Err(err) => {
                                let _ = req.respond(error_response(500, err));
                                return;
                            }
                        }
                    } else {
                        None
                    };
                    if paste {
                        let out_payload = ClipPayload {
                            text: Some(transformed.clone()),
                            ..Default::default()
                        };
                        if let Err(err) = trigger_paste_payload(app, &out_payload, true, hide_picker) {
                            let _ = req.respond(error_response(500, err));
                            return;
                        }
                    }
                    let _ = req.respond(json_response(
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "text": transformed,
                            "item": saved_item,
                        }),
                    ));
                }
                Ok(None) => {
                    let _ = req.respond(error_response(404, "Clip not found"));
                }
                Err(err) => {
                    let _ = req.respond(error_response(500, err));
                }
            }
        }
        _ => {
            let _ = req.respond(error_response(404, "Not found"));
        }
    }
}

fn handle_snippet_item_route(app: &Arc<SharedApp>, req: Request, method: Method, rest: &str) {
    let parts: Vec<&str> = rest.split('/').collect();
    let Ok(id) = parts[0].parse::<i64>() else {
        let _ = req.respond(error_response(400, "Invalid snippet ID"));
        return;
    };

    if parts.len() == 1 && method == Method::Delete {
        match app.vault.delete_snippet(id) {
            Ok(_) => {
                let _ = req.respond(json_response(200, &serde_json::json!({ "ok": true })));
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
            }
        }
        return;
    }

    if parts.len() == 2 && method == Method::Post && (parts[1] == "paste" || parts[1] == "copy") {
        let snippet = match app.vault.get_snippet(id) {
            Ok(Some(sn)) => sn,
            Ok(None) => {
                let _ = req.respond(error_response(404, "Snippet not found"));
                return;
            }
            Err(err) => {
                let _ = req.respond(error_response(500, err));
                return;
            }
        };
        let latest_clip = app.vault.latest_text_clip().ok().flatten();
        let expanded = expand_snippet_macros(&snippet.body, latest_clip.as_deref());
        let payload = ClipPayload {
            text: Some(expanded.clone()),
            ..Default::default()
        };

        if parts[1] == "paste" {
            if let Err(err) = trigger_paste_payload(app, &payload, true, true) {
                let _ = req.respond(error_response(500, err));
                return;
            }
            let _ = app.vault.increment_snippet_use(id);
            app.notify_toast(
                "snippet",
                "SNIPPET",
                format!("Pasted snippet: {}", snippet.title),
                truncate_preview(&expanded, 72),
                None,
                2500,
            );
        } else {
            if let Err(err) = write_payload_to_clipboard(&payload, true, &app.self_write) {
                let _ = req.respond(error_response(500, err));
                return;
            }
            let _ = app.vault.increment_snippet_use(id);
        }

        let _ = req.respond(json_response(
            200,
            &serde_json::json!({ "ok": true, "expanded": expanded }),
        ));
        return;
    }

    let _ = req.respond(error_response(404, "Not found"));
}

fn extract_plain_text(payload: &ClipPayload) -> Option<String> {
    if let Some(ref text) = payload.text {
        return Some(text.clone());
    }
    if !payload.files.is_empty() {
        return Some(payload.files.join("\n"));
    }
    None
}

fn anchor_mode_str(mode: AnchorMode) -> &'static str {
    match mode {
        AnchorMode::Center => "center",
        AnchorMode::Cursor => "cursor",
        AnchorMode::BottomRight => "bottom_right",
    }
}

fn truncate_preview(text: &str, max_chars: usize) -> String {
    let single_line = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::new();
    for (idx, ch) in single_line.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn merge_json(target: &mut serde_json::Value, patch: &serde_json::Value) {
    if let (serde_json::Value::Object(dst), serde_json::Value::Object(src)) = (target, patch) {
        for (k, v) in src {
            if v.is_object()
                && dst.get(k).is_some_and(serde_json::Value::is_object)
                && let Some(existing) = dst.get_mut(k)
            {
                merge_json(existing, v);
            } else {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
}

fn read_json_body(req: &mut Request) -> serde_json::Value {
    let mut buf = Vec::new();
    let _ = req.as_reader().take(8 * 1024 * 1024).read_to_end(&mut buf);
    serde_json::from_slice(&buf).unwrap_or(serde_json::Value::Null)
}

fn html_response(html: &str) -> Response<Cursor<Vec<u8>>> {
    let hdr = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
    Response::from_string(html).with_header(hdr)
}

fn json_response(status: u16, body: &impl Serialize) -> Response<Cursor<Vec<u8>>> {
    let data = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    bytes_response(status, b"application/json; charset=utf-8", data, Vec::new())
}

fn error_response(status: u16, message: impl Into<String>) -> Response<Cursor<Vec<u8>>> {
    json_response(
        status,
        &serde_json::json!({ "ok": false, "error": message.into() }),
    )
}

fn bytes_response(
    status: u16,
    content_type: &[u8],
    data: Vec<u8>,
    mut extra_headers: Vec<Header>,
) -> Response<Cursor<Vec<u8>>> {
    let len = data.len();
    extra_headers.insert(0, Header::from_bytes(&b"Content-Type"[..], content_type).unwrap());
    Response::new(
        StatusCode(status),
        extra_headers,
        Cursor::new(data),
        Some(len),
        None,
    )
}

fn url_decode(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len());
    let raw = s.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let Ok(hex) = std::str::from_utf8(&raw[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            bytes.push(val);
            i += 3;
            continue;
        } else if raw[i] == b'+' {
            bytes.push(b' ');
            i += 1;
            continue;
        }
        bytes.push(raw[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).to_string()
}

fn query_param(full_url: &str, key: &str) -> Option<String> {
    let (_, q) = full_url.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(url_decode(v));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_decode_and_query_param_handle_unicode_and_spaces() {
        assert_eq!(url_decode("hello%20world+test"), "hello world test");
        assert_eq!(url_decode("%D9%85%D8%B1%D8%AD%D8%A8%D8%A7"), "مرحبا");
        let url = "/api/clips?q=hello+rust&filter=code&limit=50";
        assert_eq!(query_param(url, "q").as_deref(), Some("hello rust"));
        assert_eq!(query_param(url, "filter").as_deref(), Some("code"));
        assert_eq!(query_param(url, "limit").as_deref(), Some("50"));
        assert_eq!(query_param(url, "missing"), None);
    }

    #[test]
    fn merge_json_updates_only_specified_keys() {
        let mut target = serde_json::json!({
            "max_items": 500,
            "win_v_override": true,
            "anchor_mode": "cursor",
            "blacklisted_processes": ["KeePass.exe"]
        });
        let patch = serde_json::json!({
            "win_v_override": false,
            "anchor_mode": "bottom_right"
        });
        merge_json(&mut target, &patch);
        assert_eq!(target["max_items"], 500);
        assert_eq!(target["win_v_override"], false);
        assert_eq!(target["anchor_mode"], "bottom_right");
        assert_eq!(target["blacklisted_processes"][0], "KeePass.exe");
    }

    #[test]
    fn truncate_preview_collapses_newlines_cleanly() {
        let p = truncate_preview("  line one\n  line two\nline three  ", 16);
        assert_eq!(p, "line one line tw…");
    }

    #[test]
    fn anchor_mode_and_hotkey_state_map_from_config() {
        assert_eq!(anchor_mode_str(AnchorMode::Cursor), "cursor");
        assert_eq!(anchor_mode_str(AnchorMode::BottomRight), "bottom_right");

        let mut cfg = AppConfig::default();
        cfg.win_v_override = false;
        cfg.fallback_hotkey = "Ctrl+Alt+V".to_string();
        cfg.queue_hotkey = "Ctrl+Alt+Q".to_string();

        let hk = hotkey_state_from_config(&cfg);
        assert!(!hk.win_v_override);
        assert_eq!(hk.fallback_hotkey, "Ctrl+Alt+V");
        assert_eq!(hk.queue_hotkey, "Ctrl+Alt+Q");
    }

    #[test]
    fn extract_plain_text_prefers_text_and_falls_back_to_files() {
        let text_payload = ClipPayload {
            text: Some("hello".to_string()),
            files: vec!["C:\\tmp\\a.txt".to_string()],
            ..Default::default()
        };
        assert_eq!(extract_plain_text(&text_payload).as_deref(), Some("hello"));

        let files_payload = ClipPayload {
            files: vec!["C:\\a.png".to_string(), "C:\\b.png".to_string()],
            ..Default::default()
        };
        assert_eq!(
            extract_plain_text(&files_payload).as_deref(),
            Some("C:\\a.png\nC:\\b.png")
        );

        let image_only = ClipPayload {
            image_png: Some(vec![1, 2, 3]),
            ..Default::default()
        };
        assert_eq!(extract_plain_text(&image_only), None);
    }
}
