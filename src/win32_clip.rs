use std::ffi::c_void;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::mem::size_of;
use std::path::Path;
use std::ptr::{copy_nonoverlapping, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, RgbaImage};
use windows::Win32::Foundation::{
    BOOL, CloseHandle, GlobalFree, HANDLE, HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, POINT,
    S_FALSE, S_OK, SIZE, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BI_BITFIELDS, BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, ClientToScreen,
    CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDIBits, GetObjectW, HBITMAP,
    HGDIOBJ,
};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
    GetClipboardOwner, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW,
    RemoveClipboardFormatListener, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows::Win32::System::Threading::{
    AttachThreadInput, GetCurrentThreadId, OpenProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    KEYEVENTF_KEYUP, SendInput, VIRTUAL_KEY, VK_CONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MENU,
    VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SHIFT, VK_V,
};
use windows::Win32::UI::Shell::{
    DROPFILES, DragQueryFileW, HDROP, IShellItemImageFactory, SHCreateItemFromParsingName,
    SIIGBF_BIGGERSIZEOK, SIIGBF_RESIZETOFIT, SIIGBF_THUMBNAILONLY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GUITHREADINFO, GWLP_USERDATA, GetCursorPos, GetForegroundWindow, GetGUIThreadInfo, GetMessageW,
    GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, HMENU,
    HWND_MESSAGE, IsIconic, IsWindow, MSG, RegisterClassExW, SW_RESTORE, SetForegroundWindow,
    SetWindowLongPtrW, ShowWindow, TranslateMessage, UnregisterClassW, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_CLIPBOARDUPDATE, WM_DESTROY, WNDCLASSEXW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::vault::{
    ClipKind, ClipPayload, FilePreviewInfo, classify_text, make_preview, sha256_hex,
};

const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const CF_DIBV5: u32 = 17;
const BI_ALPHABITFIELDS: u32 = 6;

const CLIPBOARD_OPEN_RETRIES: usize = 5;
const CLIPBOARD_RETRY_SLEEP_MS: u64 = 15;
const THUMBNAIL_MAX_WIDTH: u32 = 320;
const SELF_WRITE_HASH_WINDOW: Duration = Duration::from_millis(1500);
const SELF_WRITE_MULTI_WINDOW: Duration = Duration::from_millis(350);
const MAX_IMAGE_DIM: u32 = 32768;
const MAX_IMAGE_PIXELS: u64 = 100_000_000;

static LISTENER_CLASS_SEQ: AtomicUsize = AtomicUsize::new(1);

#[derive(Debug, Clone)]
pub struct CapturedClipboard {
    pub kind: ClipKind,
    pub sha256: String,
    pub preview: String,
    pub payload: ClipPayload,
    pub source_app: String,
    pub source_title: String,
    pub image_width: Option<u32>,
    pub image_height: Option<u32>,
    pub color_hex: Option<String>,
    pub domain: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ClipboardEvent {
    Captured(CapturedClipboard),
    SkippedSensitive {
        reason: String,
        source_app: String,
    },
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CaretAnchor {
    pub x: i32,
    pub y: i32,
    pub from_caret: bool,
}

#[derive(Debug, Default)]
struct SelfWriteInner {
    expected_sha256: String,
    armed_at: Option<Instant>,
    multi_format: bool,
}

/// Thread-safe state tracking recent self-writes by Rusty Clips so `WM_CLIPBOARDUPDATE`
/// suppresses duplicate re-capture.
pub struct SelfWriteState {
    inner: Mutex<SelfWriteInner>,
}

impl Default for SelfWriteState {
    fn default() -> Self {
        Self::new()
    }
}

impl SelfWriteState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SelfWriteInner::default()),
        }
    }

    pub fn arm(&self, expected_sha256: &str) {
        self.arm_with_kind(expected_sha256, false);
    }

    fn arm_with_kind(&self, expected_sha256: &str, multi_format: bool) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.expected_sha256 = expected_sha256.to_string();
        guard.armed_at = Some(Instant::now());
        guard.multi_format = multi_format;
    }

    pub fn should_ignore(&self, sha256: &str) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(armed_at) = guard.armed_at else {
            return false;
        };
        let elapsed = armed_at.elapsed();
        if guard.multi_format && elapsed <= SELF_WRITE_MULTI_WINDOW {
            return true;
        }
        elapsed <= SELF_WRITE_HASH_WINDOW && guard.expected_sha256 == sha256
    }
}

// ============================================================================
// RAII Guards for Win32 Handles & Memory
// ============================================================================

/// RAII guard for `OpenClipboard` / `CloseClipboard`.
struct ClipboardGuard;

impl ClipboardGuard {
    fn open(hwnd: HWND) -> Result<Self, String> {
        let mut last_err = String::new();
        for attempt in 0..CLIPBOARD_OPEN_RETRIES {
            match unsafe { OpenClipboard(hwnd) } {
                Ok(()) => return Ok(Self),
                Err(err) => {
                    last_err = err.to_string();
                    if attempt + 1 < CLIPBOARD_OPEN_RETRIES {
                        thread::sleep(Duration::from_millis(CLIPBOARD_RETRY_SLEEP_MS));
                    }
                }
            }
        }
        Err(format!(
            "OpenClipboard failed after {CLIPBOARD_OPEN_RETRIES} retries: {last_err}"
        ))
    }
}

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

/// RAII guard for `GlobalLock` / `GlobalUnlock`.
struct GlobalLockGuard {
    hmem: HGLOBAL,
    ptr: *mut c_void,
}

impl GlobalLockGuard {
    fn lock(hmem: HGLOBAL) -> Result<Self, String> {
        if hmem.is_invalid() {
            return Err("cannot lock invalid HGLOBAL".to_string());
        }
        let ptr = unsafe { GlobalLock(hmem) };
        if ptr.is_null() {
            return Err("GlobalLock returned null".to_string());
        }
        Ok(Self { hmem, ptr })
    }

    fn as_bytes(&self, len: usize) -> &[u8] {
        if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr as *const u8, len) }
        }
    }

    fn as_mut_bytes(&mut self, len: usize) -> &mut [u8] {
        if len == 0 {
            &mut []
        } else {
            unsafe { std::slice::from_raw_parts_mut(self.ptr as *mut u8, len) }
        }
    }
}

impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = GlobalUnlock(self.hmem);
        }
    }
}

/// RAII guard owning an allocated `HGLOBAL` until `SetClipboardData` takes ownership.
struct OwnedHGlobal {
    hmem: Option<HGLOBAL>,
}

impl OwnedHGlobal {
    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let alloc_size = bytes.len().max(1);
        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, alloc_size) }
            .map_err(|e| format!("GlobalAlloc({alloc_size}) failed: {e}"))?;
        let guard = Self { hmem: Some(hmem) };
        if !bytes.is_empty() {
            let mut lock = GlobalLockGuard::lock(hmem)?;
            lock.as_mut_bytes(bytes.len()).copy_from_slice(bytes);
        }
        Ok(guard)
    }

    fn as_handle(&self) -> HANDLE {
        HANDLE(self.hmem.map(|h| h.0).unwrap_or(null_mut()))
    }

    fn release_to_clipboard(&mut self) {
        self.hmem = None;
    }
}

impl Drop for OwnedHGlobal {
    fn drop(&mut self) {
        if let Some(hmem) = self.hmem.take() {
            if !hmem.is_invalid() {
                unsafe {
                    // Win32 GlobalFree returns NULL on success, which windows-rs maps to Err.
                    let _ = GlobalFree(hmem);
                }
            }
        }
    }
}

/// RAII guard for a Win32 process `HANDLE`.
struct ProcessHandleGuard(HANDLE);

impl ProcessHandleGuard {
    fn open_query_limited(pid: u32) -> Option<Self> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        if handle.is_invalid() {
            None
        } else {
            Some(Self(handle))
        }
    }
}

impl Drop for ProcessHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = HANDLE::default();
        }
    }
}

/// RAII guard for `AddClipboardFormatListener` / `RemoveClipboardFormatListener`.
struct ClipboardListenerGuard(HWND);

impl ClipboardListenerGuard {
    fn attach(hwnd: HWND) -> Result<Self, String> {
        unsafe { AddClipboardFormatListener(hwnd) }
            .map_err(|e| format!("AddClipboardFormatListener failed: {e}"))?;
        Ok(Self(hwnd))
    }
}

impl Drop for ClipboardListenerGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = RemoveClipboardFormatListener(self.0);
            }
        }
    }
}

/// RAII guard for a hidden `HWND_MESSAGE` window and its registered class.
struct MessageWindowGuard {
    hwnd: HWND,
    class_name_w: Vec<u16>,
    hinstance: HINSTANCE,
}

impl Drop for MessageWindowGuard {
    fn drop(&mut self) {
        if !self.hwnd.0.is_null() {
            unsafe {
                let _ = SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(self.hwnd);
            }
            self.hwnd = HWND::default();
        }
        if !self.class_name_w.is_empty() {
            unsafe {
                let _ = UnregisterClassW(PCWSTR(self.class_name_w.as_ptr()), self.hinstance);
            }
        }
    }
}

/// RAII guard for `AttachThreadInput` pair.
struct ThreadInputGuard {
    from_tid: u32,
    to_tid: u32,
    attached: bool,
}

impl ThreadInputGuard {
    fn attach(from_tid: u32, to_tid: u32) -> Self {
        let attached = if from_tid != 0 && to_tid != 0 && from_tid != to_tid {
            unsafe { AttachThreadInput(from_tid, to_tid, true).as_bool() }
        } else {
            false
        };
        Self {
            from_tid,
            to_tid,
            attached,
        }
    }
}

impl Drop for ThreadInputGuard {
    fn drop(&mut self) {
        if self.attached {
            unsafe {
                let _ = AttachThreadInput(self.from_tid, self.to_tid, false);
            }
        }
    }
}

// ============================================================================
// Clipboard Listener Thread (Message-Only Window + WM_CLIPBOARDUPDATE)
// ============================================================================

struct ClipboardFormats {
    png: u32,
    html: u32,
    rtf: u32,
    exclude_monitor: u32,
    viewer_ignore: u32,
    can_history: u32,
}

impl ClipboardFormats {
    fn register_all() -> Self {
        Self {
            png: register_format("PNG"),
            html: register_format("HTML Format"),
            rtf: register_format("Rich Text Format"),
            exclude_monitor: register_format("ExcludeClipboardContentFromMonitorProcessing"),
            viewer_ignore: register_format("Clipboard Viewer Ignore"),
            can_history: register_format("CanIncludeInClipboardHistory"),
        }
    }
}

struct ListenerContext {
    paused: Arc<AtomicBool>,
    privacy_auto_skip: Arc<AtomicBool>,
    blacklist: Arc<Mutex<Vec<String>>>,
    self_write: Arc<SelfWriteState>,
    formats: ClipboardFormats,
    on_event: Box<dyn Fn(ClipboardEvent) + Send>,
}

pub fn start_clipboard_listener(
    paused: Arc<AtomicBool>,
    privacy_auto_skip: Arc<AtomicBool>,
    blacklist: Arc<Mutex<Vec<String>>>,
    self_write: Arc<SelfWriteState>,
    on_event: impl Fn(ClipboardEvent) + Send + 'static,
) {
    let _ = thread::Builder::new()
        .name("win32-clipboard-listener".to_string())
        .spawn(move || {
            run_clipboard_listener(paused, privacy_auto_skip, blacklist, self_write, on_event);
        });
}

fn run_clipboard_listener(
    paused: Arc<AtomicBool>,
    privacy_auto_skip: Arc<AtomicBool>,
    blacklist: Arc<Mutex<Vec<String>>>,
    self_write: Arc<SelfWriteState>,
    on_event: impl Fn(ClipboardEvent) + Send + 'static,
) {
    let seq = LISTENER_CLASS_SEQ.fetch_add(1, Ordering::Relaxed);
    let class_name_w = to_wide_null(&format!("RustyClipsClipboardListener_{seq}"));
    let title_w = to_wide_null("RustyClipsClipboardListener");

    let hinstance = unsafe { GetModuleHandleW(PCWSTR::null()) }
        .map(|m| HINSTANCE(m.0))
        .unwrap_or_default();

    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(clipboard_wnd_proc),
        hInstance: hinstance,
        lpszClassName: PCWSTR(class_name_w.as_ptr()),
        ..Default::default()
    };

    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        eprintln!("[rusty-clips][win32_clip] RegisterClassExW failed for clipboard listener");
        return;
    }

    let hwnd = match unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            HMENU::default(),
            hinstance,
            None,
        )
    } {
        Ok(h) if !h.0.is_null() => h,
        Ok(_) => {
            unsafe {
                let _ = UnregisterClassW(PCWSTR(class_name_w.as_ptr()), hinstance);
            }
            eprintln!("[rusty-clips][win32_clip] CreateWindowExW returned null HWND");
            return;
        }
        Err(err) => {
            unsafe {
                let _ = UnregisterClassW(PCWSTR(class_name_w.as_ptr()), hinstance);
            }
            eprintln!("[rusty-clips][win32_clip] CreateWindowExW failed: {err}");
            return;
        }
    };

    let window_guard = MessageWindowGuard {
        hwnd,
        class_name_w,
        hinstance,
    };

    let mut ctx = ListenerContext {
        paused,
        privacy_auto_skip,
        blacklist,
        self_write,
        formats: ClipboardFormats::register_all(),
        on_event: Box::new(on_event),
    };

    unsafe {
        SetWindowLongPtrW(
            window_guard.hwnd,
            GWLP_USERDATA,
            (&mut ctx as *mut ListenerContext) as isize,
        );
    }

    let _listener_guard = match ClipboardListenerGuard::attach(window_guard.hwnd) {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("[rusty-clips][win32_clip] {err}");
            return;
        }
    };

    let mut msg = MSG::default();
    loop {
        let ret = unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) };
        if ret.0 <= 0 {
            break;
        }
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

unsafe extern "system" fn clipboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut ListenerContext;
            if !ptr.is_null() {
                let ctx = unsafe { &*ptr };
                handle_clipboard_update(hwnd, ctx);
            }
            LRESULT(0)
        }
        WM_DESTROY => LRESULT(0),
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn handle_clipboard_update(hwnd: HWND, ctx: &ListenerContext) {
    if ctx.paused.load(Ordering::Relaxed) {
        return;
    }

    let (source_app, source_title) = resolve_source_context();

    if !source_app.is_empty() {
        let matched = ctx
            .blacklist
            .lock()
            .map(|list| is_app_blacklisted(&source_app, &list))
            .unwrap_or(false);
        if matched {
            (ctx.on_event)(ClipboardEvent::SkippedSensitive {
                reason: "Blacklisted application".to_string(),
                source_app,
            });
            return;
        }
    }

    let mut captured = {
        let _clip = match ClipboardGuard::open(hwnd) {
            Ok(g) => g,
            Err(err) => {
                eprintln!("[rusty-clips][win32_clip] {err}");
                return;
            }
        };

        if ctx.privacy_auto_skip.load(Ordering::Relaxed) && is_sensitive_clipboard(&ctx.formats) {
            (ctx.on_event)(ClipboardEvent::SkippedSensitive {
                reason: "Protected/password manager clipboard format".to_string(),
                source_app,
            });
            return;
        }

        let Some(captured) = capture_open_clipboard(&ctx.formats, source_app, source_title) else {
            return;
        };
        captured
    };

    if ctx.self_write.should_ignore(&captured.sha256) {
        return;
    }

    enrich_captured_clipboard(&mut captured);

    (ctx.on_event)(ClipboardEvent::Captured(captured));
}

fn enrich_captured_clipboard(captured: &mut CapturedClipboard) {
    if captured.kind == ClipKind::Files && !captured.payload.files.is_empty() {
        let file_meta: Vec<FilePreviewInfo> = captured
            .payload
            .files
            .iter()
            .take(32)
            .map(|p| extract_file_preview_info(p))
            .collect();
        let primary_path = captured.payload.files[0].clone();
        captured.payload.file_meta = file_meta;
        if captured.payload.thumbnail_png.is_none() {
            captured.payload.thumbnail_png = extract_file_thumbnail_png(&primary_path);
        }
    } else if captured.kind == ClipKind::Url
        && let Some(ref url) = captured.payload.text
    {
        let (site, title) = crate::link_preview::instant_link_hint(url);
        if captured.payload.link_site.is_none() {
            captured.payload.link_site = site;
        }
        if captured.payload.link_title.is_none() {
            captured.payload.link_title = title;
        }
    }
}

fn extract_file_preview_info(path_str: &str) -> FilePreviewInfo {
    let path = Path::new(path_str);
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path_str)
        .to_string();
    let meta = std::fs::metadata(path).ok();
    let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
    let size_bytes = meta
        .as_ref()
        .filter(|m| m.is_file())
        .map_or(0, |m| m.len());
    let ext = if is_dir {
        "FOLDER".to_string()
    } else {
        path.extension()
            .and_then(|s| s.to_str())
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_default()
    };

    let pdf_pages = if !is_dir && ext == "PDF" {
        estimate_pdf_pages_from_file(path)
    } else {
        None
    };

    let text_excerpt = if !is_dir && is_text_preview_ext(&ext) && size_bytes > 0 {
        read_text_file_excerpt(path, 1536, 260)
    } else {
        None
    };

    FilePreviewInfo {
        path: path_str.to_string(),
        name,
        ext,
        size_bytes,
        is_dir,
        pdf_pages,
        text_excerpt,
    }
}

fn is_text_preview_ext(ext: &str) -> bool {
    matches!(
        ext,
        "TXT"
            | "MD"
            | "JSON"
            | "TOML"
            | "YAML"
            | "YML"
            | "CSV"
            | "LOG"
            | "RS"
            | "TS"
            | "TSX"
            | "JS"
            | "JSX"
            | "PY"
            | "HTML"
            | "CSS"
            | "SQL"
            | "XML"
            | "INI"
            | "SH"
            | "PS1"
            | "ENV"
            | "C"
            | "CPP"
            | "H"
            | "GO"
            | "JAVA"
    )
}

fn read_text_file_excerpt(path: &Path, read_cap: usize, max_chars: usize) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; read_cap];
    let n = f.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    buf.truncate(n);
    // Reject binary files containing NUL bytes.
    if buf.contains(&0) {
        return None;
    }
    let mut valid_len = buf.len();
    while valid_len > 0 && std::str::from_utf8(&buf[..valid_len]).is_err() {
        valid_len -= 1;
        if buf.len() - valid_len > 4 {
            return None;
        }
    }
    let text = std::str::from_utf8(&buf[..valid_len]).ok()?;
    let snippet = make_preview(text, max_chars);
    if snippet.is_empty() {
        None
    } else {
        Some(snippet)
    }
}

fn estimate_pdf_pages_from_file(path: &Path) -> Option<u32> {
    let mut f = File::open(path).ok()?;
    let file_len = f.metadata().ok()?.len();
    let chunk_size: usize = 128 * 1024;
    let mut combined = Vec::new();

    if file_len <= (chunk_size as u64) * 2 {
        let mut all = Vec::with_capacity(file_len as usize);
        f.read_to_end(&mut all).ok()?;
        combined = all;
    } else {
        let mut head = vec![0u8; chunk_size];
        let nh = f.read(&mut head).ok()?;
        head.truncate(nh);
        combined.extend_from_slice(&head);

        let tail_start = file_len.saturating_sub(chunk_size as u64);
        f.seek(SeekFrom::Start(tail_start)).ok()?;
        let mut tail = vec![0u8; chunk_size];
        let nt = f.read(&mut tail).ok()?;
        tail.truncate(nt);
        combined.extend_from_slice(&tail);
    }

    estimate_pdf_pages_from_bytes(&combined)
}

fn estimate_pdf_pages_from_bytes(bytes: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(bytes);
    let mut max_count: Option<u32> = None;

    for (idx, _) in text.match_indices("/Type") {
        let window_end = (idx + 180).min(text.len());
        let win = &text[idx..window_end];
        let after_type = win["/Type".len()..].trim_start();
        if after_type.starts_with("/Pages") {
            if let Some(c_idx) = win.find("/Count") {
                let digits: String = win[c_idx + "/Count".len()..]
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(n) = digits.parse::<u32>()
                    && n > 0
                {
                    max_count = Some(max_count.map_or(n, |cur| cur.max(n)));
                }
            }
        }
    }

    if max_count.is_some() {
        return max_count;
    }

    // Fallback: count individual `/Type /Page` leaf declarations when /Pages wasn't near head/tail.
    let mut page_objs = 0u32;
    for (idx, _) in text.match_indices("/Type") {
        let window_end = (idx + 28).min(text.len());
        let after_type = text[idx + "/Type".len()..window_end].trim_start();
        if after_type.starts_with("/Page") && !after_type.starts_with("/Pages") {
            page_objs += 1;
        }
    }
    if page_objs > 0 { Some(page_objs) } else { None }
}

fn extract_file_thumbnail_png(path_str: &str) -> Option<Vec<u8>> {
    let path = Path::new(path_str);
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // Fast path for standard raster images (avoids shell cache misses on newly saved files).
    if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "bmp" | "gif")
        && let Ok(meta) = std::fs::metadata(path)
        && meta.is_file()
        && meta.len() <= 20 * 1024 * 1024
        && let Ok(img) = image::open(path)
    {
        let (w, h) = (img.width(), img.height());
        if w > 0 && h > 0 {
            let thumb = if w > 256 || h > 256 {
                img.resize(256, 256, FilterType::Triangle)
            } else {
                img
            };
            if let Ok(png) = encode_png(&thumb) {
                return Some(png);
            }
        }
    }

    extract_shell_thumbnail_png(path_str)
}

fn extract_shell_thumbnail_png(path_str: &str) -> Option<Vec<u8>> {
    struct CoInitGuard(bool);
    impl Drop for CoInitGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }
    struct HBitmapGuard(HBITMAP);
    impl Drop for HBitmapGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(self.0.0));
                }
            }
        }
    }
    struct DcGuard(windows::Win32::Graphics::Gdi::HDC);
    impl Drop for DcGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                unsafe {
                    let _ = DeleteDC(self.0);
                }
            }
        }
    }

    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let _co_guard = CoInitGuard(hr == S_OK || hr == S_FALSE);

    let wide: Vec<u16> = path_str.encode_utf16().chain(std::iter::once(0)).collect();
    let factory: IShellItemImageFactory =
        unsafe { SHCreateItemFromParsingName(PCWSTR(wide.as_ptr()), None) }.ok()?;

    let size = SIZE { cx: 256, cy: 256 };
    let hbm = unsafe {
        factory
            .GetImage(size, SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK)
            .or_else(|_| factory.GetImage(SIZE { cx: 160, cy: 160 }, SIIGBF_RESIZETOFIT | SIIGBF_BIGGERSIZEOK))
    }
    .ok()?;
    let _hbm_guard = HBitmapGuard(hbm);

    let mut bm = BITMAP::default();
    if unsafe {
        GetObjectW(
            HGDIOBJ(hbm.0),
            size_of::<BITMAP>() as i32,
            Some((&raw mut bm).cast()),
        )
    } == 0
    {
        return None;
    }

    let width = u32::try_from(bm.bmWidth).ok()?;
    let height = u32::try_from(bm.bmHeight.abs()).ok()?;
    if width == 0 || height == 0 || width > 2048 || height > 2048 {
        return None;
    }

    let hdc = unsafe { CreateCompatibleDC(None) };
    if hdc.0.is_null() {
        return None;
    }
    let _dc_guard = DcGuard(hdc);

    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: width as i32,
        biHeight: -(height as i32), // top-down
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        ..Default::default()
    };

    let byte_len = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
    let mut bgra = vec![0u8; byte_len];
    let rows = unsafe {
        GetDIBits(
            hdc,
            hbm,
            0,
            height,
            Some(bgra.as_mut_ptr().cast()),
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if rows == 0 {
        return None;
    }

    let all_zero_alpha = bgra.chunks_exact(4).all(|px| px[3] == 0);
    let mut rgba = Vec::with_capacity(byte_len);
    for px in bgra.chunks_exact(4) {
        let a = if all_zero_alpha { 255 } else { px[3] };
        rgba.push(px[2]);
        rgba.push(px[1]);
        rgba.push(px[0]);
        rgba.push(a);
    }

    let img = RgbaImage::from_raw(width, height, rgba)?;
    encode_png(&DynamicImage::ImageRgba8(img)).ok()
}

fn is_sensitive_clipboard(formats: &ClipboardFormats) -> bool {
    if formats.exclude_monitor != 0
        && unsafe { IsClipboardFormatAvailable(formats.exclude_monitor) }.is_ok()
    {
        return true;
    }
    if formats.viewer_ignore != 0
        && unsafe { IsClipboardFormatAvailable(formats.viewer_ignore) }.is_ok()
    {
        return true;
    }
    if formats.can_history != 0 && unsafe { IsClipboardFormatAvailable(formats.can_history) }.is_ok()
    {
        if let Some(bytes) = read_clipboard_raw_bytes(formats.can_history) {
            if bytes.len() >= 4 {
                let flag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                if flag == 0 {
                    return true;
                }
            }
        }
    }
    false
}

fn capture_open_clipboard(
    formats: &ClipboardFormats,
    source_app: String,
    source_title: String,
) -> Option<CapturedClipboard> {
    // 1. Images: "PNG" -> CF_DIBV5 (17) -> CF_DIB (8)
    if let Some(captured) = try_capture_image(formats.png, &source_app, &source_title) {
        return Some(captured);
    }

    // 2. Files: CF_HDROP (15)
    if unsafe { IsClipboardFormatAvailable(CF_HDROP) }.is_ok() {
        let files = read_clipboard_hdrop();
        if !files.is_empty() {
            let sha256 = files_sha256(&files);
            let preview = format_files_preview(&files);
            return Some(CapturedClipboard {
                kind: ClipKind::Files,
                sha256,
                preview,
                payload: ClipPayload {
                    files,
                    ..Default::default()
                },
                source_app,
                source_title,
                image_width: None,
                image_height: None,
                color_hex: None,
                domain: None,
            });
        }
    }

    // 3. Text / Rich Text: CF_UNICODETEXT (13), "HTML Format", "Rich Text Format"
    let unicode_text = if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_ok() {
        read_clipboard_unicode_text()
    } else {
        None
    };

    let html = if formats.html != 0 && unsafe { IsClipboardFormatAvailable(formats.html) }.is_ok() {
        read_clipboard_utf8_text(formats.html)
    } else {
        None
    };

    let rtf = if formats.rtf != 0 && unsafe { IsClipboardFormatAvailable(formats.rtf) }.is_ok() {
        read_clipboard_utf8_text(formats.rtf)
    } else {
        None
    };

    let text = match unicode_text {
        Some(t) => t,
        None => {
            if let Some(ref html_raw) = html {
                extract_plain_text_from_cf_html(html_raw)
            } else {
                return None;
            }
        }
    };

    if text.is_empty() && html.is_none() && rtf.is_none() {
        return None;
    }

    let (kind, color_hex, domain) = classify_text(&text);
    let preview = make_preview(&text, 280);
    let sha256 = sha256_hex(text.as_bytes());

    Some(CapturedClipboard {
        kind,
        sha256,
        preview,
        payload: ClipPayload {
            text: Some(text),
            html,
            rtf,
            ..Default::default()
        },
        source_app,
        source_title,
        image_width: None,
        image_height: None,
        color_hex,
        domain,
    })
}

fn try_capture_image(
    png_fmt: u32,
    source_app: &str,
    source_title: &str,
) -> Option<CapturedClipboard> {
    if png_fmt != 0 && unsafe { IsClipboardFormatAvailable(png_fmt) }.is_ok() {
        if let Some(png_bytes) = read_clipboard_raw_bytes(png_fmt) {
            if let Ok(dyn_img) = image::load_from_memory_with_format(&png_bytes, ImageFormat::Png) {
                if let Ok(captured) =
                    build_captured_image(dyn_img, Some(png_bytes), source_app, source_title)
                {
                    return Some(captured);
                }
            }
        }
    }

    for dib_fmt in [CF_DIBV5, CF_DIB] {
        if unsafe { IsClipboardFormatAvailable(dib_fmt) }.is_ok() {
            if let Some(dib_bytes) = read_clipboard_raw_bytes(dib_fmt) {
                if let Ok(dyn_img) = decode_dib_to_dynamic_image(&dib_bytes) {
                    if let Ok(captured) =
                        build_captured_image(dyn_img, None, source_app, source_title)
                    {
                        return Some(captured);
                    }
                }
            }
        }
    }

    None
}

fn build_captured_image(
    dyn_img: DynamicImage,
    original_png: Option<Vec<u8>>,
    source_app: &str,
    source_title: &str,
) -> Result<CapturedClipboard, String> {
    let width = dyn_img.width();
    let height = dyn_img.height();

    let image_png = match original_png {
        Some(bytes) => bytes,
        None => encode_png(&dyn_img)?,
    };

    let thumb_img = if width > THUMBNAIL_MAX_WIDTH {
        let target_h = ((height as u64 * THUMBNAIL_MAX_WIDTH as u64) / (width as u64).max(1))
            .max(1) as u32;
        dyn_img.resize(THUMBNAIL_MAX_WIDTH, target_h, FilterType::Triangle)
    } else {
        dyn_img
    };
    let thumbnail_png = encode_png(&thumb_img)?;

    let sha256 = sha256_hex(&image_png);
    let preview = format!("Image {width}×{height}");

    Ok(CapturedClipboard {
        kind: ClipKind::Image,
        sha256,
        preview,
        payload: ClipPayload {
            image_png: Some(image_png),
            thumbnail_png: Some(thumbnail_png),
            ..Default::default()
        },
        source_app: source_app.to_string(),
        source_title: source_title.to_string(),
        image_width: Some(width),
        image_height: Some(height),
        color_hex: None,
        domain: None,
    })
}

fn encode_png(img: &DynamicImage) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .map_err(|e| format!("PNG encode failed: {e}"))?;
    Ok(out)
}

// ============================================================================
// Clipboard Low-Level Readers
// ============================================================================

fn read_clipboard_raw_bytes(format: u32) -> Option<Vec<u8>> {
    let handle = unsafe { GetClipboardData(format) }.ok()?;
    if handle.is_invalid() {
        return None;
    }
    let hmem = HGLOBAL(handle.0);
    let size = unsafe { GlobalSize(hmem) };
    if size == 0 {
        return None;
    }
    let lock = GlobalLockGuard::lock(hmem).ok()?;
    Some(lock.as_bytes(size).to_vec())
}

fn read_clipboard_unicode_text() -> Option<String> {
    let handle = unsafe { GetClipboardData(CF_UNICODETEXT) }.ok()?;
    if handle.is_invalid() {
        return None;
    }
    let hmem = HGLOBAL(handle.0);
    let byte_len = unsafe { GlobalSize(hmem) };
    if byte_len < 2 {
        return None;
    }
    let lock = GlobalLockGuard::lock(hmem).ok()?;
    let bytes = lock.as_bytes(byte_len);

    let mut units = Vec::with_capacity(byte_len / 2);
    for pair in bytes.chunks_exact(2) {
        let ch = u16::from_le_bytes([pair[0], pair[1]]);
        if ch == 0 {
            break;
        }
        units.push(ch);
    }
    Some(String::from_utf16_lossy(&units))
}

fn read_clipboard_utf8_text(format: u32) -> Option<String> {
    let bytes = read_clipboard_raw_bytes(format)?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    let s = String::from_utf8_lossy(&bytes[..end]).into_owned();
    if s.is_empty() { None } else { Some(s) }
}

fn read_clipboard_hdrop() -> Vec<String> {
    let Ok(handle) = (unsafe { GetClipboardData(CF_HDROP) }) else {
        return Vec::new();
    };
    if handle.is_invalid() {
        return Vec::new();
    }
    let hdrop = HDROP(handle.0);
    let count = unsafe { DragQueryFileW(hdrop, u32::MAX, None) };
    let mut files = Vec::with_capacity(count as usize);
    for i in 0..count {
        let char_len = unsafe { DragQueryFileW(hdrop, i, None) };
        if char_len == 0 {
            continue;
        }
        let mut buf = vec![0u16; char_len as usize + 1];
        let written = unsafe { DragQueryFileW(hdrop, i, Some(&mut buf)) };
        if written > 0 {
            files.push(String::from_utf16_lossy(&buf[..written as usize]));
        }
    }
    files
}

// ============================================================================
// Source Process & Window Resolution + Blacklist
// ============================================================================

fn resolve_source_context() -> (String, String) {
    let owner = unsafe { GetClipboardOwner() }.ok().filter(|h| !h.0.is_null());
    let fg = {
        let h = unsafe { GetForegroundWindow() };
        (!h.0.is_null()).then_some(h)
    };

    let (mut app, mut title) = match owner {
        Some(hwnd) => (process_name_for_hwnd(hwnd), window_title_for_hwnd(hwnd)),
        None => (String::new(), String::new()),
    };

    if let Some(fg_hwnd) = fg {
        let fg_app = process_name_for_hwnd(fg_hwnd);
        if app.is_empty() {
            app = fg_app;
            if title.is_empty() {
                title = window_title_for_hwnd(fg_hwnd);
            }
        } else if title.is_empty() && (fg_app.is_empty() || fg_app.eq_ignore_ascii_case(&app)) {
            title = window_title_for_hwnd(fg_hwnd);
        }
    }

    (app, title)
}

fn process_name_for_hwnd(hwnd: HWND) -> String {
    let mut pid: u32 = 0;
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
    }
    if pid == 0 {
        return String::new();
    }
    let Some(proc_guard) = ProcessHandleGuard::open_query_limited(pid) else {
        return String::new();
    };
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            proc_guard.0,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    if ok.is_err() || len == 0 {
        return String::new();
    }
    let full_path = String::from_utf16_lossy(&buf[..len as usize]);
    Path::new(&full_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&full_path)
        .to_string()
}

fn window_title_for_hwnd(hwnd: HWND) -> String {
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; len as usize + 1];
    let written = unsafe { GetWindowTextW(hwnd, &mut buf) };
    if written <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..written as usize])
}

fn is_app_blacklisted(source_app: &str, blacklist: &[String]) -> bool {
    let app_lower = source_app.trim().to_ascii_lowercase();
    if app_lower.is_empty() {
        return false;
    }
    let app_stem = app_lower.strip_suffix(".exe").unwrap_or(&app_lower);

    blacklist.iter().any(|entry| {
        let entry_lower = entry.trim().to_ascii_lowercase();
        if entry_lower.is_empty() {
            return false;
        }
        let entry_stem = entry_lower.strip_suffix(".exe").unwrap_or(&entry_lower);
        app_lower == entry_lower || app_stem == entry_stem
    })
}

// ============================================================================
// Foreground Context & Caret Anchor
// ============================================================================

/// Return a friendly display name for the process owning `hwnd` (e.g. `VS Code`, `Chrome`, `Explorer`).
pub fn window_process_label(hwnd: isize) -> String {
    if hwnd == 0 {
        return String::new();
    }
    let raw = process_name_for_hwnd(HWND(hwnd as *mut c_void));
    let stem = raw.trim().strip_suffix(".exe").or_else(|| raw.trim().strip_suffix(".EXE")).unwrap_or(raw.trim());
    match stem.to_ascii_lowercase().as_str() {
        "" => String::new(),
        "code" => "VS Code".to_string(),
        "explorer" => "Explorer".to_string(),
        "chrome" => "Chrome".to_string(),
        "msedge" => "Edge".to_string(),
        "firefox" => "Firefox".to_string(),
        "windowsterminal" => "Terminal".to_string(),
        "notepad" => "Notepad".to_string(),
        "winword" => "Word".to_string(),
        "excel" => "Excel".to_string(),
        _ => stem.to_string(),
    }
}

pub fn capture_foreground_context(ignored_hwnds: &[isize]) -> (isize, CaretAnchor) {
    let fg = unsafe { GetForegroundWindow() };
    let fg_raw = fg.0 as isize;
    let valid_fg = !fg.0.is_null() && !ignored_hwnds.contains(&fg_raw);
    let target_hwnd = if valid_fg { fg_raw } else { 0 };

    if valid_fg {
        let fg_tid = unsafe { GetWindowThreadProcessId(fg, None) };
        if fg_tid != 0 {
            let mut gti = GUITHREADINFO {
                cbSize: size_of::<GUITHREADINFO>() as u32,
                ..Default::default()
            };
            if unsafe { GetGUIThreadInfo(fg_tid, &mut gti) }.is_ok()
                && !gti.hwndCaret.0.is_null()
            {
                let rc = gti.rcCaret;
                let non_empty = rc.right > rc.left || rc.bottom > rc.top;
                let non_zero = !(rc.left == 0 && rc.top == 0 && rc.right == 0 && rc.bottom == 0);
                if non_empty && non_zero {
                    let mut pt = POINT {
                        x: rc.left,
                        y: rc.bottom,
                    };
                    if unsafe { ClientToScreen(gti.hwndCaret, &mut pt) }.as_bool() {
                        return (
                            target_hwnd,
                            CaretAnchor {
                                x: pt.x,
                                y: pt.y,
                                from_caret: true,
                            },
                        );
                    }
                }
            }
        }
    }

    let mut cursor = POINT::default();
    if unsafe { GetCursorPos(&mut cursor) }.is_ok() {
        return (
            target_hwnd,
            CaretAnchor {
                x: cursor.x,
                y: cursor.y,
                from_caret: false,
            },
        );
    }

    (target_hwnd, CaretAnchor::default())
}

// ============================================================================
// Write Payload Back to Clipboard
// ============================================================================

pub fn write_payload_to_clipboard(
    payload: &ClipPayload,
    plain_only: bool,
    self_write: &SelfWriteState,
) -> Result<(), String> {
    if !plain_only {
        if let Some(ref png_bytes) = payload.image_png {
            let dib_bytes = png_to_32bpp_dib(png_bytes)?;
            let sha = sha256_hex(png_bytes);
            self_write.arm_with_kind(&sha, true);

            let png_fmt = register_format("PNG");
            let mut h_png = OwnedHGlobal::from_bytes(png_bytes)?;
            let mut h_dib = OwnedHGlobal::from_bytes(&dib_bytes)?;

            let _clip = ClipboardGuard::open(HWND::default())?;
            unsafe { EmptyClipboard() }.map_err(|e| format!("EmptyClipboard failed: {e}"))?;

            if png_fmt != 0 {
                unsafe { SetClipboardData(png_fmt, h_png.as_handle()) }
                    .map_err(|e| format!("SetClipboardData(PNG) failed: {e}"))?;
                h_png.release_to_clipboard();
            }

            unsafe { SetClipboardData(CF_DIB, h_dib.as_handle()) }
                .map_err(|e| format!("SetClipboardData(CF_DIB) failed: {e}"))?;
            h_dib.release_to_clipboard();
            return Ok(());
        }

        if !payload.files.is_empty() {
            let sha = files_sha256(&payload.files);
            let has_text = payload.text.as_ref().is_some_and(|t| !t.is_empty());
            self_write.arm_with_kind(&sha, has_text);

            let drop_bytes = build_dropfiles_blob(&payload.files);
            let mut h_drop = OwnedHGlobal::from_bytes(&drop_bytes)?;
            let mut h_text = if let Some(ref text) = payload.text {
                if !text.is_empty() {
                    Some(OwnedHGlobal::from_bytes(&encode_utf16_bytes(text))?)
                } else {
                    None
                }
            } else {
                None
            };

            let _clip = ClipboardGuard::open(HWND::default())?;
            unsafe { EmptyClipboard() }.map_err(|e| format!("EmptyClipboard failed: {e}"))?;

            unsafe { SetClipboardData(CF_HDROP, h_drop.as_handle()) }
                .map_err(|e| format!("SetClipboardData(CF_HDROP) failed: {e}"))?;
            h_drop.release_to_clipboard();

            if let Some(ref mut text_mem) = h_text {
                unsafe { SetClipboardData(CF_UNICODETEXT, text_mem.as_handle()) }
                    .map_err(|e| format!("SetClipboardData(CF_UNICODETEXT) failed: {e}"))?;
                text_mem.release_to_clipboard();
            }
            return Ok(());
        }
    }

    let text_to_write = if let Some(ref t) = payload.text {
        t.clone()
    } else if !payload.files.is_empty() {
        payload.files.join("\r\n")
    } else {
        return Err("clipboard payload contains no writable text, image, or files".to_string());
    };

    let sha = sha256_hex(text_to_write.as_bytes());
    let write_html = if !plain_only {
        payload.html.as_ref().filter(|s| !s.is_empty())
    } else {
        None
    };
    let write_rtf = if !plain_only {
        payload.rtf.as_ref().filter(|s| !s.is_empty())
    } else {
        None
    };
    let is_multi = write_html.is_some() || write_rtf.is_some();
    if is_multi {
        self_write.arm_with_kind(&sha, true);
    } else {
        self_write.arm(&sha);
    }

    let mut h_text = OwnedHGlobal::from_bytes(&encode_utf16_bytes(&text_to_write))?;
    let mut h_html = match write_html {
        Some(html) => {
            let formatted = ensure_cf_html_header(html);
            let mut bytes = formatted.into_bytes();
            bytes.push(0);
            Some(OwnedHGlobal::from_bytes(&bytes)?)
        }
        None => None,
    };
    let mut h_rtf = match write_rtf {
        Some(rtf) => {
            let mut bytes = rtf.as_bytes().to_vec();
            bytes.push(0);
            Some(OwnedHGlobal::from_bytes(&bytes)?)
        }
        None => None,
    };

    let html_fmt = if h_html.is_some() {
        register_format("HTML Format")
    } else {
        0
    };
    let rtf_fmt = if h_rtf.is_some() {
        register_format("Rich Text Format")
    } else {
        0
    };

    let _clip = ClipboardGuard::open(HWND::default())?;
    unsafe { EmptyClipboard() }.map_err(|e| format!("EmptyClipboard failed: {e}"))?;

    unsafe { SetClipboardData(CF_UNICODETEXT, h_text.as_handle()) }
        .map_err(|e| format!("SetClipboardData(CF_UNICODETEXT) failed: {e}"))?;
    h_text.release_to_clipboard();

    if html_fmt != 0 {
        if let Some(ref mut html_mem) = h_html {
            unsafe { SetClipboardData(html_fmt, html_mem.as_handle()) }
                .map_err(|e| format!("SetClipboardData(HTML Format) failed: {e}"))?;
            html_mem.release_to_clipboard();
        }
    }

    if rtf_fmt != 0 {
        if let Some(ref mut rtf_mem) = h_rtf {
            unsafe { SetClipboardData(rtf_fmt, rtf_mem.as_handle()) }
                .map_err(|e| format!("SetClipboardData(Rich Text Format) failed: {e}"))?;
            rtf_mem.release_to_clipboard();
        }
    }

    Ok(())
}

// ============================================================================
// Focus Restoration & Ctrl+V Synthesis
// ============================================================================

pub fn restore_focus_and_paste(target_hwnd: isize) -> Result<(), String> {
    if target_hwnd != 0 {
        let hwnd = HWND(target_hwnd as *mut c_void);
        if unsafe { IsWindow(hwnd) }.as_bool() {
            if unsafe { IsIconic(hwnd) }.as_bool() {
                unsafe {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
            }

            let _ = unsafe { SetForegroundWindow(hwnd) };
            if unsafe { GetForegroundWindow() } != hwnd {
                let cur_tid = unsafe { GetCurrentThreadId() };
                let fg = unsafe { GetForegroundWindow() };
                let fg_tid = if !fg.0.is_null() {
                    unsafe { GetWindowThreadProcessId(fg, None) }
                } else {
                    0
                };
                let target_tid = unsafe { GetWindowThreadProcessId(hwnd, None) };

                let _attach_fg = ThreadInputGuard::attach(cur_tid, fg_tid);
                let _attach_target = if target_tid != fg_tid {
                    Some(ThreadInputGuard::attach(cur_tid, target_tid))
                } else {
                    None
                };

                unsafe {
                    let _ = SetForegroundWindow(hwnd);
                    let _ = BringWindowToTop(hwnd);
                }
            }

            // Initial settle yield + brief poll (up to ~90ms total) for foreground activation.
            thread::sleep(Duration::from_millis(35));
            for _ in 0..5 {
                if unsafe { GetForegroundWindow() } == hwnd {
                    break;
                }
                thread::sleep(Duration::from_millis(11));
            }
        }
    } else {
        thread::sleep(Duration::from_millis(35));
    }

    // Briefly wait for Shift/Alt/Win from Shift+Enter or Win+V to release physically.
    for _ in 0..4 {
        if !any_interfering_modifier_down() {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    let mut inputs: Vec<INPUT> = Vec::with_capacity(11);

    // Explicitly release any still-held Shift/Alt/Win logically so Ctrl+V never misfires as Ctrl+Shift+V.
    for vk in [
        VK_LSHIFT,
        VK_RSHIFT,
        VK_SHIFT,
        VK_LMENU,
        VK_RMENU,
        VK_MENU,
        VK_LWIN,
        VK_RWIN,
    ] {
        if unsafe { GetAsyncKeyState(vk.0 as i32) } < 0 {
            inputs.push(key_input(vk, KEYEVENTF_KEYUP));
        }
    }

    inputs.push(key_input(VK_CONTROL, KEYBD_EVENT_FLAGS(0)));
    inputs.push(key_input(VK_V, KEYBD_EVENT_FLAGS(0)));
    inputs.push(key_input(VK_V, KEYEVENTF_KEYUP));
    inputs.push(key_input(VK_CONTROL, KEYEVENTF_KEYUP));

    let sent = unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) };
    if sent == 0 {
        return Err("SendInput(Ctrl+V) returned 0 (blocked by UIPI or desktop state)".to_string());
    }
    Ok(())
}

fn any_interfering_modifier_down() -> bool {
    unsafe {
        GetAsyncKeyState(VK_SHIFT.0 as i32) < 0
            || GetAsyncKeyState(VK_MENU.0 as i32) < 0
            || GetAsyncKeyState(VK_LWIN.0 as i32) < 0
            || GetAsyncKeyState(VK_RWIN.0 as i32) < 0
    }
}

fn key_input(vk: VIRTUAL_KEY, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

// ============================================================================
// Format Helpers (UTF-16, DROPFILES, CF_HTML, DIB/DIBV5)
// ============================================================================

fn register_format(name: &str) -> u32 {
    let wide = to_wide_null(name);
    unsafe { RegisterClipboardFormatW(PCWSTR(wide.as_ptr())) }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn encode_utf16_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16().chain(std::iter::once(0)) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn files_sha256(files: &[String]) -> String {
    let normalized: Vec<String> = files
        .iter()
        .map(|p| p.trim().replace('/', "\\").to_ascii_lowercase())
        .collect();
    sha256_hex(normalized.join("\n").as_bytes())
}

fn format_files_preview(files: &[String]) -> String {
    let names: Vec<&str> = files
        .iter()
        .take(3)
        .map(|p| {
            Path::new(p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(p.as_str())
        })
        .collect();
    let raw = if files.len() == 1 {
        format!("1 file: {}", names[0])
    } else {
        let suffix = if files.len() > 3 { ", ..." } else { "" };
        format!("{} files: {}{}", files.len(), names.join(", "), suffix)
    };
    make_preview(&raw, 280)
}

fn build_dropfiles_blob(files: &[String]) -> Vec<u8> {
    let header_len = size_of::<DROPFILES>();
    let dropfiles = DROPFILES {
        pFiles: header_len as u32,
        pt: POINT { x: 0, y: 0 },
        fNC: BOOL(0),
        fWide: BOOL(1),
    };

    let mut units: Vec<u16> = Vec::new();
    for path in files {
        units.extend(path.encode_utf16());
        units.push(0);
    }
    units.push(0);

    let mut out = vec![0u8; header_len + units.len() * 2];
    unsafe {
        copy_nonoverlapping(
            (&raw const dropfiles) as *const u8,
            out.as_mut_ptr(),
            header_len,
        );
    }
    for (idx, unit) in units.iter().enumerate() {
        let start = header_len + idx * 2;
        out[start..start + 2].copy_from_slice(&unit.to_le_bytes());
    }
    out
}

fn ensure_cf_html_header(html: &str) -> String {
    if html.starts_with("Version:") {
        return html.to_string();
    }
    let prefix = "<html><body><!--StartFragment-->";
    let suffix = "<!--EndFragment--></body></html>";
    let header_template = concat!(
        "Version:0.9\r\n",
        "StartHTML:0000000000\r\n",
        "EndHTML:0000000000\r\n",
        "StartFragment:0000000000\r\n",
        "EndFragment:0000000000\r\n"
    );
    let start_html = header_template.len();
    let start_fragment = start_html + prefix.len();
    let end_fragment = start_fragment + html.len();
    let end_html = end_fragment + suffix.len();

    format!(
        "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\nStartFragment:{start_fragment:010}\r\nEndFragment:{end_fragment:010}\r\n{prefix}{html}{suffix}"
    )
}

fn extract_plain_text_from_cf_html(cf_html: &str) -> String {
    let slice = if let (Some(s), Some(e)) = (
        cf_html.find("<!--StartFragment-->"),
        cf_html.find("<!--EndFragment-->"),
    ) {
        let start = s + "<!--StartFragment-->".len();
        if start <= e { &cf_html[start..e] } else { cf_html }
    } else {
        cf_html
    };
    let mut out = String::with_capacity(slice.len());
    let mut in_tag = false;
    for ch in slice.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.trim().to_string()
}

fn png_to_32bpp_dib(png_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let img = image::load_from_memory_with_format(png_bytes, ImageFormat::Png)
        .map_err(|e| format!("PNG decode failed: {e}"))?;
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    let pixel_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "image dimensions overflow".to_string())?;

    let header_len = size_of::<BITMAPINFOHEADER>();
    let header = BITMAPINFOHEADER {
        biSize: header_len as u32,
        biWidth: width as i32,
        biHeight: height as i32, // positive = bottom-up DIB for maximum Windows compatibility
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        biSizeImage: pixel_bytes as u32,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };

    let mut out = vec![0u8; header_len + pixel_bytes];
    unsafe {
        copy_nonoverlapping(
            (&raw const header) as *const u8,
            out.as_mut_ptr(),
            header_len,
        );
    }

    let raw_rgba = rgba.as_raw();
    let row_bytes = width as usize * 4;
    for dst_row in 0..height as usize {
        let src_row = height as usize - 1 - dst_row;
        let src = &raw_rgba[src_row * row_bytes..(src_row + 1) * row_bytes];
        let dst = &mut out[header_len + dst_row * row_bytes..header_len + (dst_row + 1) * row_bytes];
        for (s, d) in src.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
            d[0] = s[2]; // B
            d[1] = s[1]; // G
            d[2] = s[0]; // R
            d[3] = s[3]; // A
        }
    }

    Ok(out)
}

fn decode_dib_to_dynamic_image(dib: &[u8]) -> Result<DynamicImage, String> {
    if dib.len() < 40 {
        return Err("DIB buffer smaller than BITMAPINFOHEADER".to_string());
    }

    let header_size = le_u32(dib, 0)? as usize;
    if header_size < 40 || header_size > dib.len() {
        return Err(format!("invalid DIB header size: {header_size}"));
    }

    let width_i32 = le_i32(dib, 4)?;
    let height_i32 = le_i32(dib, 8)?;
    let planes = le_u16(dib, 12)?;
    let bit_count = le_u16(dib, 14)?;
    let compression = le_u32(dib, 16)?;
    let clr_used = le_u32(dib, 32)? as usize;

    if planes != 1 || width_i32 <= 0 || height_i32 == 0 {
        return Err("invalid DIB dimensions or planes".to_string());
    }

    let width = width_i32 as u32;
    let top_down = height_i32 < 0;
    let height = height_i32.unsigned_abs();
    if width > MAX_IMAGE_DIM
        || height > MAX_IMAGE_DIM
        || (width as u64 * height as u64) > MAX_IMAGE_PIXELS
    {
        return Err("DIB dimensions exceed safety limits".to_string());
    }

    if bit_count != 24 && bit_count != 32 {
        return decode_dib_via_bmp_wrapper(dib, header_size, bit_count, compression, clr_used);
    }

    if compression != BI_RGB.0 && compression != BI_BITFIELDS.0 && compression != BI_ALPHABITFIELDS
    {
        return Err(format!("unsupported DIB compression: {compression}"));
    }

    let mut pixel_offset = header_size;
    let mut red_mask: u32 = 0x00FF_0000;
    let mut green_mask: u32 = 0x0000_FF00;
    let mut blue_mask: u32 = 0x0000_00FF;
    let mut alpha_mask: u32 = if bit_count == 32 && compression == BI_RGB.0 {
        0xFF00_0000
    } else {
        0
    };

    if bit_count == 32 && (compression == BI_BITFIELDS.0 || compression == BI_ALPHABITFIELDS) {
        if header_size == 40 {
            let mask_count = if compression == BI_ALPHABITFIELDS { 4 } else { 3 };
            if dib.len() < pixel_offset + mask_count * 4 {
                return Err("truncated DIB bitfields masks".to_string());
            }
            red_mask = le_u32(dib, pixel_offset)?;
            green_mask = le_u32(dib, pixel_offset + 4)?;
            blue_mask = le_u32(dib, pixel_offset + 8)?;
            alpha_mask = if mask_count == 4 {
                le_u32(dib, pixel_offset + 12)?
            } else {
                0
            };
            pixel_offset += mask_count * 4;
        } else if header_size >= 52 {
            red_mask = le_u32(dib, 40)?;
            green_mask = le_u32(dib, 44)?;
            blue_mask = le_u32(dib, 48)?;
            if header_size >= 56 {
                alpha_mask = le_u32(dib, 52)?;
            }
        }
    } else if bit_count == 32 && header_size >= 56 && compression == BI_RGB.0 {
        let v5_alpha = le_u32(dib, 52)?;
        if v5_alpha != 0 {
            alpha_mask = v5_alpha;
        }
    }

    pixel_offset = pixel_offset
        .checked_add(clr_used.saturating_mul(4))
        .ok_or_else(|| "DIB palette offset overflow".to_string())?;

    let bytes_per_px = (bit_count as usize) / 8;
    let row_unpadded = (width as usize)
        .checked_mul(bytes_per_px)
        .ok_or_else(|| "DIB row size overflow".to_string())?;
    let row_stride = (row_unpadded + 3) & !3;
    let total_pixel_bytes = row_stride
        .checked_mul(height as usize)
        .ok_or_else(|| "DIB pixel buffer overflow".to_string())?;
    let required_end = pixel_offset
        .checked_add(total_pixel_bytes)
        .ok_or_else(|| "DIB total length overflow".to_string())?;
    if dib.len() < required_end {
        return Err("truncated DIB pixel data".to_string());
    }

    let rgba_row_bytes = width as usize * 4;
    let mut rgba = vec![0u8; rgba_row_bytes * height as usize];
    let mut any_nonzero_alpha = false;

    for row in 0..height as usize {
        let dst_y = if top_down {
            row
        } else {
            height as usize - 1 - row
        };
        let src_start = pixel_offset + row * row_stride;
        let src = &dib[src_start..src_start + row_unpadded];
        let dst = &mut rgba[dst_y * rgba_row_bytes..(dst_y + 1) * rgba_row_bytes];

        if bit_count == 24 {
            for (s, d) in src.chunks_exact(3).zip(dst.chunks_exact_mut(4)) {
                d[0] = s[2]; // R
                d[1] = s[1]; // G
                d[2] = s[0]; // B
                d[3] = 255;
            }
            any_nonzero_alpha = true;
        } else if compression == BI_RGB.0 && alpha_mask == 0xFF00_0000 {
            for (s, d) in src.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
                let a = s[3];
                if a != 0 {
                    any_nonzero_alpha = true;
                }
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = a;
            }
        } else {
            for (s, d) in src.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
                let px = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                d[0] = extract_masked_channel(px, red_mask);
                d[1] = extract_masked_channel(px, green_mask);
                d[2] = extract_masked_channel(px, blue_mask);
                let a = if alpha_mask != 0 {
                    let av = extract_masked_channel(px, alpha_mask);
                    if av != 0 {
                        any_nonzero_alpha = true;
                    }
                    av
                } else {
                    any_nonzero_alpha = true;
                    255
                };
                d[3] = a;
            }
        }
    }

    // Many Windows GDI / browser CF_DIB & CF_DIBV5 writes leave alpha=0 on every pixel for opaque images.
    if !any_nonzero_alpha {
        for px in rgba.chunks_exact_mut(4) {
            px[3] = 255;
        }
    }

    let img = RgbaImage::from_raw(width, height, rgba)
        .ok_or_else(|| "failed to construct RgbaImage from DIB pixels".to_string())?;
    Ok(DynamicImage::ImageRgba8(img))
}

fn decode_dib_via_bmp_wrapper(
    dib: &[u8],
    header_size: usize,
    bit_count: u16,
    compression: u32,
    clr_used: usize,
) -> Result<DynamicImage, String> {
    let palette_entries = if clr_used > 0 {
        clr_used
    } else if bit_count <= 8 {
        1usize << bit_count
    } else {
        0
    };
    let mask_bytes = if header_size == 40 && compression == BI_BITFIELDS.0 {
        12
    } else {
        0
    };
    let pixel_offset = 14 + header_size + mask_bytes + palette_entries * 4;
    let total_size = 14usize
        .checked_add(dib.len())
        .ok_or_else(|| "BMP wrapper overflow".to_string())?;

    let mut bmp = Vec::with_capacity(total_size);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&(total_size as u32).to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&(pixel_offset as u32).to_le_bytes());
    bmp.extend_from_slice(dib);

    image::load_from_memory_with_format(&bmp, ImageFormat::Bmp)
        .map_err(|e| format!("BMP DIB fallback decode failed: {e}"))
}

fn extract_masked_channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    if max_val == 0 {
        return 0;
    }
    let raw = (pixel & mask) >> shift;
    if max_val == 255 {
        raw as u8
    } else {
        ((raw as u64 * 255 + (max_val as u64 / 2)) / max_val as u64) as u8
    }
}

fn le_u16(buf: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = buf
        .get(offset..offset + 2)
        .ok_or_else(|| "unexpected EOF reading u16".to_string())?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(buf: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = buf
        .get(offset..offset + 4)
        .ok_or_else(|| "unexpected EOF reading u32".to_string())?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn le_i32(buf: &[u8], offset: usize) -> Result<i32, String> {
    let bytes = buf
        .get(offset..offset + 4)
        .ok_or_else(|| "unexpected EOF reading i32".to_string())?;
    Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::GenericImageView;

    #[test]
    fn self_write_state_respects_hash_and_multi_format_flags() {
        let state = SelfWriteState::new();
        assert!(!state.should_ignore("abc"));

        state.arm("abc");
        assert!(state.should_ignore("abc"));
        assert!(!state.should_ignore("different"));

        state.arm_with_kind("xyz", true);
        assert!(state.should_ignore("xyz"));
        // Within 350ms of multi-format clipboard write, variants are suppressed.
        assert!(state.should_ignore("other-reencoded"));
    }

    #[test]
    fn app_blacklist_matches_case_and_exe_stem() {
        let list = vec!["KeePass.exe".to_string(), "bitwarden".to_string()];
        assert!(is_app_blacklisted("keepass.exe", &list));
        assert!(is_app_blacklisted("KeePass", &list));
        assert!(is_app_blacklisted("Bitwarden.exe", &list));
        assert!(!is_app_blacklisted("Code.exe", &list));
        assert!(!is_app_blacklisted("", &list));
    }

    #[test]
    fn files_sha256_normalizes_separators_and_case() {
        let a = vec!["C:/Users/Test/File.txt".to_string()];
        let b = vec!["c:\\users\\test\\file.txt".to_string()];
        assert_eq!(files_sha256(&a), files_sha256(&b));
    }

    #[test]
    fn decodes_bottom_up_and_top_down_24bit_dib() {
        // 2x2 image: top-left=Red, top-right=Green, bottom-left=Blue, bottom-right=White
        let build_24bit_dib = |height: i32| {
            let mut dib = vec![0u8; 40];
            dib[0..4].copy_from_slice(&40u32.to_le_bytes());
            dib[4..8].copy_from_slice(&2i32.to_le_bytes());
            dib[8..12].copy_from_slice(&height.to_le_bytes());
            dib[12..14].copy_from_slice(&1u16.to_le_bytes());
            dib[14..16].copy_from_slice(&24u16.to_le_bytes());
            // Stride for 2px * 3 bytes = 6 -> padded to 8 bytes per row.
            let bottom_row = [255u8, 0, 0, 255, 255, 255, 0, 0]; // Blue, White
            let top_row = [0u8, 0, 255, 0, 255, 0, 0, 0]; // Red, Green
            if height > 0 {
                dib.extend_from_slice(&bottom_row);
                dib.extend_from_slice(&top_row);
            } else {
                dib.extend_from_slice(&top_row);
                dib.extend_from_slice(&bottom_row);
            }
            dib
        };

        for height in [2i32, -2i32] {
            let img = decode_dib_to_dynamic_image(&build_24bit_dib(height)).unwrap();
            assert_eq!(img.dimensions(), (2, 2));
            assert_eq!(img.get_pixel(0, 0).0, [255, 0, 0, 255]);
            assert_eq!(img.get_pixel(1, 0).0, [0, 255, 0, 255]);
            assert_eq!(img.get_pixel(0, 1).0, [0, 0, 255, 255]);
            assert_eq!(img.get_pixel(1, 1).0, [255, 255, 255, 255]);
        }
    }

    #[test]
    fn decodes_32bit_bi_rgb_zero_alpha_as_opaque_and_dibv5_bitfields() {
        // 1x1 32bpp BI_RGB with alpha=0 (typical GDI screenshot) -> treated as opaque 255
        let mut dib = vec![0u8; 40];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&1i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib.extend_from_slice(&[10, 20, 30, 0]); // B=10, G=20, R=30, A=0
        let img = decode_dib_to_dynamic_image(&dib).unwrap();
        assert_eq!(img.get_pixel(0, 0).0, [30, 20, 10, 255]);

        // 1x1 DIBV5 (124-byte header) BI_BITFIELDS with explicit alpha
        let mut v5 = vec![0u8; 124];
        v5[0..4].copy_from_slice(&124u32.to_le_bytes());
        v5[4..8].copy_from_slice(&1i32.to_le_bytes());
        v5[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        v5[12..14].copy_from_slice(&1u16.to_le_bytes());
        v5[14..16].copy_from_slice(&32u16.to_le_bytes());
        v5[16..20].copy_from_slice(&BI_BITFIELDS.0.to_le_bytes());
        v5[40..44].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        v5[44..48].copy_from_slice(&0x0000_FF00u32.to_le_bytes());
        v5[48..52].copy_from_slice(&0x0000_00FFu32.to_le_bytes());
        v5[52..56].copy_from_slice(&0xFF00_0000u32.to_le_bytes());
        v5.extend_from_slice(&0x80_11_22_33u32.to_le_bytes()); // A=0x80, R=0x11, G=0x22, B=0x33
        let img_v5 = decode_dib_to_dynamic_image(&v5).unwrap();
        assert_eq!(img_v5.get_pixel(0, 0).0, [0x11, 0x22, 0x33, 0x80]);
    }

    #[test]
    fn builds_dropfiles_blob_with_header_and_double_null() {
        let files = vec!["C:\\a.txt".to_string(), "D:\\b.png".to_string()];
        let blob = build_dropfiles_blob(&files);
        let header_len = size_of::<DROPFILES>();
        assert_eq!(le_u32(&blob, 0).unwrap() as usize, header_len);
        let units: Vec<u16> = blob[header_len..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert!(units.ends_with(&[0, 0]));
    }

    #[test]
    fn round_trips_png_to_32bpp_dib_and_generates_thumbnail() {
        let mut rgba = RgbaImage::new(640, 320);
        rgba.put_pixel(0, 0, image::Rgba([12, 34, 56, 255]));
        rgba.put_pixel(639, 319, image::Rgba([200, 150, 100, 128]));
        let dyn_img = DynamicImage::ImageRgba8(rgba);

        let captured = build_captured_image(dyn_img, None, "Code.exe", "Editor").unwrap();
        assert_eq!(captured.kind, ClipKind::Image);
        assert_eq!(captured.image_width, Some(640));
        assert_eq!(captured.image_height, Some(320));

        let png = captured.payload.image_png.as_ref().unwrap();
        let thumb_png = captured.payload.thumbnail_png.as_ref().unwrap();
        let thumb = image::load_from_memory_with_format(thumb_png, ImageFormat::Png).unwrap();
        assert_eq!(thumb.dimensions(), (320, 160));

        let dib = png_to_32bpp_dib(png).unwrap();
        let decoded = decode_dib_to_dynamic_image(&dib).unwrap();
        assert_eq!(decoded.dimensions(), (640, 320));
        assert_eq!(decoded.get_pixel(0, 0).0, [12, 34, 56, 255]);
        assert_eq!(decoded.get_pixel(639, 319).0, [200, 150, 100, 128]);
    }

    #[test]
    fn estimates_pdf_page_count_from_catalog_and_extracts_file_meta() {
        let sample_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Pages /Count 14 /Kids [2 0 R] >>\nendobj\n";
        assert_eq!(estimate_pdf_pages_from_bytes(sample_pdf), Some(14));

        let fallback_pdf = b"%PDF-1.4\n<< /Type /Page >>\n<< /Type /Page >>\n<< /Type /Page >>\n";
        assert_eq!(estimate_pdf_pages_from_bytes(fallback_pdf), Some(3));

        let tmp = std::env::temp_dir().join(format!("rc_file_meta_{}.rs", std::process::id()));
        std::fs::write(&tmp, "pub fn hello() -> &'static str { \"world\" }\n").unwrap();
        let info = extract_file_preview_info(&tmp.to_string_lossy());
        assert_eq!(info.ext, "RS");
        assert!(!info.is_dir);
        assert!(info.size_bytes > 10);
        assert!(info.text_excerpt.as_deref().unwrap_or("").contains("pub fn hello"));
        let _ = std::fs::remove_file(&tmp);
    }
}
