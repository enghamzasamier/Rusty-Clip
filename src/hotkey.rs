use std::cell::RefCell;
use std::mem::size_of;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, HOT_KEY_MODIFIERS, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
    KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN,
    RegisterHotKey, SendInput, UnregisterHotKey, VIRTUAL_KEY, VK_BACK, VK_CONTROL, VK_DELETE,
    VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_HOME, VK_INSERT, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT,
    VK_OEM_1, VK_OEM_2, VK_OEM_3, VK_OEM_4, VK_OEM_5, VK_OEM_6, VK_OEM_7, VK_OEM_COMMA,
    VK_OEM_MINUS, VK_OEM_PERIOD, VK_OEM_PLUS, VK_PAUSE, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_RWIN,
    VK_SHIFT, VK_SNAPSHOT, VK_SPACE, VK_TAB, VK_UP, VK_V,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, HC_ACTION, HHOOK, KBDLLHOOKSTRUCT,
    LLKHF_INJECTED, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, SetWindowsHookExW,
    TranslateMessage, UnhookWindowsHookEx, WH_KEYBOARD_LL, WM_APP, WM_HOTKEY, WM_KEYDOWN,
    WM_KEYUP, WM_QUIT, WM_SYSKEYDOWN, WM_SYSKEYUP,
};
use windows::core::PCWSTR;

const HOTKEY_ID_FALLBACK: i32 = 1;
const HOTKEY_ID_QUEUE: i32 = 2;
const WM_RELOAD_HOTKEYS: u32 = WM_APP + 1;
const VK_DUMMY_SUPPRESS_START: u16 = 0xFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotkeyAction {
    OpenPicker,
    PasteQueueNext,
}

#[derive(Debug, Clone)]
pub struct HotkeyConfigState {
    pub win_v_override: bool,
    pub fallback_hotkey: String,
    pub queue_hotkey: String,
}

impl Default for HotkeyConfigState {
    fn default() -> Self {
        Self {
            win_v_override: true,
            fallback_hotkey: "Ctrl+Shift+V".to_string(),
            queue_hotkey: "Ctrl+Shift+Q".to_string(),
        }
    }
}

struct HookThreadContext {
    win_v_override: bool,
    win_v_suppressing: bool,
    config: Option<Arc<Mutex<HotkeyConfigState>>>,
    tx: Option<Sender<HotkeyAction>>,
}

impl Default for HookThreadContext {
    fn default() -> Self {
        Self {
            win_v_override: false,
            win_v_suppressing: false,
            config: None,
            tx: None,
        }
    }
}

thread_local! {
    static HOOK_CTX: RefCell<HookThreadContext> = RefCell::new(HookThreadContext::default());
}

/// RAII guard for a Win32 `HHOOK` returned by `SetWindowsHookExW`.
struct HookGuard(HHOOK);

impl Drop for HookGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = UnhookWindowsHookEx(self.0);
            }
            self.0 = HHOOK::default();
        }
    }
}

/// RAII guard tracking thread-owned `RegisterHotKey` registrations.
struct RegisteredHotkeysGuard {
    ids: Vec<i32>,
}

impl RegisteredHotkeysGuard {
    fn new() -> Self {
        Self { ids: Vec::new() }
    }

    fn clear(&mut self) {
        for id in self.ids.drain(..) {
            unsafe {
                let _ = UnregisterHotKey(HWND::default(), id);
            }
        }
    }

    fn register(&mut self, id: i32, spec: &str) {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return;
        }
        let Some((mods, vk)) = parse_hotkey(trimmed) else {
            eprintln!("[rusty-clips][hotkey] invalid hotkey specification: {spec:?}");
            return;
        };
        let res = unsafe { RegisterHotKey(HWND::default(), id, mods | MOD_NOREPEAT, vk) };
        match res {
            Ok(()) => self.ids.push(id),
            Err(err) => {
                eprintln!("[rusty-clips][hotkey] RegisterHotKey failed for {spec:?}: {err}");
            }
        }
    }
}

impl Drop for RegisteredHotkeysGuard {
    fn drop(&mut self) {
        self.clear();
    }
}

pub struct HotkeyController {
    thread_id: u32,
    thread: Option<JoinHandle<()>>,
}

impl HotkeyController {
    pub fn start(
        state: Arc<Mutex<HotkeyConfigState>>,
        on_action: impl Fn(HotkeyAction) + Send + 'static,
    ) -> Self {
        let (action_tx, action_rx) = mpsc::channel::<HotkeyAction>();
        let (tid_tx, tid_rx) = mpsc::sync_channel::<u32>(1);

        // Dispatch actions off the hook/message-loop thread so WH_KEYBOARD_LL never blocks.
        let _dispatcher = thread::Builder::new()
            .name("rusty-clips-hotkey-dispatch".to_string())
            .spawn(move || {
                while let Ok(action) = action_rx.recv() {
                    on_action(action);
                }
            });

        let handle = thread::Builder::new()
            .name("rusty-clips-hotkeys".to_string())
            .spawn(move || {
                run_hotkey_thread(state, action_tx, tid_tx);
            })
            .expect("failed to spawn rusty-clips-hotkeys thread");

        let thread_id = tid_rx.recv().unwrap_or(0);
        Self {
            thread_id,
            thread: Some(handle),
        }
    }

    pub fn reload(&self) {
        if self.thread_id != 0 {
            unsafe {
                let _ = PostThreadMessageW(
                    self.thread_id,
                    WM_RELOAD_HOTKEYS,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }
}

impl Drop for HotkeyController {
    fn drop(&mut self) {
        if self.thread_id != 0 {
            unsafe {
                let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
        if let Some(handle) = self.thread.take() {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

fn run_hotkey_thread(
    state: Arc<Mutex<HotkeyConfigState>>,
    action_tx: Sender<HotkeyAction>,
    tid_tx: mpsc::SyncSender<u32>,
) {
    // Force-initialize this thread's Windows message queue before publishing our thread ID.
    let mut msg = MSG::default();
    unsafe {
        let _ = PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_NOREMOVE);
    }
    let tid = unsafe { GetCurrentThreadId() };

    let initial_cfg = state
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone());

    HOOK_CTX.with(|cell| {
        let mut ctx = cell.borrow_mut();
        ctx.win_v_override = initial_cfg.win_v_override;
        ctx.win_v_suppressing = false;
        ctx.config = Some(Arc::clone(&state));
        ctx.tx = Some(action_tx.clone());
    });

    let hinst = unsafe { GetModuleHandleW(PCWSTR::null()) }
        .map(|m| HINSTANCE(m.0))
        .unwrap_or_default();

    let hook = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), hinst, 0) }
        .unwrap_or_else(|err| {
            eprintln!("[rusty-clips][hotkey] SetWindowsHookExW(WH_KEYBOARD_LL) failed: {err}");
            HHOOK::default()
        });
    let _hook_guard = HookGuard(hook);

    let mut hotkeys = RegisteredHotkeysGuard::new();
    apply_hotkey_config(&initial_cfg, &mut hotkeys);

    let _ = tid_tx.send(tid);

    loop {
        let ret = unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) };
        if ret.0 <= 0 {
            break;
        }
        match msg.message {
            WM_HOTKEY => {
                let action = match msg.wParam.0 as i32 {
                    HOTKEY_ID_FALLBACK => Some(HotkeyAction::OpenPicker),
                    HOTKEY_ID_QUEUE => Some(HotkeyAction::PasteQueueNext),
                    _ => None,
                };
                if let Some(action) = action {
                    let _ = action_tx.send(action);
                }
            }
            WM_RELOAD_HOTKEYS => {
                let cfg = state
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_else(|e| e.into_inner().clone());
                HOOK_CTX.with(|cell| {
                    let mut ctx = cell.borrow_mut();
                    ctx.win_v_override = cfg.win_v_override;
                });
                apply_hotkey_config(&cfg, &mut hotkeys);
            }
            _ => unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            },
        }
    }

    HOOK_CTX.with(|cell| {
        let mut ctx = cell.borrow_mut();
        ctx.tx = None;
        ctx.config = None;
        ctx.win_v_suppressing = false;
    });
}

fn apply_hotkey_config(cfg: &HotkeyConfigState, hotkeys: &mut RegisteredHotkeysGuard) {
    hotkeys.clear();
    hotkeys.register(HOTKEY_ID_FALLBACK, &cfg.fallback_hotkey);
    hotkeys.register(HOTKEY_ID_QUEUE, &cfg.queue_hotkey);
}

unsafe extern "system" fn keyboard_hook_proc(
    n_code: i32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    if n_code == HC_ACTION as i32 && l_param.0 != 0 {
        let kb = unsafe { &*(l_param.0 as *const KBDLLHOOKSTRUCT) };
        // Never intercept injected events (including our own dummy 0xFF and SendInput Ctrl+V).
        if (kb.flags.0 & LLKHF_INJECTED.0) == 0 && kb.vkCode == VK_V.0 as u32 {
            let msg = w_param.0 as u32;
            let swallow = match msg {
                WM_KEYDOWN | WM_SYSKEYDOWN => handle_v_keydown(),
                WM_KEYUP | WM_SYSKEYUP => handle_v_keyup(),
                _ => false,
            };
            if swallow {
                return LRESULT(1);
            }
        }
    }
    unsafe { CallNextHookEx(HHOOK::default(), n_code, w_param, l_param) }
}

fn is_key_down(vk: VIRTUAL_KEY) -> bool {
    unsafe { GetAsyncKeyState(vk.0 as i32) < 0 }
}

fn handle_v_keydown() -> bool {
    let win_down = is_key_down(VK_LWIN) || is_key_down(VK_RWIN);
    let other_mods_down =
        is_key_down(VK_CONTROL) || is_key_down(VK_MENU) || is_key_down(VK_SHIFT);

    if !win_down || other_mods_down {
        HOOK_CTX.with(|cell| {
            cell.borrow_mut().win_v_suppressing = false;
        });
        return false;
    }

    let (enabled, first_press, tx) = HOOK_CTX.with(|cell| {
        let mut ctx = cell.borrow_mut();
        let live_override = ctx
            .config
            .as_ref()
            .and_then(|cfg_lock| cfg_lock.try_lock().ok().map(|g| g.win_v_override));
        if let Some(v) = live_override {
            ctx.win_v_override = v;
        }
        if !ctx.win_v_override {
            ctx.win_v_suppressing = false;
            return (false, false, None);
        }
        let first = !ctx.win_v_suppressing;
        ctx.win_v_suppressing = true;
        (true, first, ctx.tx.clone())
    });

    if !enabled {
        return false;
    }

    if first_press {
        inject_dummy_key_for_start_menu_suppression();
        if let Some(tx) = tx {
            let _ = tx.send(HotkeyAction::OpenPicker);
        }
    }

    true
}

fn handle_v_keyup() -> bool {
    HOOK_CTX.with(|cell| {
        let mut ctx = cell.borrow_mut();
        if ctx.win_v_suppressing {
            ctx.win_v_suppressing = false;
            true
        } else {
            false
        }
    })
}

fn inject_dummy_key_for_start_menu_suppression() {
    let inputs = [
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(VK_DUMMY_SUPPRESS_START),
                    wScan: 0,
                    dwFlags: KEYBD_EVENT_FLAGS(0),
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        },
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(VK_DUMMY_SUPPRESS_START),
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        },
    ];
    unsafe {
        let _ = SendInput(&inputs, size_of::<INPUT>() as i32);
    }
}

/// Parses a human-readable hotkey string such as `"Ctrl+Shift+V"` or `"Alt+F12"`
/// into Win32 `(HOT_KEY_MODIFIERS, vk_code)`.
pub fn parse_hotkey(spec: &str) -> Option<(HOT_KEY_MODIFIERS, u32)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut modifiers = HOT_KEY_MODIFIERS(0);
    let mut key_vk: Option<u32> = None;

    for raw_part in trimmed.split('+') {
        let part = raw_part.trim();
        if part.is_empty() {
            return None;
        }
        let upper = part.to_ascii_uppercase();
        match upper.as_str() {
            "CTRL" | "CONTROL" => modifiers |= MOD_CONTROL,
            "ALT" | "MENU" => modifiers |= MOD_ALT,
            "SHIFT" => modifiers |= MOD_SHIFT,
            "WIN" | "WINDOWS" | "SUPER" | "META" => modifiers |= MOD_WIN,
            _ => {
                if key_vk.is_some() {
                    return None;
                }
                key_vk = parse_virtual_key(&upper);
                if key_vk.is_none() {
                    return None;
                }
            }
        }
    }

    key_vk.map(|vk| (modifiers, vk))
}

fn parse_virtual_key(token: &str) -> Option<u32> {
    if token.len() == 1 {
        let b = token.as_bytes()[0];
        if b.is_ascii_uppercase() || b.is_ascii_digit() {
            return Some(b as u32);
        }
    }

    if let Some(num_str) = token.strip_prefix('F') {
        if let Ok(n) = num_str.parse::<u32>() {
            if (1..=24).contains(&n) {
                return Some(VK_F1.0 as u32 + (n - 1));
            }
        }
    }

    let vk = match token {
        "SPACE" | "SPACEBAR" => VK_SPACE,
        "INSERT" | "INS" => VK_INSERT,
        "DELETE" | "DEL" => VK_DELETE,
        "HOME" => VK_HOME,
        "END" => VK_END,
        "PAGEUP" | "PGUP" | "PRIOR" => VK_PRIOR,
        "PAGEDOWN" | "PGDN" | "NEXT" => VK_NEXT,
        "TAB" => VK_TAB,
        "ENTER" | "RETURN" => VK_RETURN,
        "ESC" | "ESCAPE" => VK_ESCAPE,
        "BACKSPACE" | "BACK" | "BKSP" => VK_BACK,
        "UP" => VK_UP,
        "DOWN" => VK_DOWN,
        "LEFT" => VK_LEFT,
        "RIGHT" => VK_RIGHT,
        "PAUSE" => VK_PAUSE,
        "PRINTSCREEN" | "PRTSC" | "SNAPSHOT" => VK_SNAPSHOT,
        ";" | "SEMICOLON" => VK_OEM_1,
        "/" | "SLASH" => VK_OEM_2,
        "`" | "GRAVE" | "TILDE" => VK_OEM_3,
        "[" | "LBRACKET" => VK_OEM_4,
        "\\" | "BACKSLASH" => VK_OEM_5,
        "]" | "RBRACKET" => VK_OEM_6,
        "'" | "QUOTE" => VK_OEM_7,
        "," | "COMMA" => VK_OEM_COMMA,
        "." | "PERIOD" => VK_OEM_PERIOD,
        "-" | "MINUS" => VK_OEM_MINUS,
        "=" | "EQUALS" | "PLUS" => VK_OEM_PLUS,
        _ => return None,
    };

    Some(vk.0 as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_hotkeys() {
        assert_eq!(
            parse_hotkey("Ctrl+Shift+V"),
            Some((MOD_CONTROL | MOD_SHIFT, b'V' as u32))
        );
        assert_eq!(
            parse_hotkey("Ctrl+Shift+Q"),
            Some((MOD_CONTROL | MOD_SHIFT, b'Q' as u32))
        );
        assert_eq!(
            parse_hotkey("  ctrl + alt + f12 "),
            Some((MOD_CONTROL | MOD_ALT, VK_F1.0 as u32 + 11))
        );
        assert_eq!(
            parse_hotkey("Win+Space"),
            Some((MOD_WIN, VK_SPACE.0 as u32))
        );
        assert_eq!(
            parse_hotkey("Shift+Insert"),
            Some((MOD_SHIFT, VK_INSERT.0 as u32))
        );
        assert_eq!(parse_hotkey("Alt+9"), Some((MOD_ALT, b'9' as u32)));
        assert_eq!(parse_hotkey("F1"), Some((HOT_KEY_MODIFIERS(0), VK_F1.0 as u32)));
    }

    #[test]
    fn rejects_invalid_hotkeys() {
        assert_eq!(parse_hotkey(""), None);
        assert_eq!(parse_hotkey("   "), None);
        assert_eq!(parse_hotkey("Ctrl"), None);
        assert_eq!(parse_hotkey("Ctrl+"), None);
        assert_eq!(parse_hotkey("+V"), None);
        assert_eq!(parse_hotkey("Ctrl+A+B"), None);
        assert_eq!(parse_hotkey("Ctrl+UnknownKey"), None);
    }
}
