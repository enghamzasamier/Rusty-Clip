# Rusty Clips — Architecture & Feature Specification

**Rusty Clips** is a local-first, AES-256-GCM encrypted Pure Rust clipboard manager for Windows that natively supports **`Win+V`**, matches the **Rusty Voices** Obsidian + Molten Orange UI system, and surpasses Clipsa in speed, smart previews, and daily-driver ergonomics.

## 1. Tech Stack (Matching Rusty Voices)
- **Language:** Pure Rust (`edition = "2024"`), release binary `rusty-clips.exe` (`opt-level = 3`, `lto = true`, `strip = true`).
- **Windows / WebView:** `tao = "0.30"`, `wry = "0.47"`, `tray-icon = "0.19"`, `tiny_http = "0.12"`, `windows = "0.58"`.
- **Storage & Cryptography:**
  - `rusqlite` (with `bundled` feature) at `%APPDATA%\rusty-clips\clipboard.db`
  - `aes-gcm` + `rand` + `sha2` (256-bit AES-GCM per clipboard payload + SHA-256 content hash for instant deduplication)
  - **Windows Credential Manager** (`CredWriteW` / `CredReadW` under `RustyClips/MasterKey`) — master 32-byte key never stored alongside the DB.
- **Image Handling:** `image` crate (for decoding/encoding PNG thumbnails of `CF_DIB`/`CF_DIBV5`/PNG clipboard images + fast WebView rendering).
- **Single Instance:** TCP lock file `%LOCALAPPDATA%\rusty-clips\instance.port` + logs at `%LOCALAPPDATA%\rusty-clips\app.log` (never spawns duplicate tray processes).

## 2. Core Parity with Clipsa + Major Upgrades

### A. True `Win+V` Override & Reliable Focus-Preserving Paste
1. **Low-Level Keyboard Hook (`WH_KEYBOARD_LL`):**
   - Intercepts `Win+V` globally (bypassing Windows Explorer's `ERROR_HOTKEY_ALREADY_REGISTERED` 1409 limitation on `RegisterHotKey`).
   - Suppresses `V` keydown/keyup AND injects a neutral dummy key event (`VK_NONAME` / `0xFF`) so Windows does NOT pop open the Start Menu when `Win` is released.
   - Configurable fallback hotkey (default `Ctrl+Shift+V`) via `RegisterHotKey` + Queue Paste hotkey (`Ctrl+Shift+Q`).
   - Graceful toggle in Settings: "Override Win+V" (can be disabled anytime).
2. **Focus & Auto-Paste Choreography:**
   - Capture `GetForegroundWindow()` *before* showing the Quick Picker.
   - Capture cursor/caret position (`GetGUIThreadInfo` caret rect if available, fallback `GetCursorPos` or bottom-right anchor) so the user can choose **Near Cursor** or **Bottom-Right**.
   - On item selection:
     - Set clipboard content (`OpenClipboard` / `EmptyClipboard` / `SetClipboardData`) with a short-lived self-write suppression flag/hash so Rusty Clips does not re-capture or duplicate its own write.
     - Hide popup (`popup.set_visible(false)`), restore focus (`SetForegroundWindow(prev_hwnd)` + `AttachThreadInput` fallback if needed), yield briefly (~25–40 ms) until foreground matches, then synthesize `Ctrl+V` via `SendInput`.
     - `Enter` pastes original format (text/HTML/image/files); `Shift+Enter` strips formatting and pastes **plain text**; `Ctrl+1..9` instantly pastes slot #1–#9!

### B. Event-Driven Clipboard Listener & Format Fidelity
- Dedicated background thread with a hidden `HWND_MESSAGE` Win32 window registered with `AddClipboardFormatListener` (`WM_CLIPBOARDUPDATE`).
- Supported formats:
  - **Plain Text (`CF_UNICODETEXT`)** + automatic classification (`url`, `color` hex/rgb/hsl, `json`, `code`, `email`, `phone`, `path`, `text`).
  - **Rich Text (`HTML Format` / `CF_RTF`)** with plain-text fallback for search & plain-paste.
  - **Images (`CF_DIB` / `CF_DIBV5` / `PNG`)** — converts to PNG bytes, generates lightweight preview thumbnail (`<= 320px` wide) for instant picker rendering, deduplicates by SHA-256.
  - **Files (`CF_HDROP`)** — stores file path list with file icons/extensions/count badges.
- Source context metadata: captures `GetClipboardOwner` / foreground executable name (e.g. `Code.exe`, `chrome.exe`, `msedge.exe`, `WindowsTerminal.exe`) + window title so items show where they came from!

### C. Privacy & Security (Strict Local-First)
- **AES-256-GCM encryption** on every clipboard item payload before writing to SQLite; master key stored exclusively in **Windows Credential Manager**.
- **Sensitive Content Auto-Skip:** Honors Windows privacy clipboard formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0, `Clipboard Viewer Ignore`) used by Bitwarden, 1Password, KeePass, etc., and emits an optional non-focus-stealing Rusty Toast (`SKIPPED`).
- **App Blacklist & Pause Mode:** Built-in editable process blacklist (`KeePass.exe`, `1Password.exe`, `Bitwarden.exe`, etc.) + 1-click **Pause Monitoring** from tray or Quick Picker.
- **Zero telemetry, zero cloud sync, zero Ollama.**

### D. Features Better Than Clipsa
1. **Paste Queue (Sequential Stack Mode):** Toggle Queue Mode (`Ctrl+Shift+Q` or header toggle). Copy 4 items (`A`, `B`, `C`, `D`), then press `Ctrl+Shift+Q` (or click Queue Paste) to paste them one-by-one in FIFO order with a floating Rusty Toast showing the remaining queue!
2. **Smart Rich Cards & Inline Quick Transforms:**
   - Hex/RGB colors render an interactive live **color swatch**.
   - JSON auto-detects & offers 1-click **Pretty Print / Minify** before paste.
   - URLs show clean domain chip + 1-click **Strip Tracking Params** (`utm_*`, `fbclid`, `gclid`).
   - Code blocks show monospace snippet preview + line count.
   - Text quick transforms: `UPPERCASE`, `lowercase`, `Title Case`, `Trim Whitespace`, `Base64 Decode`.
3. **Snippets & Dynamic Macro Vault:** Save reusable templates (`email signoff`, `SQL debug`, `Arabic/English replies`) with dynamic macros (`{{date}}`, `{{time}}`, `{{iso}}`, `{{uuid}}`, `{{clip}}`) expanded automatically on paste!
4. **3-Window Native WebView2 Experience (Matching Rusty Voices):**
   - **Quick Picker (`popup.html`, `420×580`)**: Ultra-fast keyboard-driven clipboard launcher with filter pills (`All`, `Pinned`, `Text`, `Images`, `Code`, `Links`, `Files`, `Snippets`), live Rusty micro-status, search input auto-focused every time it opens, `Ctrl+1..9` badges, and quick action bar.
   - **Rusty Clips Studio (`ui.html`, `1220×780`)**: Full-screen obsidian workspace with custom titlebar, sidebar filters (categories + source apps + tags), master-detail list + full rich preview/editor, Paste Queue manager, Snippets manager, App Blacklist, Encryption/Vault inspector, and Settings (Win+V toggle, popup anchor mode, retention limits, autostart).
   - **Floating Mascot Toasts (`toast.html`, `356×104`)**: Never steals focus, stacks above bottom-right, animated Rusty mascot for `READY`, `QUEUE`, `SKIPPED`, `SNIPPET`, `VAULT`, and `ERROR`.
5. **Windows Autostart & Single-Instance Tray:** Optional `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\RustyClips` toggle + `--tray` silent startup.
