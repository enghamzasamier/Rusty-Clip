# Rusty Clips — Design System (Imported from Rusty Voices)

> Shared visual DNA of the **Rusty** suite (`Rusty Voices` + `Rusty Clips`): **Obsidian matte surfaces (`#09090b`)**, **Molten Orange (`#ff6b22`–`#ff944d`)** accents and glows, high-contrast crisp typography, and zero generic UI bloat.

## 1. Core Color Tokens

### Quick Picker & Floating Toast (`popup.html` / `toast.html`)
```css
:root {
  --bg: #09090b;
  --card: #111115;
  --card-2: #17171e;
  --surface: #111116;
  --border: rgba(255, 255, 255, 0.085);
  --border-soft: rgba(255, 255, 255, 0.055);
  --text: #f6f6f9;
  --text-2: #d6d6e0;
  --muted: #8c8c9e;
  --dim: #5e5e69;

  --orange: #ff6b22;
  --orange-hi: #ff944d;
  --orange-soft: rgba(255, 107, 34, 0.14);
  --orange-glow: rgba(255, 107, 34, 0.34);
  --orange-border: rgba(255, 107, 34, 0.45);

  --emerald: #22c55e;
  --emerald-soft: rgba(34, 197, 94, 0.14);
  --emerald-border: rgba(34, 197, 94, 0.40);
  --warn: #e5a344;
  --danger: #f04a4a;
}
```

### Studio Desktop Window (`ui.html`)
```css
:root {
  --bg: #09090b;
  --sidebar: #0e0e12;
  --surface: #131317;
  --surface-2: #1a1a20;
  --surface-3: #23232b;
  --border: #272731;
  --border-soft: #1c1c23;
  --text: #f5f5f7;
  --text-2: #d4d4dc;
  --muted: #92929f;
  --dim: #5e5e69;
  --amber: #ff6b22;
  --amber-hi: #ff8a42;
  --amber-soft: rgba(255, 107, 34, 0.14);
  --amber-glow: rgba(255, 107, 34, 0.08);
  --amber-border: rgba(255, 107, 34, 0.55);
  --ivory: #f4f4f5;
  --danger: #dc4c4c;
  --radius: 12px;
}
```

## 2. Typography & RTL Support
- **UI Font:** `'Plus Jakarta Sans', 'Inter', 'IBM Plex Sans Arabic', 'Segoe UI', system-ui, sans-serif`
- **Monospace Font:** `'JetBrains Mono', ui-monospace, monospace` (for keyboard badges `.kbd`, hex codes, code snippets, JSON, timestamps, and byte sizes; use `font-variant-numeric: tabular-nums` on counters/timestamps).
- **Bidirectional Arabic/English:** Every clipboard preview, search input, and snippet editor must set `dir="auto"` so Arabic and English text render cleanly side by side.

## 3. Surface Depth, Glows & Micro-Animations
- **Popup Shell Background:**
  ```css
  background:
    radial-gradient(circle at 22% -4%, rgba(255, 107, 34, 0.24), transparent 44%),
    radial-gradient(circle at 88% 106%, rgba(255, 107, 34, 0.08), transparent 40%),
    var(--bg);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.07);
  border: 1px solid rgba(255, 255, 255, 0.095);
  border-radius: 16px;
  ```
- **Custom Studio Titlebar:** `30px` tall `.winbar` (`background: var(--sidebar)`, `border-bottom: 1px solid var(--border-soft)`) with native drag region + custom minimize/maximize/close buttons.
- **Primary CTA Button:** `linear-gradient(180deg, #ff8538 0%, #ed5411 100%)` with `1px solid rgba(255, 160, 96, 0.42)` and warm shadow `0 8px 22px rgba(255, 107, 34, 0.30)`.
- **Mascot Stage & Status States:**
  - `Idle / Listening`: soft molten-orange aura pulse (`#ff6b22`), emerald `LIVE` pill.
  - `Queue Active`: amber pulsing ring (`#f59e0b`) + queue count badge.
  - `Paused / Private Mode`: muted/warn pill (`#e5a344`) — clipboard listener paused cleanly.
  - `Toast Cards`: `356×104` rounded `16px`, semantic accent border (`kind-copied`, `kind-queue`, `kind-skipped`, `kind-snippet`, `kind-ready`, `kind-error`) with auto-drain progress bar and **zero focus stealing**.

## 4. Assets
- `assets/logo.png` — Obsidian rounded squircle icon with glowing molten-orange clip/stack emblem (also used for T3 Code project favicon + tray/window icon).
- `assets/mascot.png` — Tight-framed 3D matte-obsidian cube-bot **Rusty** with glowing molten-orange eyes/smile and clipboard badge.
