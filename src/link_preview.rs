use image::ImageFormat;
use image::imageops::FilterType;
use std::io::Cursor;
use std::net::IpAddr;

/// Structured metadata fetched for a copied public URL.
#[derive(Debug, Clone, Default)]
pub struct LinkPreviewData {
    pub title: Option<String>,
    pub description: Option<String>,
    pub site_name: Option<String>,
    pub thumbnail_png: Option<Vec<u8>>,
}

/// Provide immediate, zero-network site/resource hints for well-known URLs and `.pdf` links.
pub fn instant_link_hint(url: &str) -> (Option<String>, Option<String>) {
    let trimmed = url.trim();
    let Some((scheme_rest, path_and_query)) = split_host_and_path(trimmed) else {
        return (None, None);
    };
    let host = scheme_rest.to_ascii_lowercase();
    let clean_path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/');
    let file_name = clean_path.rsplit('/').next().unwrap_or("");

    if file_name.to_ascii_lowercase().ends_with(".pdf") && !file_name.is_empty() {
        return (Some("PDF Document".to_string()), Some(file_name.to_string()));
    }

    if host == "github.com" || host.ends_with(".github.com") {
        let parts: Vec<&str> = clean_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let title = match parts.as_slice() {
            [owner, repo, ..] => Some(format!("{owner}/{repo}")),
            [owner] => Some(owner.to_string()),
            _ => None,
        };
        return (Some("GitHub".to_string()), title);
    }

    if host.contains("youtube.com") || host == "youtu.be" {
        return (Some("YouTube".to_string()), None);
    }
    if host.contains("docs.google.com") {
        return (Some("Google Docs".to_string()), None);
    }
    if host.contains("drive.google.com") {
        return (Some("Google Drive".to_string()), None);
    }
    if host.contains("figma.com") {
        return (Some("Figma".to_string()), None);
    }
    if host.contains("notion.so") || host.contains("notion.site") {
        return (Some("Notion".to_string()), None);
    }

    (None, None)
}

/// Guard against SSRF or leaking localhost, LAN, credentialed, or token-bearing URLs.
pub fn is_safe_public_preview_url(url: &str) -> bool {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return false;
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }

    let host = if authority.starts_with('[') {
        authority
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };

    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".arpa")
    {
        return false;
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || v4.is_documentation())
            }
            IpAddr::V6(v6) => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80)
            }
        };
    }

    if let Some((_, query)) = lower.split_once('?') {
        let q = query.split('#').next().unwrap_or("");
        for sensitive in [
            "token=",
            "access_token=",
            "id_token=",
            "auth=",
            "secret=",
            "password=",
            "passwd=",
            "api_key=",
            "apikey=",
            "signature=",
            "x-amz-signature=",
        ] {
            if q.contains(sensitive) {
                return false;
            }
        }
    }

    true
}

/// Fetch HTML metadata and optional OG/favicon thumbnail for a safe public URL using WinHTTP.
pub fn fetch_link_preview(url: &str) -> Option<LinkPreviewData> {
    if !is_safe_public_preview_url(url) {
        return None;
    }

    #[cfg(windows)]
    {
        if let Some(yt_id) = extract_youtube_video_id(url) {
            if let Some(yt) = fetch_youtube_preview_winhttp(url, &yt_id) {
                return Some(yt);
            }
        }
        fetch_link_preview_winhttp(url)
    }

    #[cfg(not(windows))]
    {
        None
    }
}

/// Parse `<title>`, `og:*`, `<meta name="description">`, and image/icon hints from HTML head markup.
pub fn parse_html_link_meta(
    html: &str,
    base_url: &str,
) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    let head_slice = match html.to_ascii_lowercase().find("</head>") {
        Some(idx) => &html[..idx.min(html.len())],
        None => &html[..html.len().min(48 * 1024)],
    };

    let raw_title = extract_tag_inner(head_slice, "title");
    let mut og_title: Option<String> = None;
    let mut og_desc: Option<String> = None;
    let mut meta_desc: Option<String> = None;
    let mut og_site: Option<String> = None;
    let mut og_image: Option<String> = None;
    let mut icon_href: Option<String> = None;

    for tag in iter_tags(head_slice) {
        let lower = tag.to_ascii_lowercase();
        if lower.starts_with("<meta") {
            let key = extract_attr(tag, "property")
                .or_else(|| extract_attr(tag, "name"))
                .unwrap_or_default()
                .to_ascii_lowercase();
            let content = extract_attr(tag, "content");
            let Some(val) = content.map(|c| clean_meta_text(&c, 260)).filter(|s| !s.is_empty())
            else {
                continue;
            };
            match key.as_str() {
                "og:title" | "twitter:title" if og_title.is_none() => og_title = Some(val),
                "og:description" | "twitter:description" if og_desc.is_none() => {
                    og_desc = Some(val)
                }
                "description" if meta_desc.is_none() => meta_desc = Some(val),
                "og:site_name" | "application-name" if og_site.is_none() => og_site = Some(val),
                "og:image" | "og:image:secure_url" | "twitter:image" if og_image.is_none() => {
                    og_image = resolve_url(base_url, &val);
                }
                _ => {}
            }
        } else if lower.starts_with("<link") && icon_href.is_none() {
            let rel = extract_attr(tag, "rel")
                .unwrap_or_default()
                .to_ascii_lowercase();
            if rel.contains("apple-touch-icon") || rel == "icon" || rel == "shortcut icon" {
                if let Some(href) = extract_attr(tag, "href") {
                    let cleaned = decode_html_entities(href.trim());
                    if !cleaned.to_ascii_lowercase().ends_with(".svg") {
                        icon_href = resolve_url(base_url, &cleaned);
                    }
                }
            }
        }
    }

    let title = og_title
        .or_else(|| raw_title.map(|t| clean_meta_text(&t, 180)))
        .filter(|s| !s.is_empty());
    let description = og_desc.or(meta_desc);
    let image = og_image.or(icon_href);
    (title, description, og_site, image)
}

fn split_host_and_path(url: &str) -> Option<(&str, &str)> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    match rest.find('/') {
        Some(idx) => Some((&rest[..idx], &rest[idx..])),
        None => Some((rest, "")),
    }
}

fn resolve_url(base: &str, raw: &str) -> Option<String> {
    let decoded = decode_html_entities(raw.trim());
    let val = decoded.trim();
    if val.is_empty() || val.starts_with("data:") {
        return None;
    }
    if val.starts_with("https://") || val.starts_with("http://") {
        return Some(val.to_string());
    }
    let scheme = if base.starts_with("https://") {
        "https:"
    } else if base.starts_with("http://") {
        "http:"
    } else {
        return None;
    };
    if val.starts_with("//") {
        return Some(format!("{scheme}{val}"));
    }
    let (host, _) = split_host_and_path(base)?;
    if val.starts_with('/') {
        Some(format!("{scheme}//{host}{val}"))
    } else {
        Some(format!("{scheme}//{host}/{val}"))
    }
}

fn iter_tags(html: &str) -> Vec<&str> {
    let mut tags = Vec::new();
    let bytes = html.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some(rel_end) = html[i..].find('>') {
                tags.push(&html[i..=i + rel_end]);
                i += rel_end + 1;
                continue;
            }
            break;
        }
        i += 1;
    }
    tags
}

fn extract_tag_inner(html: &str, tag: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start_tag = lower.find(&open)?;
    let gt = lower[start_tag..].find('>')? + start_tag + 1;
    let end_tag = lower[gt..].find(&close)? + gt;
    Some(html[gt..end_tag].to_string())
}

fn extract_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0;
    while let Some(idx) = lower[pos..].find(attr_name) {
        let abs = pos + idx;
        let prev_ok = abs == 0
            || matches!(
                bytes[abs - 1],
                b' ' | b'\t' | b'\r' | b'\n'
            );
        let after = abs + attr_name.len();
        if prev_ok && after < bytes.len() {
            let mut cursor = after;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'=' {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() {
                    let quote = bytes[cursor];
                    if quote == b'"' || quote == b'\'' {
                        let val_start = cursor + 1;
                        if let Some(rel_end) = tag[val_start..].find(quote as char) {
                            return Some(tag[val_start..val_start + rel_end].to_string());
                        }
                    } else {
                        let val_start = cursor;
                        let rel_end = tag[val_start..]
                            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                            .unwrap_or(tag.len() - val_start);
                        return Some(tag[val_start..val_start + rel_end].to_string());
                    }
                }
            }
        }
        pos = after;
    }
    None
}

fn decode_html_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
        .replace("&ndash;", "–")
        .replace("&mdash;", "—")
}

fn clean_meta_text(s: &str, max_chars: usize) -> String {
    let decoded = decode_html_entities(s);
    let collapsed = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut out: String = collapsed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn decode_and_resize_thumb(raw: &[u8]) -> Option<Vec<u8>> {
    let img = image::load_from_memory(raw).ok()?;
    let (w, h) = (img.width(), img.height());
    if w == 0 || h == 0 {
        return None;
    }
    let resized = if w > 320 || h > 200 {
        img.resize(320, 200, FilterType::Triangle)
    } else {
        img
    };
    let mut out = Cursor::new(Vec::new());
    resized.write_to(&mut out, ImageFormat::Png).ok()?;
    Some(out.into_inner())
}

#[cfg(windows)]
fn fetch_youtube_preview_winhttp(url: &str, video_id: &str) -> Option<LinkPreviewData> {
    let encoded_url = urlencoding_simple(url);
    let oembed_url = format!("https://www.youtube.com/oembed?url={encoded_url}&format=json");
    let mut title: Option<String> = None;
    let mut author: Option<String> = None;

    if let Some((_, json_bytes)) = winhttp_get(&oembed_url, 32 * 1024)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&json_bytes)
    {
        title = val
            .get("title")
            .and_then(|v| v.as_str())
            .map(|s| clean_meta_text(s, 180))
            .filter(|s| !s.is_empty());
        author = val
            .get("author_name")
            .and_then(|v| v.as_str())
            .map(|s| clean_meta_text(s, 100))
            .filter(|s| !s.is_empty());
    }

    let thumb_url = format!("https://i.ytimg.com/vi/{video_id}/hqdefault.jpg");
    let thumbnail_png = winhttp_get(&thumb_url, 1536 * 1024)
        .and_then(|(_, bytes)| decode_and_resize_thumb(&bytes));

    if title.is_none() && thumbnail_png.is_none() {
        return None;
    }

    Some(LinkPreviewData {
        title,
        description: author.map(|a| format!("YouTube · {a}")),
        site_name: Some("YouTube".to_string()),
        thumbnail_png,
    })
}

fn extract_youtube_video_id(url: &str) -> Option<String> {
    let (host_raw, path_q) = split_host_and_path(url.trim())?;
    let host = host_raw.to_ascii_lowercase();
    if host == "youtu.be" {
        let id = path_q.trim_start_matches('/').split(['?', '#', '/']).next()?;
        return valid_yt_id(id);
    }
    if host.ends_with("youtube.com") || host.ends_with("youtube-nocookie.com") {
        let (path, query) = match path_q.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_q, None),
        };
        if let Some(q) = query {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=')
                    && k == "v"
                {
                    let clean = v.split('#').next().unwrap_or(v);
                    if let Some(id) = valid_yt_id(clean) {
                        return Some(id);
                    }
                }
            }
        }
        for prefix in ["/shorts/", "/embed/", "/live/"] {
            if let Some(rest) = path.strip_prefix(prefix) {
                let id = rest.split(['/', '?', '#']).next().unwrap_or("");
                if let Some(valid) = valid_yt_id(id) {
                    return Some(valid);
                }
            }
        }
    }
    None
}

fn valid_yt_id(raw: &str) -> Option<String> {
    let s = raw.trim();
    if (6..=20).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(s.to_string())
    } else {
        None
    }
}

#[cfg(windows)]
fn urlencoding_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

#[cfg(windows)]
fn fetch_link_preview_winhttp(url: &str) -> Option<LinkPreviewData> {
    let (content_type, html_bytes) = winhttp_get(url, 96 * 1024)?;
    if content_type.contains("application/pdf") {
        let (_, path_q) = split_host_and_path(url)?;
        let fname = path_q
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        return Some(LinkPreviewData {
            title: fname.or_else(|| Some("PDF Document".to_string())),
            description: Some("Remote PDF document".to_string()),
            site_name: Some("PDF Document".to_string()),
            thumbnail_png: None,
        });
    }
    let is_html = content_type.is_empty()
        || content_type.contains("text/html")
        || content_type.contains("application/xhtml");
    if !is_html {
        if content_type.starts_with("image/") {
            if let Some(thumb) = decode_and_resize_thumb(&html_bytes) {
                return Some(LinkPreviewData {
                    thumbnail_png: Some(thumb),
                    ..Default::default()
                });
            }
        }
        return None;
    }

    let html = String::from_utf8_lossy(&html_bytes);
    let (title, description, site_name, image_url) = parse_html_link_meta(&html, url);

    let thumbnail_png = image_url
        .as_deref()
        .filter(|u| is_safe_public_preview_url(u))
        .and_then(|img_u| {
            let (ct, bytes) = winhttp_get(img_u, 1536 * 1024)?;
            if !ct.is_empty() && !ct.starts_with("image/") && !ct.contains("octet-stream") {
                return None;
            }
            decode_and_resize_thumb(&bytes)
        });

    if title.is_none() && description.is_none() && site_name.is_none() && thumbnail_png.is_none() {
        return None;
    }

    Some(LinkPreviewData {
        title,
        description,
        site_name,
        thumbnail_png,
    })
}

#[cfg(windows)]
fn winhttp_get(url: &str, max_bytes: usize) -> Option<(String, Vec<u8>)> {
    use std::ffi::c_void;
    use std::iter::once;
    use windows::Win32::Networking::WinHttp::{
        URL_COMPONENTS, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
        WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_CONTENT_TYPE, WINHTTP_QUERY_STATUS_CODE,
        WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryHeaders, WinHttpReceiveResponse, WinHttpReadData, WinHttpSendRequest,
        WinHttpSetTimeouts,
    };
    use windows::core::PCWSTR;

    struct HInternetGuard(*mut c_void);
    impl Drop for HInternetGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let url_wide: Vec<u16> = url.encode_utf16().collect();
    let mut host_buf = vec![0u16; 512];
    let mut path_buf = vec![0u16; 2048];
    let mut uc = URL_COMPONENTS {
        dwStructSize: std::mem::size_of::<URL_COMPONENTS>() as u32,
        lpszHostName: windows::core::PWSTR(host_buf.as_mut_ptr()),
        dwHostNameLength: host_buf.len() as u32,
        lpszUrlPath: windows::core::PWSTR(path_buf.as_mut_ptr()),
        dwUrlPathLength: path_buf.len() as u32,
        ..Default::default()
    };

    unsafe { WinHttpCrackUrl(&url_wide, 0, &mut uc) }.ok()?;
    if uc.dwHostNameLength == 0 {
        return None;
    }

    let host_wide: Vec<u16> = host_buf[..uc.dwHostNameLength as usize]
        .iter()
        .copied()
        .chain(once(0))
        .collect();
    let path_str = if uc.dwUrlPathLength > 0 {
        String::from_utf16_lossy(&path_buf[..uc.dwUrlPathLength as usize])
    } else {
        "/".to_string()
    };
    let path_wide: Vec<u16> = path_str.encode_utf16().chain(once(0)).collect();
    let is_https = uc.nScheme.0 == 2; // INTERNET_SCHEME_HTTPS

    let ua: Vec<u16> = "RustyClips/0.1 (Windows)"
        .encode_utf16()
        .chain(once(0))
        .collect();
    let session = unsafe {
        WinHttpOpen(
            PCWSTR(ua.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        return None;
    }
    let _g_session = HInternetGuard(session);
    unsafe {
        let _ = WinHttpSetTimeouts(session, 2000, 2000, 2000, 2500);
    }

    let conn = unsafe { WinHttpConnect(session, PCWSTR(host_wide.as_ptr()), uc.nPort, 0) };
    if conn.is_null() {
        return None;
    }
    let _g_conn = HInternetGuard(conn);

    let verb: Vec<u16> = "GET".encode_utf16().chain(once(0)).collect();
    let flags = if is_https {
        WINHTTP_FLAG_SECURE
    } else {
        WINHTTP_OPEN_REQUEST_FLAGS(0)
    };
    let req = unsafe {
        WinHttpOpenRequest(
            conn,
            PCWSTR(verb.as_ptr()),
            PCWSTR(path_wide.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        )
    };
    if req.is_null() {
        return None;
    }
    let _g_req = HInternetGuard(req);

    unsafe { WinHttpSendRequest(req, None, None, 0, 0, 0) }.ok()?;
    unsafe { WinHttpReceiveResponse(req, std::ptr::null_mut()) }.ok()?;

    let mut status_buf = [0u16; 16];
    let mut status_len = (status_buf.len() * 2) as u32;
    if unsafe {
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE,
            PCWSTR::null(),
            Some(status_buf.as_mut_ptr().cast()),
            &mut status_len,
            std::ptr::null_mut(),
        )
    }
    .is_ok()
    {
        let chars = (status_len as usize) / 2;
        let code: u16 = String::from_utf16_lossy(&status_buf[..chars])
            .trim_end_matches('\0')
            .parse()
            .unwrap_or(0);
        if !(200..400).contains(&code) {
            return None;
        }
    }

    let mut ct_buf = [0u16; 128];
    let mut ct_len = (ct_buf.len() * 2) as u32;
    let content_type = if unsafe {
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_CONTENT_TYPE,
            PCWSTR::null(),
            Some(ct_buf.as_mut_ptr().cast()),
            &mut ct_len,
            std::ptr::null_mut(),
        )
    }
    .is_ok()
    {
        let chars = (ct_len as usize) / 2;
        String::from_utf16_lossy(&ct_buf[..chars])
            .trim_end_matches('\0')
            .to_ascii_lowercase()
    } else {
        String::new()
    };

    let mut data = Vec::new();
    let mut chunk = [0u8; 8192];
    while data.len() < max_bytes {
        let mut read_len: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                req,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read_len,
            )
        };
        if ok.is_err() || read_len == 0 {
            break;
        }
        let take = (read_len as usize).min(max_bytes - data.len());
        data.extend_from_slice(&chunk[..take]);
    }

    Some((content_type, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_url_safety_blocks_private_and_secret_urls() {
        assert!(is_safe_public_preview_url("https://github.com/rust-lang/rust"));
        assert!(is_safe_public_preview_url("http://example.org/docs/guide.pdf"));
        assert!(!is_safe_public_preview_url("http://localhost:3000/test"));
        assert!(!is_safe_public_preview_url("http://127.0.0.1:8080/api"));
        assert!(!is_safe_public_preview_url("http://192.168.1.1/admin"));
        assert!(!is_safe_public_preview_url("http://10.0.0.5/internal"));
        assert!(!is_safe_public_preview_url("https://user:pass@example.com"));
        assert!(!is_safe_public_preview_url("https://app.example.com/cb?token=secret123"));
        assert!(!is_safe_public_preview_url("ftp://example.com/file.zip"));
    }

    #[test]
    fn parses_open_graph_and_title_tags() {
        let html = r#"
            <html><head>
              <title>Fallback &amp; Title</title>
              <meta property="og:title" content="Rusty Clips &mdash; Fast Vault" />
              <meta name="description" content="Encrypted clipboard manager for Windows." />
              <meta property="og:site_name" content="Rusty Suite" />
              <meta property="og:image" content="/social/card.png" />
            </head><body></body></html>
        "#;
        let (title, desc, site, img) = parse_html_link_meta(html, "https://example.com/app");
        assert_eq!(title.as_deref(), Some("Rusty Clips — Fast Vault"));
        assert_eq!(
            desc.as_deref(),
            Some("Encrypted clipboard manager for Windows.")
        );
        assert_eq!(site.as_deref(), Some("Rusty Suite"));
        assert_eq!(img.as_deref(), Some("https://example.com/social/card.png"));
    }

    #[test]
    fn instant_link_hints_extract_pdf_and_github() {
        let (site, title) = instant_link_hint("https://arxiv.org/pdf/2401.00001.pdf?download=1");
        assert_eq!(site.as_deref(), Some("PDF Document"));
        assert_eq!(title.as_deref(), Some("2401.00001.pdf"));

        let (gh_site, gh_title) = instant_link_hint("https://github.com/tauri-apps/tauri");
        assert_eq!(gh_site.as_deref(), Some("GitHub"));
        assert_eq!(gh_title.as_deref(), Some("tauri-apps/tauri"));
    }

    #[test]
    fn extracts_youtube_video_ids_across_formats() {
        assert_eq!(
            extract_youtube_video_id("https://youtu.be/QYquJ-USWOo?t=12").as_deref(),
            Some("QYquJ-USWOo")
        );
        assert_eq!(
            extract_youtube_video_id("https://www.youtube.com/watch?v=m5MDv9qwhU8&list=PL123")
                .as_deref(),
            Some("m5MDv9qwhU8")
        );
        assert_eq!(
            extract_youtube_video_id("https://youtube.com/shorts/AzfA_Velpy4").as_deref(),
            Some("AzfA_Velpy4")
        );
        assert_eq!(extract_youtube_video_id("https://example.com/watch?v=123"), None);
    }
}
