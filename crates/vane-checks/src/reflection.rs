//! Reflection engine: locate a payload echo in a response and classify the
//! context it landed in (HTML body, tag, attribute, comment, script string,
//! JS code, CSS). Pure — takes bytes, returns contexts.

/// Where an echo of the payload was found and what surrounds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReflectContext {
    /// Inside element text: `>ECHO<`
    HtmlText,
    /// Inside a tag name/structure: `<EC...`
    InsideTag,
    /// Inside a quoted attribute value: `attr="ECHO"`
    AttrDouble,
    /// Inside a single-quoted attribute value: `attr='ECHO'`
    AttrSingle,
    /// Inside an unquoted attribute: `attr=ECHO`
    AttrUnquoted,
    /// Inside an HTML comment: `<!-- ECHO -->`
    Comment,
    /// Inside a <script> block string literal
    ScriptString,
    /// Inside <script> code (not a string)
    ScriptCode,
    /// Inside <style> content
    Style,
}

/// All occurrences of `needle` (ASCII case-insensitive) with classified contexts.
pub fn find_reflections(body: &[u8], needle: &[u8]) -> Vec<(usize, ReflectContext)> {
    let mut out = Vec::new();
    if needle.is_empty() {
        return out;
    }
    let text = String::from_utf8_lossy(body);
    let lower_text = text.to_ascii_lowercase();
    let lower_needle = String::from_utf8_lossy(needle).to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower_text[from..].find(&lower_needle) {
        let pos = from + rel;
        out.push((pos, classify(body, pos)));
        from = pos + needle.len().max(1);
    }
    out
}

/// Classify the context at byte offset `pos` by scanning backwards for the
/// nearest structural marker (`<` or `>`), then analyzing the enclosing tag.
/// Conservative: unknown → HtmlText.
fn classify(body: &[u8], pos: usize) -> ReflectContext {
    let start = pos.saturating_sub(4096);
    let back = &body[start..pos];

    // 1. Find the nearest `<` or `>` walking backward (quote-unaware: raw
    //    markers decide text-vs-tag; quotes are analyzed afterwards).
    let mut marker: Option<(usize, u8)> = None;
    for (i, &b) in back.iter().enumerate().rev() {
        if b == b'<' || b == b'>' {
            marker = Some((i, b));
            break;
        }
    }
    let Some((m_idx, m_kind)) = marker else {
        return ReflectContext::HtmlText;
    };

    if m_kind == b'>' {
        // pos is in element text. Which element? Find the `<` opening the
        // tag this `>` closes.
        let tag_lt = back[..m_idx].iter().rposition(|&b| b == b'<');
        let Some(lt) = tag_lt else {
            return ReflectContext::HtmlText;
        };
        let tag_name = tag_name_of(back, lt);
        match tag_name.as_str() {
            "script" => {
                // string or code? parity of quotes between the tag close and pos
                let between = &back[m_idx + 1..];
                let qc = quote_context(between);
                match qc {
                    ReflectContext::AttrDouble | ReflectContext::AttrSingle => {
                        ReflectContext::ScriptString
                    }
                    _ => ReflectContext::ScriptCode,
                }
            }
            "style" => ReflectContext::Style,
            _ => ReflectContext::HtmlText,
        }
    } else {
        // pos is inside a tag: `<tag ... POS ... >`
        let tag_name = tag_name_of(back, m_idx);
        match tag_name.as_str() {
            t if t.starts_with("!--") => return ReflectContext::Comment,
            "script" | "style" => return ReflectContext::InsideTag,
            _ => {}
        }
        // attribute analysis: from tag name end to pos
        let tag_open_end = m_idx + 1 + tag_name.len();
        let attr_zone = &back[tag_open_end.min(back.len())..];
        quote_context(attr_zone)
    }
}

/// Tag name after the `<` at `lt` (lowercased; handles `!--` comments).
fn tag_name_of(back: &[u8], lt: usize) -> String {
    let rest = &back[lt + 1..];
    let end = rest
        .iter()
        .position(|b| b.is_ascii_whitespace() || *b == b'>')
        .unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).to_ascii_lowercase()
}

/// Given the bytes between a tag's opening and the echo position, decide the
/// attribute context by quote parity and `=` presence.
fn quote_context(zone: &[u8]) -> ReflectContext {
    let mut dq = 0u32;
    let mut sq = 0u32;
    for &b in zone {
        match b {
            b'"' => dq += 1,
            b'\'' => sq += 1,
            _ => {}
        }
    }
    if dq % 2 == 1 {
        ReflectContext::AttrDouble
    } else if sq % 2 == 1 {
        ReflectContext::AttrSingle
    } else if zone.contains(&b'=') {
        ReflectContext::AttrUnquoted
    } else {
        ReflectContext::InsideTag
    }
}

/// Breakout payloads that reach script execution per context. The marker
/// value must be embedded so evidence can point at it.
pub fn breakout_probe(context: ReflectContext, marker: &str) -> Vec<Vec<u8>> {
    let m = marker.to_string();
    match context {
        ReflectContext::HtmlText => vec![
            format!("<script>{m}</script>").into_bytes(),
            format!("<img src=x onerror={m}>").into_bytes(),
        ],
        ReflectContext::AttrDouble | ReflectContext::AttrSingle | ReflectContext::AttrUnquoted => {
            vec![format!("\"><script>{m}</script>").into_bytes()]
        }
        ReflectContext::InsideTag => vec![format!("x onmouseover={m}>").into_bytes()],
        ReflectContext::Comment => vec![format!("--><script>{m}</script>").into_bytes()],
        ReflectContext::ScriptString => vec![format!("</script><script>{m}</script>").into_bytes()],
        ReflectContext::ScriptCode => vec![m.to_string().into_bytes()],
        ReflectContext::Style => vec![format!("</style><script>{m}</script>").into_bytes()],
    }
}

/// Did the response reflect our payload into an *executable* position?
/// `marker` is the unique token inside the probe (e.g. an alert-style canary).
pub fn executed(body: &[u8], marker: &[u8]) -> bool {
    // Executed = the raw marker appears inside a <script> element in the body.
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    let marker_s = String::from_utf8_lossy(marker).to_ascii_lowercase();
    if marker_s.is_empty() {
        return false;
    }
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("<script") {
        let script_start = search_from + rel;
        let Some(rel_end) = lower[script_start..].find("</script>") else {
            break;
        };
        let script_end = script_start + rel_end;
        if lower[script_start..script_end].contains(&marker_s) {
            return true;
        }
        search_from = script_end + 9;
    }
    false
}

/// Second-order variant: does `marker` appear somewhere the browser would
/// execute it? Accepts the inside-`<script>` case (via [`executed`]) plus the
/// common inline event-handler attributes (`onerror`, `onload`, …), because a
/// stored payload may render as `<img src=x onerror=MARKER()>` rather than a
/// script element.
pub fn detonates(body: &[u8], marker: &[u8]) -> bool {
    if executed(body, marker) {
        return true;
    }
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    let marker_s = String::from_utf8_lossy(marker).to_ascii_lowercase();
    if marker_s.is_empty() {
        return false;
    }
    const EVENTS: &[&str] = &[
        "onerror",
        "onload",
        "onfocus",
        "onclick",
        "onmouseover",
        "onmouseenter",
        "onsubmit",
        "onanimationstart",
        "ontoggle",
    ];
    for ev in EVENTS {
        for needle in [
            format!("{ev}={marker_s}"),
            format!("{ev}=\"{marker_s}"),
            format!("{ev}='{marker_s}"),
        ] {
            let mut from = 0;
            while let Some(rel) = lower[from..].find(&needle) {
                let pos = from + rel;
                if inside_open_tag(&lower, pos) {
                    return true;
                }
                from = pos + needle.len();
            }
        }
    }
    false
}

/// True when `pos` sits between a real `<` and its closing `>` — i.e. inside
/// an HTML tag. Escaped text like `&lt;img ... onerror=MARKER&gt;` has no
/// literal `<` before the event name, so its nearest structural character is
/// the `>` of the preceding tag and this returns false.
fn inside_open_tag(lower: &str, pos: usize) -> bool {
    match lower[..pos].rfind(['<', '>']) {
        Some(i) => lower.as_bytes()[i] == b'<',
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_text_context() {
        let body = b"<html><body>Hello USERNAME here</body></html>";
        let refs = find_reflections(body, b"USERNAME");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].1, ReflectContext::HtmlText);
    }

    #[test]
    fn classifies_double_quoted_attr() {
        let body = b"<input value=\"USERNAME\">";
        let refs = find_reflections(body, b"USERNAME");
        assert_eq!(refs[0].1, ReflectContext::AttrDouble);
    }

    #[test]
    fn classifies_script_string() {
        let body = b"<script>var x = \"USERNAME\";</script>";
        let refs = find_reflections(body, b"USERNAME");
        assert_eq!(refs[0].1, ReflectContext::ScriptString);
    }

    #[test]
    fn classifies_comment() {
        let body = b"<!-- USERNAME -->";
        assert_eq!(
            find_reflections(body, b"USERNAME")[0].1,
            ReflectContext::Comment
        );
    }

    #[test]
    fn execution_marker_detected_in_script() {
        let body = b"<p>hi</p><script>vaneMARKER42()</script>";
        assert!(executed(body, b"vaneMARKER42"));
        assert!(!executed(b"<p>vaneMARKER42</p>", b"vaneMARKER42"));
    }

    #[test]
    fn multiple_reflections_found() {
        let body = b"<a href=USERNAME>x</a><div>USERNAME</div>";
        assert_eq!(find_reflections(body, b"USERNAME").len(), 2);
    }

    #[test]
    fn detonates_accepts_script_and_event_handlers() {
        assert!(detonates(b"<script>MARK()</script>", b"MARK"));
        assert!(detonates(b"<img src=x onerror=MARK()>", b"MARK"));
        assert!(detonates(b"<img src=x onerror=\"MARK()\">", b"MARK"));
        assert!(detonates(b"<svg onload='MARK()'>", b"MARK"));
        // A plain-text echo does not execute.
        assert!(!detonates(b"<p>MARK</p>", b"MARK"));
        // A marker in a benign attribute value does not execute.
        assert!(!detonates(b"<a title=\"MARK\">x</a>", b"MARK"));
        // HTML-escaped markup is text, not a live tag.
        assert!(!detonates(
            b"<li>&lt;img src=x onerror=MARK()&gt;</li>",
            b"MARK"
        ));
        assert!(!detonates(
            b"<li>&lt;script&gt;MARK()&lt;/script&gt;</li>",
            b"MARK"
        ));
    }
}
