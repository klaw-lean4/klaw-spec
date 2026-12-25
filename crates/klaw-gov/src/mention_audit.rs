//! PR·이슈의 사람 @멘션 감사 정본 (`klaw-spec#7`, `INV-01`, `INV-03`, `INV-10`).
//!
//! 두 가지 모드를 함께 제공한다:
//! 1. 단일 텍스트·스레드 게이트 모드: `klaw-gov mention-audit [--text TEXT]` (생략 시 `stdin`)
//!    - Markdown 펜스·인라인 코드·블록 인용·HTML 주석/속성·링크 목적지를 제외한 실제 멘션만 추출한다.
//!    - 같은 로그인 2회 이상 멘션 시 종료 코드 `1`로 실패한다 (`FLAG: @login mentioned N times (>= 2)`).
//! 2. 저장소 단위 사후 감사 모드: `klaw-gov mention-audit --repo owner/repo [--since ISO8601] [--format table|json]`
//!    - `--since` 에 날짜만(`YYYY-MM-DD`) 주면 **UTC 자정**(한국 시각 09:00)으로 해석한다.
//!      한국 시각 자정부터 보려면 `2026-12-10T00:00:00+09:00` 처럼 오프셋을 붙인다.
//!    - GitHub 이 멘션으로 만들지 않는 글자는 세지 않고, 세는 글자는 로그인 단위로 구별한다.
//!    - 대상은 제목·본문·댓글·리뷰·인라인 댓글이고, 기간은 수정 시각(`updated_at`) 기준이다.
//!    - 리뷰 본문의 수정 시각은 REST 응답에 없어 GraphQL 로만 받을 수 있고, 받지 못하면 제출 시각으로
//!      되돌아가면서 그 사실을 출력에 적는다.
//! - 알 수 없는 플래그나 혼합 모드 인자는 침묵 무시(공허 통과, `INV-03`)하지 않고 종료 코드 `2`로 거부한다.

use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct Post {
    pub thread: String,
    pub author: String,
    pub body: String,
    pub kind: String,
    pub url: String,
    /// 제목처럼 본문과 분리된 조각이 같은 글의 서명을 이어받도록 미리 판정한 에이전트 여부.
    pub agent_ctx: Option<bool>,
}

/// 수집 결과. `warnings` 는 감사 결과를 바꾸지 않지만 판정 범위를 좁히는 사실이다.
#[derive(Debug, Default)]
pub struct Collection {
    pub posts: Vec<Post>,
    pub warnings: Vec<String>,
}

/// GitHub 로그인 최대 길이.
const MAX_LOGIN_LEN: usize = 39;

fn fence_open_delim(line: &str) -> Option<(char, usize)> {
    let leading = line.bytes().take_while(|&b| b == b' ').count();
    if leading > 3 {
        return None;
    }
    let rest = &line[leading..];
    let ch = rest.chars().next()?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let count = rest.chars().take_while(|&c| c == ch).count();
    if count < 3 {
        return None;
    }
    // CommonMark: 백틱 펜스의 정보 문자열에는 백틱이 올 수 없다(` ```foo``` ` 는 인라인 코드다).
    if ch == '`' && rest[count..].contains('`') {
        return None;
    }
    Some((ch, count))
}

fn is_fence_close(line: &str, fch: char, flen: usize) -> bool {
    let leading = line.bytes().take_while(|&b| b == b' ').count();
    if leading > 3 {
        return false;
    }
    let rest = &line[leading..];
    let count = rest.chars().take_while(|&c| c == fch).count();
    count >= flen
        && rest[count..]
            .trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
            .is_empty()
}

/// 문단을 끊고 새 블록을 시작하는 줄의 종류.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParagraphInterrupt {
    /// 주제 구분선(`***`·`___`·`- - -`)이나 setext 제목 밑줄(`---`·`===`)처럼
    /// 그 줄 자체가 한 블록인 경계.
    ThematicOrSetext,
    /// 문단을 끊는 목록 항목(`- item`·`1. item`). 항목 내용이 뒤 줄로 이어질 수 있다.
    ListItem,
}

/// CommonMark 문단 중단 규칙으로 이 줄이 앞 문단을 끊는지 본다.
///
/// - 주제 구분선: 같은 `-`·`_`·`*` 3개 이상, 사이 공백 허용.
/// - setext 밑줄: `=` 1개 이상이나 `-` 2개 이상. 빈 항목 `-` 하나는 문단을
///   끊지 못하는 음성 대조군이라 제외한다.
/// - 목록: 내용 있는 글머리 항목은 끊고, 순서 항목은 1부터 시작할 때만 끊는다.
///   `2. item`과 빈 항목(`-`, `1.`)은 문단 연속 줄이다.
/// - 앞 공백 4칸 이상은 들여쓴 연속 줄이라 끊지 않는다.
fn paragraph_interrupt(line: &str) -> Option<ParagraphInterrupt> {
    let lead = line.bytes().take_while(|b| *b == b' ').count();
    if lead > 3 {
        return None;
    }
    let rest = line[lead..].trim_end_matches([' ', '\t', '\r']);
    if rest.is_empty() {
        return None;
    }
    let bytes = rest.as_bytes();
    let first = bytes[0];
    if matches!(first, b'-' | b'_' | b'*')
        && bytes
            .iter()
            .all(|b| *b == first || matches!(b, b' ' | b'\t'))
        && bytes.iter().filter(|b| **b == first).count() >= 3
    {
        return Some(ParagraphInterrupt::ThematicOrSetext);
    }
    if bytes.iter().all(|b| *b == b'=') || (bytes.len() >= 2 && bytes.iter().all(|b| *b == b'-')) {
        return Some(ParagraphInterrupt::ThematicOrSetext);
    }
    if matches!(first, b'-' | b'+' | b'*')
        && bytes.get(1).is_some_and(|b| matches!(b, b' ' | b'\t'))
        && !rest[2..].trim().is_empty()
    {
        return Some(ParagraphInterrupt::ListItem);
    }
    let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if (1..=9).contains(&digits)
        && rest[..digits].parse::<u32>() == Ok(1)
        && bytes.get(digits).is_some_and(|b| matches!(b, b'.' | b')'))
        && bytes
            .get(digits + 1)
            .is_some_and(|b| matches!(b, b' ' | b'\t'))
        && !rest[digits + 2..].trim().is_empty()
    {
        return Some(ParagraphInterrupt::ListItem);
    }
    None
}

/// 인용 문단의 lazy 연속 줄이 끝나는 자리(새 블록이 시작되는 줄)인지 본다.
fn starts_new_block(trimmed: &str) -> bool {
    if paragraph_interrupt(trimmed).is_some() {
        return true;
    }
    if trimmed.starts_with('#') || trimmed.starts_with('>') || trimmed.starts_with('<') {
        return true;
    }
    if fence_open_delim(trimmed).is_some() {
        return true;
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if matches!(first, '-' | '*' | '+') {
        return chars.next().is_some_and(char::is_whitespace);
    }
    if first.is_ascii_digit() {
        let rest: String = chars.collect();
        let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        return rest.starts_with(". ") || rest.starts_with(") ");
    }
    false
}

/// 인용 접두(`>`, 중첩 포함)의 깊이와 접두를 뗀 내용을 돌려준다.
/// 펜스·HTML 주석 상태는 열린 인용 깊이를 함께 기록해야 인용이 끝난 뒤 본문으로 새지 않는다.
fn quote_depth(line: &str) -> (usize, &str) {
    let mut depth = 0usize;
    let mut rest = line;
    loop {
        let lead = rest.bytes().take_while(|&b| b == b' ').count();
        if lead > 3 {
            break;
        }
        let after_lead = &rest[lead..];
        if let Some(after) = after_lead.strip_prefix('>') {
            depth += 1;
            rest = after.strip_prefix(' ').unwrap_or(after);
        } else {
            break;
        }
    }
    (depth, rest)
}

/// 멘션으로 세지 않는 글(펜스·주석·블록 인용·들여쓴 코드 블록·HTML 속성·링크)을 지운다.
///
/// GitHub 은 닫히지 않은 HTML 주석을 문서 끝까지 감추고, 블록 인용 문단의 다음 줄을
/// 인용의 연속 줄로 보고(`> 인용` 다음 줄 `@alice`), 빈 줄 없이 이어지는 들여쓰기는
/// 코드 블록이 아니라 문단의 연속 줄로 본다.
pub fn strip_non_mentions(body: &str) -> String {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE
        .get_or_init(|| Regex::new(r"<https?://[^>]*>|https?://\S+").expect("valid url regex"));

    let mut kept: Vec<String> = Vec::new();
    // 펜스·주석이 열린 인용 깊이까지 기록한다. 인용 안에서 열린 펜스·주석은
    // 인용이 끝나면 함께 끝나고, 본문 펜스는 인용 줄로 닫히지 않는다.
    let mut fence: Option<(char, usize, usize)> = None;
    let mut in_comment: Option<usize> = None;
    // 인라인 코드 스팬 안에서 열린 HTML 주석. 서명 경로와 동일하게 주석 내부
    // 경계 줄(주제 구분선·목록·ATX 제목)은 문단 경계로 치지 않는다.
    let mut span_comment = false;
    let mut inline_tick: Option<usize> = None;
    let mut quote_lazy = false;
    let mut code_block = false;
    let mut blank_before = true;

    for raw in body.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.trim().is_empty() {
            // 문단 경계에서는 인라인 코드 쌍을 이어 붙이지 않는다.
            // 인용 안에서 열린 펜스·미닫힘 주석도 인용과 함께 끝난다.
            inline_tick = None;
            span_comment = false;
            quote_lazy = false;
            code_block = false;
            blank_before = true;
            if fence.is_some_and(|(_, _, d)| d > 0) {
                fence = None;
            }
            if in_comment.is_some_and(|d| d > 0) {
                in_comment = None;
            }
            kept.push(String::new());
            continue;
        }
        let (depth, probe) = quote_depth(line);
        // 이후 처리는 인용 접두를 뗀 내용을 쓰고, 인용 깊이는 depth 에 그대로 남긴다.
        // 다줄 주석이 닫힌 줄에서 `-->` 앞의 인용 기호를 잘라도 인용 안 멘션을 본문으로 오인하지 않는다.
        let mut content = probe;
        let mut fence_just_ended = false;
        if let Some((fch, flen, fdepth)) = fence {
            if fdepth > 0 && depth < fdepth {
                // 인용이 끝나면 그 안의 펜스도 끝난다. 이 줄은 인용의 연속 줄이 아니다.
                fence = None;
                fence_just_ended = true;
                quote_lazy = false;
            } else {
                if depth == fdepth && is_fence_close(probe, fch, flen) {
                    fence = None;
                }
                continue;
            }
        }
        // HTML 주석 안에서는 펜스 표시를 펜스로 읽지 않는다.
        if let Some(cdepth) = in_comment {
            if cdepth > 0 && depth < cdepth {
                // 인용 안에서 열린 미닫힘 주석은 인용 밖으로 나오면 끝난다.
                // 이 줄에 닫힘 표지가 있으면 그 뒤는 lazy 연속이 아니라 본문으로 이어 읽는다.
                in_comment = None;
                if let Some(p) = content.find("-->") {
                    content = &content[p + 3..];
                    quote_lazy = false;
                    if content.trim().is_empty() {
                        inline_tick = None;
                        span_comment = false;
                        quote_lazy = false;
                        code_block = false;
                        blank_before = true;
                        kept.push(String::new());
                        continue;
                    }
                }
            } else {
                match content.find("-->") {
                    Some(p) => {
                        in_comment = None;
                        content = &content[p + 3..];
                        if content.trim().is_empty() {
                            inline_tick = None;
                            span_comment = false;
                            quote_lazy = false;
                            code_block = false;
                            blank_before = true;
                            kept.push(String::new());
                            continue;
                        }
                    }
                    None => continue,
                }
            }
        }
        let mut span_comment_closed_here = false;
        if span_comment {
            if depth > 0 {
                span_comment = false;
                inline_tick = None;
            } else {
                let arrow_pos = content.find("-->");
                let before_arrow = match arrow_pos {
                    Some(p) => &content[..p],
                    None => content,
                };
                if inline_tick.is_some_and(|ticks| {
                    find_closing_ticks(before_arrow.as_bytes(), ticks).is_some()
                }) {
                    // 주석이 닫히기 전에 코드 스팬을 닫는 백틱 런이 먼저 나오면, 앞서 본
                    // `<!--`는 코드 스팬 안의 리터럴 글자였으므로 주석 상태를 해제한다.
                    span_comment = false;
                } else if let Some(p) = arrow_pos {
                    span_comment = false;
                    span_comment_closed_here = true;
                    content = &content[p + 3..];
                } else {
                    // 주석 내부 줄은 경계·펜스 판정에서 제외하고, 뒤 단계의 문단 스캔이
                    // 경계 줄로 오인하지 않도록 중립 줄로 바꿔 둔다.
                    kept.push(".".to_string());
                    blank_before = false;
                    continue;
                }
            }
        }
        if !span_comment_closed_here {
            if let Some((ch, len)) = fence_open_delim(content) {
                fence = Some((ch, len, depth));
                inline_tick = None;
                span_comment = false;
                blank_before = false;
                if !kept.last().is_some_and(String::is_empty) {
                    kept.push(String::new());
                }
                continue;
            }
        }
        // 문단을 끊는 블록 경계(주제 구분선·setext·목록·ATX 제목)에서는 앞 문단의
        // 미닫힘 인라인 코드 스팬이 이어지지 않는다. 경계 뒤 주석이 코드 스팬 안에
        // 있는 것으로 오인되지 않도록 스크럽 전에 스팬 상태를 닫는다. 주석이 닫힌
        // 줄의 뒷부분은 줄머리가 아니므로 경계 판정은 인용을 뗀 원줄(probe)로 하되,
        // 코드 스팬 안 주석이 이 줄에서 닫힌 경우에는 줄머리가 주석 내부였으므로 제외한다.
        let interrupt = if span_comment_closed_here {
            None
        } else {
            paragraph_interrupt(probe)
        };
        if !span_comment_closed_here && (interrupt.is_some() || is_atx_heading_line(probe)) {
            inline_tick = None;
            span_comment = false;
        }
        let cleaned = scrub_comments_and_code_spans(
            content,
            &mut in_comment,
            depth,
            &mut inline_tick,
            &mut span_comment,
        );
        if span_comment_closed_here {
            quote_lazy = false;
            code_block = false;
            blank_before = false;
            if cleaned.trim().is_empty() {
                kept.push(". -->".to_string());
            } else {
                kept.push(format!(". --> {cleaned}"));
            }
            continue;
        }
        let line = cleaned.as_str();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            quote_lazy = false;
            code_block = false;
            blank_before = true;
            kept.push(String::new());
            continue;
        }
        if depth > 0 {
            quote_lazy = true;
            blank_before = false;
            inline_tick = None;
            span_comment = false;
            if !kept.last().is_some_and(String::is_empty) {
                kept.push(String::new());
            }
            continue;
        }
        if quote_lazy && !fence_just_ended && !starts_new_block(trimmed) {
            // 인용 문단의 lazy 연속 줄.
            blank_before = false;
            continue;
        }
        if line.starts_with("    ") || line.starts_with('\t') {
            if code_block || blank_before {
                code_block = true;
                blank_before = false;
                inline_tick = None;
                span_comment = false;
                if !kept.last().is_some_and(String::is_empty) {
                    kept.push(String::new());
                }
                continue;
            }
            // 빈 줄 없이 문단에 이어지는 들여쓰기는 연속 줄이다.
            blank_before = false;
            quote_lazy = false;
            kept.push(line.to_string());
            continue;
        }
        code_block = false;
        quote_lazy = false;
        // 주제 구분선·setext 밑줄은 그 줄로 블록이 끝나므로 다음 들여쓴 줄은
        // 문단 연속이 아니라 들여쓴 코드 블록이다. 목록 항목은 내용이 이어진다.
        blank_before = interrupt == Some(ParagraphInterrupt::ThematicOrSetext);
        kept.push(line.to_string());
    }
    let text = kept.join("\n");
    let text = strip_inline_and_html(&text);
    let text = strip_link_destinations(&text);
    url_re.replace_all(&text, " ").into_owned()
}

/// 링크 목적지(`[글](목적지)`)만 지운다. 여는 `[` 짝이 없거나 목적지 모양이
/// 링크가 아닌 괄호 구간(수식·설명 괄호·여러 줄 구간)은 본문 그대로 둔다.
fn strip_link_destinations(s: &str) -> String {
    fn inner(s: &str, depth: usize) -> String {
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                let ch = s[i + 1..].chars().next().unwrap();
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if bytes[i] == b'[' && depth < 64 {
                if let Some(close) = matching_bracket(s, i) {
                    if bytes.get(close + 1) == Some(&b'(') {
                        if let Some(end) = link_destination_end(s, close + 1) {
                            out.push('[');
                            out.push_str(&inner(&s[i + 1..close], depth + 1));
                            out.push_str("] ");
                            i = end;
                            continue;
                        }
                    }
                }
            }
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }
    inner(s, 0)
}

/// `[` 에 짝이 되는 `]` 위치. 중첩 대괄호와 이스케이프를 센다.
fn matching_bracket(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// `(` 에서 시작하는 링크 목적지의 끝(닫는 `)` 다음) 위치.
/// 목적지는 꺾쇠 형태이거나 공백 없는 토큰(균형 잡힌 괄호 허용)이고,
/// 선택 제목(`"..."`·`'...'`·`(...)`)이 붙을 수 있다. 빈 줄이 끼면 링크가 아니다.
fn link_destination_end(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = open + 1;
    // 공백은 줄바꿈 하나까지만 건너뛴다. 빈 줄이 끼면 문단이 끊겨 링크가 아니다.
    let skip_ws = |mut j: usize| -> Option<usize> {
        let mut newlines = 0usize;
        while let Some(&b) = bytes.get(j) {
            if b == b' ' || b == b'\t' || b == b'\r' {
                j += 1;
            } else if b == b'\n' {
                newlines += 1;
                if newlines > 1 {
                    return None;
                }
                j += 1;
            } else {
                break;
            }
        }
        Some(j)
    };
    i = skip_ws(i)?;
    if bytes.get(i) == Some(&b'<') {
        // 꺾쇠 목적지: 안에 개행·`<`·이스케이프 없는 `>` 가 없어야 한다.
        i += 1;
        loop {
            match bytes.get(i) {
                None | Some(b'\n') | Some(b'<') => return None,
                Some(b'\\') => i += 2,
                Some(b'>') => {
                    i += 1;
                    break;
                }
                Some(_) => i += 1,
            }
        }
    } else if bytes.get(i) != Some(&b')') {
        // 맨 목적지: 공백·제어문자에서 끝나고 괄호는 균형이 맞아야 한다.
        let mut parens = 0usize;
        let start = i;
        while let Some(&b) = bytes.get(i) {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b' ' || b == b'\t' || b == b'\n' || b < 0x20 {
                break;
            }
            if b == b'(' {
                parens += 1;
            } else if b == b')' {
                if parens == 0 {
                    break;
                }
                parens -= 1;
            }
            i += 1;
        }
        if i == start || parens != 0 {
            return None;
        }
    }
    i = skip_ws(i)?;
    // 선택 제목
    if let Some(&q) = bytes.get(i) {
        if q == b'"' || q == b'\'' || q == b'(' {
            let close = if q == b'(' { b')' } else { q };
            i += 1;
            loop {
                match bytes.get(i) {
                    None => return None,
                    Some(b'\n') => {
                        // 제목 안 줄바꿈은 되지만 빈 줄은 안 된다.
                        let mut j = i + 1;
                        while bytes.get(j).is_some_and(|b| *b == b' ' || *b == b'\t') {
                            j += 1;
                        }
                        if bytes.get(j) == Some(&b'\n') {
                            return None;
                        }
                        i += 1;
                    }
                    Some(b'\\') => i += 2,
                    Some(&b) if b == close => {
                        i += 1;
                        break;
                    }
                    Some(&b) if q == b'(' && b == b'(' => return None,
                    Some(_) => i += 1,
                }
            }
            i = skip_ws(i)?;
        }
    }
    if bytes.get(i) == Some(&b')') {
        Some(i + 1)
    } else {
        None
    }
}

fn update_span_comment(segment: &str, span_comment: &mut bool) {
    let mut rest = segment;
    loop {
        if *span_comment {
            match rest.find("-->") {
                Some(p) => {
                    *span_comment = false;
                    rest = &rest[p + 3..];
                }
                None => break,
            }
        } else {
            match rest.find("<!--") {
                Some(p) => {
                    *span_comment = true;
                    rest = &rest[p + 4..];
                }
                None => break,
            }
        }
    }
}

/// `<!-- ... -->` 주석을 지우되 인라인 코드 안의 표시는 건드리지 않는다.
/// 인라인 코드 쌍은 문단 안에서 여러 줄에 걸칠 수 있다.
fn scrub_comments_and_code_spans(
    line: &str,
    in_comment: &mut Option<usize>,
    depth: usize,
    inline_tick: &mut Option<usize>,
    span_comment: &mut bool,
) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    loop {
        if in_comment.is_some() {
            match line[i..].find("-->") {
                Some(p) => {
                    *in_comment = None;
                    i += p + 3;
                    out.push(' ');
                    continue;
                }
                None => break,
            }
        }
        if let Some(ticks) = *inline_tick {
            if i >= bytes.len() {
                break;
            }
            let seg_start = i;
            while i < bytes.len() && bytes[i] != b'`' {
                let ch = line[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            update_span_comment(&line[seg_start..i], span_comment);
            if i < bytes.len() && bytes[i] == b'`' {
                let start = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                let run = i - start;
                out.push_str(&line[start..i]);
                if run == ticks {
                    *inline_tick = None;
                    *span_comment = false;
                }
            }
            continue;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let ticks = i - start;
            if let Some(close_rel) = find_closing_ticks(&bytes[i..], ticks) {
                let end = i + close_rel + ticks;
                out.push_str(&line[start..end]);
                i = end;
            } else {
                // 다음 줄로 이어질 수 있는 인라인 코드 구간.
                *inline_tick = Some(ticks);
                update_span_comment(&line[i..], span_comment);
                out.push_str(&line[start..]);
                break;
            }
            continue;
        }
        if line[i..].starts_with("<!--") {
            *in_comment = Some(depth);
            i += 4;
            out.push(' ');
            continue;
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

enum HtmlTagKind {
    OpenPre,
    ClosePre,
    OpenCode,
    CloseCode,
    Other,
}

fn classify_html_tag(s: &str, start: usize) -> Option<(usize, HtmlTagKind)> {
    let end = html_tag_end(s, start)?;
    let inner = &s[start + 1..end - 1];
    let (closing, rest) = match inner.strip_prefix('/') {
        Some(r) => (true, r),
        None => (false, inner),
    };
    let name_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
        .count();
    let name = &rest[..name_len];
    let after_name = &rest[name_len..];
    if !after_name.is_empty()
        && !after_name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_whitespace() || b == b'/')
    {
        return Some((end, HtmlTagKind::Other));
    }
    let self_closing = !closing && inner.trim_end().ends_with('/');
    let kind = if name.eq_ignore_ascii_case("pre") {
        if closing {
            HtmlTagKind::ClosePre
        } else if self_closing {
            HtmlTagKind::Other
        } else {
            HtmlTagKind::OpenPre
        }
    } else if name.eq_ignore_ascii_case("code") {
        if closing {
            HtmlTagKind::CloseCode
        } else if self_closing {
            HtmlTagKind::Other
        } else {
            HtmlTagKind::OpenCode
        }
    } else {
        HtmlTagKind::Other
    };
    Some((end, kind))
}

fn is_atx_heading_line(line: &str) -> bool {
    let lead = line.bytes().take_while(|b| *b == b' ').count();
    if lead > 3 {
        return false;
    }
    let rest = &line[lead..];
    let hashes = rest.bytes().take_while(|b| *b == b'#').count();
    (1..=6).contains(&hashes)
        && (hashes == rest.len() || matches!(rest.as_bytes()[hashes], b' ' | b'\t'))
}

fn paragraph_end_offset(s: &str, from: usize) -> usize {
    let bytes = s.as_bytes();
    if from >= bytes.len() {
        return bytes.len();
    }
    if let Some(first_rel) = s[from..].find('\n') {
        let first_nl = from + first_rel;
        let first_line = &s[from..first_nl];
        // 줄머리에서 시작한 주제 구분선·setext 밑줄은 그 줄 자체가 한 블록이다.
        // 목록 항목은 내용이 다음 줄로 이어질 수 있어 여기서 끊지 않는다.
        let at_line_start = from == 0 || bytes[from - 1] == b'\n';
        if is_atx_heading_line(first_line)
            || (at_line_start
                && paragraph_interrupt(first_line) == Some(ParagraphInterrupt::ThematicOrSetext))
        {
            return first_nl;
        }
    }
    let mut i = from;
    while let Some(nl_rel) = s[i..].find('\n') {
        let nl = i + nl_rel;
        let next_start = nl + 1;
        let next_end = s[next_start..]
            .find('\n')
            .map(|p| next_start + p)
            .unwrap_or(bytes.len());
        let next_line = &s[next_start..next_end];
        // 빈 줄·ATX 제목뿐 아니라 주제 구분선·setext·문단을 끊는 목록도
        // 인라인 코드 스팬과 미닫힘 `<code>`가 넘지 못하는 문단 경계다.
        if next_line.trim().is_empty()
            || is_atx_heading_line(next_line)
            || paragraph_interrupt(next_line).is_some()
        {
            return nl;
        }
        i = next_start;
    }
    bytes.len()
}

/// 인라인 코드 스팬, `<code>`·`<pre>` 블록, 일반 HTML 태그를 CommonMark 순서(왼쪽→오른쪽)로 한 번에 지운다.
/// `` `<code>` @alice `</code>` `` 와 `<pre><code>x</code> @alice</pre>` 가 서로를 깨뜨리지 않는다.
/// 닫히지 않은 인라인 `<code>`(`<pre>` 밖)는 인라인 백틱 코드 스팬과 같이 문단 경계에서 닫힌다.
fn strip_inline_and_html(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut pre_depth = 0usize;
    let mut code_depth = 0usize;
    let mut para_end = paragraph_end_offset(s, 0);

    while i < bytes.len() {
        if i > para_end {
            para_end = paragraph_end_offset(s, i);
        }
        if bytes[i] == b'\n' {
            let at_para_end = i == para_end;
            out.push('\n');
            i += 1;
            if at_para_end && pre_depth == 0 {
                code_depth = 0;
            }
            if i > para_end {
                para_end = paragraph_end_offset(s, i);
            }
            continue;
        }
        if pre_depth > 0 || code_depth > 0 {
            if bytes[i] == b'<' {
                if let Some((end, kind)) = classify_html_tag(s, i) {
                    match kind {
                        HtmlTagKind::OpenPre => pre_depth += 1,
                        HtmlTagKind::ClosePre => pre_depth = pre_depth.saturating_sub(1),
                        HtmlTagKind::OpenCode => code_depth += 1,
                        HtmlTagKind::CloseCode => code_depth = code_depth.saturating_sub(1),
                        HtmlTagKind::Other => {}
                    }
                    out.push(' ');
                    i = end;
                    continue;
                }
            }
            let ch = s[i..].chars().next().unwrap();
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let ticks = i - start;
            let search_end = para_end.max(i).min(bytes.len());
            if let Some(rel) = find_closing_ticks(&bytes[i..search_end], ticks) {
                out.push(' ');
                i += rel + ticks;
            } else {
                out.push_str(&s[start..i]);
            }
            continue;
        }
        if bytes[i] == b'<' {
            if s[i..].starts_with("<!--") {
                out.push(' ');
                match s[i + 4..].find("-->") {
                    Some(rel) => {
                        i += 4 + rel + 3;
                        continue;
                    }
                    None => break,
                }
            }
            if let Some((end, kind)) = classify_html_tag(s, i) {
                match kind {
                    HtmlTagKind::OpenPre => pre_depth += 1,
                    HtmlTagKind::OpenCode => code_depth += 1,
                    HtmlTagKind::ClosePre | HtmlTagKind::CloseCode | HtmlTagKind::Other => {}
                }
                out.push(' ');
                i = end;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn html_tag_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'<') {
        return None;
    }
    let mut i = start + 1;
    if bytes.get(i) == Some(&b'/') {
        i += 1;
    }
    let first = *bytes.get(i)?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
        i += 1;
    }
    if bytes.get(start + 1) == Some(&b'/') {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        return (bytes.get(i) == Some(&b'>')).then_some(i + 1);
    }
    if !bytes
        .get(i)
        .is_some_and(|b| b.is_ascii_whitespace() || matches!(*b, b'/' | b'>'))
    {
        return None;
    }
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        match bytes.get(i).copied()? {
            b'>' => return Some(i + 1),
            b'/' => {
                i += 1;
                return (bytes.get(i) == Some(&b'>')).then_some(i + 1);
            }
            b'<' => return None,
            _ => {}
        }
        let attr_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'/' | b'>' | b'<')
        {
            i += 1;
        }
        if i == attr_start {
            return None;
        }
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if bytes.get(j) != Some(&b'=') {
            i = j;
            continue;
        }
        i = j + 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        match bytes.get(i).copied()? {
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                i += 1;
            }
            b'>' | b'<' => return None,
            _ => {
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'>' | b'<')
                {
                    i += 1;
                }
            }
        }
    }
    None
}

fn find_closing_ticks(hay: &[u8], ticks: usize) -> Option<usize> {
    let mut i = 0;
    while i < hay.len() {
        if hay[i] == b'`' {
            let start = i;
            while i < hay.len() && hay[i] == b'`' {
                i += 1;
            }
            if i - start == ticks {
                return Some(start);
            }
        } else {
            i += 1;
        }
    }
    None
}

/// `@` 뒤 로그인을 읽는다. 팀 멘션(`@org/team`)은 조직과 팀을 함께 남겨 서로 다른 팀을
/// 구별하고, 끝에 붙은 하이픈은 로그인에 넣지 않는다(로그인은 하이픈으로 끝나지 않는다).
fn scan_login(chars: &[char], start: usize) -> (String, usize) {
    let mut j = start;
    while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '-') {
        j += 1;
    }
    let mut end = j;
    while end > start && chars[end - 1] == '-' {
        end -= 1;
    }
    let mut login: String = chars[start..end]
        .iter()
        .collect::<String>()
        .to_ascii_lowercase();
    let mut pos = j;
    // 봇 로그인은 `dependabot[bot]` 처럼 `[bot]` 이 붙는다. `[` 앞에서 끊지 않는다.
    if !login.is_empty()
        && pos + 5 <= chars.len()
        && chars[pos..pos + 5]
            .iter()
            .collect::<String>()
            .eq_ignore_ascii_case("[bot]")
    {
        login.push_str("[bot]");
        pos += 5;
    } else if !login.is_empty() && pos < chars.len() && chars[pos] == '/' && pos + 1 < chars.len() {
        let tstart = pos + 1;
        if chars[tstart].is_ascii_alphanumeric() {
            let mut k = tstart;
            while k < chars.len() && (chars[k].is_ascii_alphanumeric() || chars[k] == '-') {
                k += 1;
            }
            let mut tend = k;
            while tend > tstart && chars[tend - 1] == '-' {
                tend -= 1;
            }
            if tend > tstart {
                let team: String = chars[tstart..tend].iter().collect();
                login = format!("{login}/{}", team.to_ascii_lowercase());
                pos = k;
            }
        }
    }
    (login, pos)
}

pub fn extract_mentions(body: &str) -> Vec<String> {
    let text = strip_non_mentions(body);
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '@' {
            let prev_ok = i == 0 || {
                let p = chars[i - 1];
                !(p.is_alphanumeric() || matches!(p, '_' | '`' | '/' | '@' | '.' | '\\'))
            };
            if prev_ok && i + 1 < chars.len() && chars[i + 1].is_ascii_alphanumeric() {
                let (login, pos) = scan_login(&chars, i + 1);
                // 뒤에 한글 조사가 붙어도(`@alice님`) 멘션은 살아 있다. ASCII 로그인 글자와
                // 밑줄만 로그인의 일부로 본다.
                let next_ok = pos >= chars.len()
                    || !(chars[pos].is_ascii_alphanumeric() || chars[pos] == '_');
                let (user, team) = match login.split_once('/') {
                    Some((u, t)) => (u, Some(t)),
                    None => (login.as_str(), None),
                };
                let len_ok = !user.is_empty()
                    && user.chars().count() <= MAX_LOGIN_LEN
                    && team.is_none_or(|t| t.chars().count() <= MAX_LOGIN_LEN);
                if len_ok && next_ok {
                    out.push(login);
                }
                i = pos.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
    out
}

/// 서명 줄에서 인용 접두(`>`, 중첩 포함)를 뗀 내용.
fn signature_body(line: &str) -> (&str, bool) {
    let mut rest = line.trim_start();
    let mut quoted = false;
    while let Some(after) = rest.strip_prefix('>') {
        quoted = true;
        rest = after.trim_start();
    }
    (rest, quoted)
}

/// 서명 판정용으로 한 줄에서 HTML 주석·인라인 코드 스팬·`<pre>`/`<code>` 내용을 뺀 가시 글을 만든다.
/// 인라인 코드 스팬과 `<pre>`·`<code>` 블록은 줄을 넘어 이어지므로 열린 인용 깊이와 함께 상태를 넘긴다.
#[derive(Default, Clone)]
struct SignatureScan {
    in_comment: Option<usize>,
    inline_tick: Option<usize>,
    pre_stack: Vec<usize>,
    code_stack: Vec<usize>,
    /// 같은 문단 안에서 이미 끝까지 탐색했으나 닫는 백틱 런이 없었던 길이(`ticks`)에 대해
    /// 다시 문단 뒤쪽을 훑지 않도록 캐시한다(동일 문단 다중 미닫힘 백틱 이차 시간 방지).
    no_close_ticks_in_para: std::collections::BTreeSet<usize>,
}

impl SignatureScan {
    fn in_pre_or_code(&self) -> bool {
        !self.pre_stack.is_empty() || !self.code_stack.is_empty()
    }

    fn close_paragraph(&mut self) {
        self.inline_tick = None;
        self.no_close_ticks_in_para.clear();
        if self.pre_stack.is_empty() {
            self.code_stack.clear();
        }
    }

    /// HTML 주석 안에 숨은 ATX·펜스 경계는 문단 끝이 아니므로, 주석을 지나갈 때
    /// `no_close_ticks_in_para` 메모를 버린다. 메모는 문단 꼬리 탐색이 숨은 경계에서
    /// 멈춘 경우에도 기록되는데, 주석이 닫힌 뒤의 같은 문단 줄에서는 그 탐색 범위가
    /// 더 넓어지므로 남겨 두면 닫힘 런이 있는데도 "닫힘 없음"으로 오판한다.
    fn invalidate_tail_memo(&mut self) {
        self.no_close_ticks_in_para.clear();
    }

    fn prune_quote_depth(&mut self, eff_depth: usize) {
        if self.in_comment.is_some_and(|d| d > 0 && eff_depth < d) {
            self.in_comment = None;
        }
        while self
            .pre_stack
            .last()
            .is_some_and(|&d| d > 0 && eff_depth < d)
        {
            self.pre_stack.pop();
        }
        while self
            .code_stack
            .last()
            .is_some_and(|&d| d > 0 && eff_depth < d)
        {
            self.code_stack.pop();
        }
    }
}

/// 서명 스캐너가 현재 줄에서 미닫힘 백틱 런(`ticks`개)을 만났을 때만 지연 호출해,
/// 같은 문단의 이어지는 줄을 한 줄씩 훑으며 닫는 백틱 런이 있는지 확인한다.
/// `strip_inline_and_html`의 `paragraph_end_offset`과 동일하게 빈 줄·인용 깊이 전환·펜스·ATX 제목·
/// 주제 구분선·setext·문단을 끊는 목록에서 멈추고,
/// 같은 길이의 닫는 백틱 런을 찾는 즉시 조기 종료하며, 문단 끝까지 없으면 `no_close_ticks_in_para`에 기록해
/// 같은 문단 뒤쪽 줄의 동일 길이 미닫힘 백틱에서 재탐색을 생략한다(O(N) 보장).
fn has_closing_ticks_in_paragraph_tail(
    lines: &[&str],
    start: usize,
    eff_depth: usize,
    ticks: usize,
    st: &mut SignatureScan,
) -> bool {
    if st.no_close_ticks_in_para.contains(&ticks) {
        return false;
    }
    if let Some(rest) = lines.get(start..) {
        for &raw_line in rest {
            let (depth, probe) = quote_depth(raw_line);
            if probe.trim().is_empty() {
                break;
            }
            if depth != eff_depth
                && !(eff_depth > 0 && depth == 0 && !starts_new_block(probe.trim()))
            {
                break;
            }
            if fence_open_delim(probe).is_some()
                || is_atx_heading_line(probe)
                || paragraph_interrupt(probe).is_some()
            {
                break;
            }
            if find_closing_ticks(probe.as_bytes(), ticks).is_some() {
                return true;
            }
        }
    }
    st.no_close_ticks_in_para.insert(ticks);
    false
}

fn signature_visible_line(
    line: &str,
    eff_depth: usize,
    st: &mut SignatureScan,
    tail_ctx: Option<(&[&str], usize)>,
) -> (String, String) {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut sig_out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if st.in_comment.is_some() {
            if let Some(p) = line[i..].find("-->") {
                st.in_comment = None;
                i += p + 3;
                out.push(' ');
                sig_out.push(' ');
                continue;
            }
            break;
        }
        if st.in_pre_or_code() {
            if bytes[i] == b'<' {
                if let Some((end, kind)) = classify_html_tag(line, i) {
                    match kind {
                        HtmlTagKind::OpenPre => st.pre_stack.push(eff_depth),
                        HtmlTagKind::ClosePre => {
                            if st.pre_stack.last().is_some_and(|&d| d == eff_depth) {
                                st.pre_stack.pop();
                            }
                        }
                        HtmlTagKind::OpenCode => st.code_stack.push(eff_depth),
                        HtmlTagKind::CloseCode => {
                            if st.code_stack.last().is_some_and(|&d| d == eff_depth) {
                                st.code_stack.pop();
                            }
                        }
                        HtmlTagKind::Other => {}
                    }
                    sig_out.push_str(&line[i..end]);
                    i = end;
                    out.push(' ');
                    continue;
                }
            }
            let ch = line[i..].chars().next().unwrap();
            sig_out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if let Some(ticks) = st.inline_tick {
            if bytes[i] == b'`' {
                let start = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                sig_out.push_str(&line[start..i]);
                if i - start == ticks {
                    st.inline_tick = None;
                    out.push(' ');
                }
            } else {
                let ch = line[i..].chars().next().unwrap();
                sig_out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let ticks = i - start;
            if let Some(rel) = find_closing_ticks(&bytes[i..], ticks) {
                let end = i + rel + ticks;
                sig_out.push_str(&line[start..end]);
                i = end;
                out.push(' ');
            } else if tail_ctx.is_some_and(|(all_lines, next_idx)| {
                has_closing_ticks_in_paragraph_tail(all_lines, next_idx, eff_depth, ticks, st)
            }) {
                // 닫는 백틱 런이 같은 문단의 뒤 줄에 있을 때만 줄을 넘는 코드 스팬이다.
                st.inline_tick = Some(ticks);
                sig_out.push_str(&line[start..]);
                break;
            } else {
                // CommonMark대로, 문단 안에 짝이 없는 백틱 런은 리터럴이다.
                out.push_str(&line[start..i]);
                sig_out.push_str(&line[start..i]);
            }
            continue;
        }
        if line[i..].starts_with("<!--") {
            st.in_comment = Some(eff_depth);
            i += 4;
            out.push(' ');
            sig_out.push(' ');
            continue;
        }
        if bytes[i] == b'<' {
            if let Some((end, kind)) = classify_html_tag(line, i) {
                match kind {
                    HtmlTagKind::OpenPre => st.pre_stack.push(eff_depth),
                    HtmlTagKind::OpenCode => st.code_stack.push(eff_depth),
                    HtmlTagKind::ClosePre | HtmlTagKind::CloseCode | HtmlTagKind::Other => {}
                }
                sig_out.push_str(&line[i..end]);
                i = end;
                out.push(' ');
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        sig_out.push(ch);
        i += ch.len_utf8();
    }
    (out, sig_out)
}

pub fn is_agent(login: &str, body: &str) -> bool {
    if login.to_ascii_lowercase().ends_with("[bot]") {
        return true;
    }
    static AGENT_SIG_RX: OnceLock<Regex> = OnceLock::new();
    let sig_rx = AGENT_SIG_RX.get_or_init(|| {
        Regex::new(r"^_[^_\n]*\([^)\n]*\bagent\b[^)\n]*\)[^_\n]*_[.]*$")
            .expect("valid agent sig regex")
    });
    static GENERATED_SIG_RX: OnceLock<Regex> = OnceLock::new();
    let generated_rx = GENERATED_SIG_RX.get_or_init(|| {
        Regex::new(r"^_(?:Generated|Written) by [^_\n]+?[._]*$").expect("valid generated sig regex")
    });

    // 서명은 끝자락에 온다. 다만 사람이 서명을 인용하고 자기 글을 이어 쓰는 글은
    // 에이전트 글이 아니므로, 인용된 서명은 그 줄이 마지막 내용 줄일 때만 저자 서명으로 본다.
    let lines: Vec<&str> = body.lines().collect();
    // 펜스·들여쓴 코드 블록·HTML 주석·`<pre>`/`<code>` 안에 적은 서명은 저자 서명이 아니다.
    // 열린 인용 깊이까지 기록해 인용 안에서 열린 블록이 인용 밖 본문 서명을 가리지 않게 하고,
    // 인용 경계(`depth` 전환·lazy 인용 종료)에서는 `strip_non_mentions`와 동일하게 문단 스팬을 닫는다.
    let mut fence: Option<(char, usize, usize)> = None;
    let mut scan = SignatureScan::default();
    let mut in_indented: Option<usize> = None;
    let mut prev_blank = true;
    let mut quote_lazy_depth = 0usize;
    let mut prev_eff_depth = 0usize;
    let mut hidden: Vec<bool> = vec![false; lines.len()];
    let mut quoted_lines: Vec<bool> = vec![false; lines.len()];
    let mut sig_candidates: Vec<String> = vec![String::new(); lines.len()];
    for (k, &raw_line) in lines.iter().enumerate() {
        let (depth, probe) = quote_depth(raw_line);
        if probe.trim().is_empty() {
            quote_lazy_depth = 0;
            in_indented = None;
            if fence.is_some_and(|(_, _, d)| d > 0 && depth < d) {
                fence = None;
            }
            scan.prune_quote_depth(depth);
            scan.close_paragraph();
            if scan.in_comment.is_some() {
                hidden[k] = true;
            }
            if fence.is_none() {
                prev_blank = true;
            }
            prev_eff_depth = depth;
            continue;
        }
        let mut fence_just_ended = false;
        if let Some((fch, flen, fdepth)) = fence {
            if fdepth > 0 && depth < fdepth {
                fence = None;
                fence_just_ended = true;
                quote_lazy_depth = 0;
            } else {
                hidden[k] = true;
                quoted_lines[k] = depth > 0;
                if depth == fdepth && is_fence_close(probe, fch, flen) {
                    fence = None;
                    quote_lazy_depth = 0;
                }
                prev_blank = false;
                prev_eff_depth = depth;
                continue;
            }
        }
        let mut content = probe;
        let eff_depth = if depth > 0 {
            depth
        } else if quote_lazy_depth > 0 && !fence_just_ended && !starts_new_block(content.trim()) {
            quote_lazy_depth
        } else {
            quote_lazy_depth = 0;
            0
        };
        if let Some(cdepth) = scan.in_comment {
            if cdepth > 0 && eff_depth < cdepth {
                scan.in_comment = None;
                if let Some(p) = content.find("-->") {
                    content = &content[p + 3..];
                    quote_lazy_depth = 0;
                    if content.trim().is_empty() {
                        hidden[k] = true;
                        in_indented = None;
                        scan.prune_quote_depth(eff_depth);
                        scan.close_paragraph();
                        prev_blank = true;
                        prev_eff_depth = eff_depth;
                        continue;
                    }
                }
            }
        }
        quoted_lines[k] = eff_depth > 0;
        scan.prune_quote_depth(eff_depth);
        if eff_depth != prev_eff_depth {
            in_indented = None;
            scan.close_paragraph();
        }
        if scan.in_comment.is_some() {
            hidden[k] = true;
            scan.invalidate_tail_memo();
            if let Some(p) = content.find("-->") {
                scan.in_comment = None;
                let rest = &content[p + 3..];
                if !rest.trim().is_empty() {
                    let (cleaned, sig_line) =
                        signature_visible_line(rest, eff_depth, &mut scan, Some((&lines, k + 1)));
                    sig_candidates[k] = sig_line;
                    if !cleaned.trim().is_empty() {
                        hidden[k] = false;
                    }
                }
                if hidden[k] && scan.inline_tick.is_none() && !scan.in_pre_or_code() {
                    quote_lazy_depth = 0;
                } else if eff_depth > 0 {
                    quote_lazy_depth = eff_depth;
                }
            }
            prev_blank = false;
            prev_eff_depth = eff_depth;
            continue;
        }
        if in_indented == Some(eff_depth) {
            if content.starts_with("    ") || content.starts_with('\t') {
                hidden[k] = true;
                quote_lazy_depth = 0;
                prev_blank = false;
                prev_eff_depth = eff_depth;
                continue;
            }
            in_indented = None;
        } else {
            in_indented = None;
        }
        if let Some((ch, len)) = fence_open_delim(content) {
            hidden[k] = true;
            fence = Some((ch, len, eff_depth));
            quote_lazy_depth = 0;
            scan.close_paragraph();
            prev_blank = false;
            prev_eff_depth = eff_depth;
            continue;
        }
        if prev_blank && (content.starts_with("    ") || content.starts_with('\t')) {
            hidden[k] = true;
            in_indented = Some(eff_depth);
            quote_lazy_depth = 0;
            scan.close_paragraph();
            prev_blank = false;
            prev_eff_depth = eff_depth;
            continue;
        }
        let atx = is_atx_heading_line(content);
        // 주제 구분선·setext·문단을 끊는 목록도 문단 경계다. 앞 문단의 미닫힘
        // 인라인 코드 스팬·`<code>`와 닫힘 없음 메모가 경계 뒤로 넘어가지 않게
        // 닫는다(주석·펜스·들여쓴 코드 안에 숨은 경계 줄은 위에서 이미 걸러졌다).
        // 주석이 닫힌 줄의 뒷부분은 줄머리가 아니므로 경계 판정은 원줄(probe)로 한다.
        let interrupt = paragraph_interrupt(probe);
        if atx || interrupt.is_some() {
            scan.close_paragraph();
        }
        let thematic_or_setext = interrupt == Some(ParagraphInterrupt::ThematicOrSetext);
        let tail_ctx = (!atx && !thematic_or_setext).then_some((lines.as_slice(), k + 1));
        let (cleaned, sig_line) = signature_visible_line(content, eff_depth, &mut scan, tail_ctx);
        sig_candidates[k] = sig_line;
        if cleaned.trim().is_empty() {
            hidden[k] = true;
        }
        // ATX 제목과 주제 구분선·setext 밑줄은 한 줄 블록이라 인라인 코드 스팬·
        // 인라인 `<code>`가 다음 줄로 이어지지 않는다. 목록 항목은 이어질 수 있다.
        // 주석 전용 줄(가시 글자도 없고 열린 인라인 코드·태그도 없음)은 문단이 아니므로
        // 인용의 lazy 연속을 열지 않는다(`strip_non_mentions`와 정합).
        if atx || thematic_or_setext {
            quote_lazy_depth = 0;
            scan.close_paragraph();
        } else if hidden[k] && scan.inline_tick.is_none() && !scan.in_pre_or_code() {
            quote_lazy_depth = 0;
        } else if eff_depth > 0 {
            quote_lazy_depth = eff_depth;
        }
        // 주제 구분선·setext 뒤 들여쓴 줄은 문단 연속이 아니라 들여쓴 코드 블록이다.
        prev_blank = thematic_or_setext;
        prev_eff_depth = eff_depth;
    }
    let tail_start = lines.len().saturating_sub(20);
    let nonblank: Vec<usize> = (tail_start..lines.len())
        .filter(|&k| !hidden[k] && !lines[k].trim().is_empty())
        .collect();
    let last = nonblank.last().copied();
    for &k in &nonblank {
        let (_, literal_quoted) = signature_body(lines[k]);
        let quoted = literal_quoted || quoted_lines[k];
        let content = sig_candidates[k].trim();
        if !(sig_rx.is_match(content) || generated_rx.is_match(content)) {
            continue;
        }
        if quoted && Some(k) != last {
            continue;
        }
        return true;
    }
    false
}

pub fn audit_posts(posts: &[Post]) -> Value {
    let mut cnt: BTreeMap<(String, String), (u64, u64, Vec<String>)> = BTreeMap::new();
    for p in posts {
        let agent = p.agent_ctx.unwrap_or_else(|| is_agent(&p.author, &p.body));
        let author_lc = p.author.to_ascii_lowercase();
        for login in extract_mentions(&p.body) {
            if login == author_lc {
                continue;
            }
            // 봇 계정(`dependabot[bot]` 등) 멘션은 사람을 향한 멘션이 아니다.
            if login.to_ascii_lowercase().ends_with("[bot]") {
                continue;
            }
            let entry = cnt
                .entry((p.thread.clone(), login))
                .or_insert((0, 0, Vec::new()));
            if agent {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
            entry.2.push(if p.url.is_empty() {
                p.kind.clone()
            } else {
                p.url.clone()
            });
        }
    }
    let mut rows = Vec::new();
    let mut violations = Vec::new();
    for ((thread, login), (ag, hu, wh)) in cnt {
        let total = ag + hu;
        let row = json!({
            "thread": thread,
            "login": login,
            "agent": ag,
            "human": hu,
            "total": total,
            "where": wh,
        });
        if ag > 0 || total > 1 {
            violations.push(row.clone());
        }
        rows.push(row);
    }
    json!({
        "rows": rows,
        "violations": violations,
    })
}

/// 단일 텍스트·메시지 목록에서 Markdown/HTML 비멘션 문맥을 제거한 뒤 2회 이상 반복 멘션된 로그인을 찾는다.
pub fn audit_thread(messages: &[String]) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for msg in messages {
        for login in extract_mentions(msg) {
            if login.to_ascii_lowercase().ends_with("[bot]") {
                continue;
            }
            *counts.entry(login).or_insert(0) += 1;
        }
    }
    counts.into_iter().filter(|(_, c)| *c >= 2).collect()
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Howard Hinnant civil-from-days 역연산: proleptic Gregorian `YYYY-MM-DD` -> Unix epoch 일수(`1970-01-01` = 0).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + i64::from(doe) - 719_468
}

/// Unix epoch 일수 -> proleptic Gregorian `(year, month, day)`.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m, d)
}

fn parse_fixed_digits_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn parse_ymd_prefix(s: &str) -> Option<(i32, u32, u32, &str)> {
    let bytes = s.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year = parse_fixed_digits_bytes(bytes.get(0..4)?)? as i32;
    let month = parse_fixed_digits_bytes(bytes.get(5..7)?)?;
    let day = parse_fixed_digits_bytes(bytes.get(8..10)?)?;
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }
    // `bytes[0..10]`이 모두 ASCII 숫자·`-`로 검증되었으므로 바이트 인덱스 10은 항상 UTF-8 문자 경계다.
    Some((year, month, day, s.get(10..)?))
}

/// `--since` 값과 API 시각을 같은 척도(UTC epoch 초)로 읽는다. 문자열 비교는 시간대가
/// 다른 값을 잘못 자르고, 날짜만 준 값과 잘못된 값을 걸러 내지 못한다.
pub fn parse_ts(text: &str) -> Result<i64, String> {
    let err = || {
        format!(
            "ISO8601 날짜나 시각이 아님: {:?} (YYYY-MM-DD 또는 RFC3339)",
            text.trim()
        )
    };
    let t = text.trim();
    if t.is_empty() {
        return Err("시각 값이 비어 있음".into());
    }
    let (year, month, day, rest) = parse_ymd_prefix(t).ok_or_else(err)?;
    if rest.is_empty() {
        return Ok(days_from_civil(year, month, day) * 86_400);
    }
    let rest_bytes = rest.as_bytes();
    if rest_bytes.len() < 9 || !matches!(rest_bytes[0], b'T' | b't' | b' ') {
        return Err(err());
    }
    let tb = &rest_bytes[1..];
    if tb.len() < 8 || tb[2] != b':' || tb[5] != b':' {
        return Err(err());
    }
    let hour = tb
        .get(0..2)
        .and_then(parse_fixed_digits_bytes)
        .ok_or_else(err)?;
    let minute = tb
        .get(3..5)
        .and_then(parse_fixed_digits_bytes)
        .ok_or_else(err)?;
    let second = tb
        .get(6..8)
        .and_then(parse_fixed_digits_bytes)
        .ok_or_else(err)?;
    if hour > 23 || minute > 59 || second > 60 {
        return Err(err());
    }
    let sec_norm = second.min(59);
    // `rest_bytes[0..9]`가 모두 ASCII 구분자·숫자로 검증되었으므로 바이트 인덱스 9는 항상 UTF-8 문자 경계다.
    let mut after_sec = rest.get(9..).ok_or_else(err)?;
    if let Some(frac_rest) = after_sec.strip_prefix('.') {
        let digits_len = frac_rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return Err(err());
        }
        after_sec = frac_rest.get(digits_len..).ok_or_else(err)?;
    }
    let ab = after_sec.as_bytes();
    let offset_secs: i64 = if ab == b"Z" || ab == b"z" {
        0
    } else if ab.len() == 6 && matches!(ab[0], b'+' | b'-') && ab[3] == b':' {
        let sign = if ab[0] == b'+' { 1i64 } else { -1i64 };
        let oh = ab
            .get(1..3)
            .and_then(parse_fixed_digits_bytes)
            .ok_or_else(err)?;
        let om = ab
            .get(4..6)
            .and_then(parse_fixed_digits_bytes)
            .ok_or_else(err)?;
        if oh > 23 || om > 59 {
            return Err(err());
        }
        sign * (i64::from(oh) * 3_600 + i64::from(om) * 60)
    } else {
        return Err(err());
    };
    let day_secs = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(sec_norm);
    Ok(days_from_civil(year, month, day) * 86_400 + day_secs - offset_secs)
}

fn fmt_utc_iso(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let rem = ts.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    if (0..=9999).contains(&year) {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:+05}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    }
}

fn now_utc_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    fmt_utc_iso(secs)
}

fn field_ts(v: &Value, key: &str) -> Option<i64> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| parse_ts(s).ok())
}

/// 만든 시각이 아니더라도 수정 시각이 기간 안이면 감사한다. 오래된 본문을 기간 안에
/// 고쳐 멘션을 넣은 경우가 여기 걸린다.
fn in_window(v: &Value, since: i64) -> bool {
    [field_ts(v, "updated_at"), field_ts(v, "created_at")]
        .into_iter()
        .flatten()
        .any(|t| t >= since)
}

fn issue_number(item: &Value) -> Option<u64> {
    item.get("number")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
}

/// 이슈·PR 한 건의 제목과 본문. 제목도 멘션을 만들 수 있으므로 함께 감사한다.
fn posts_from_issue(item: &Value, since: i64, thread: &str) -> Vec<Post> {
    let mut posts = Vec::new();
    if !in_window(item, since) {
        return posts;
    }
    let author = item["user"]["login"].as_str().unwrap_or("").to_string();
    let url = item["html_url"].as_str().unwrap_or("").to_string();
    let title = item["title"].as_str().unwrap_or("").trim();
    let body = item["body"].as_str().unwrap_or("");
    // 제목은 본문과 따로 감사하되, 본문 말미 서명으로 에이전트 글임을 상속한다.
    let agent_ctx = is_agent(&author, body);
    if !title.is_empty() {
        posts.push(Post {
            thread: thread.to_string(),
            author: author.clone(),
            body: title.to_string(),
            kind: "title".into(),
            url: url.clone(),
            agent_ctx: Some(agent_ctx),
        });
    }
    if !body.trim().is_empty() {
        posts.push(Post {
            thread: thread.to_string(),
            author,
            body: body.to_string(),
            kind: "body".into(),
            url,
            agent_ctx: Some(agent_ctx),
        });
    }
    posts
}

fn posts_from_comment(comment: &Value, since: i64, thread: &str, kind: &str) -> Option<Post> {
    let body = comment["body"].as_str().unwrap_or("");
    if body.trim().is_empty() || !in_window(comment, since) {
        return None;
    }
    Some(Post {
        thread: thread.to_string(),
        author: comment["user"]["login"].as_str().unwrap_or("").to_string(),
        body: body.to_string(),
        kind: kind.to_string(),
        url: comment["html_url"].as_str().unwrap_or("").to_string(),
        agent_ctx: None,
    })
}

fn posts_from_review(review: &Value, since: i64, thread: &str) -> Option<Post> {
    let body = review["body"].as_str().unwrap_or("");
    if body.trim().is_empty() {
        return None;
    }
    let ts = [
        field_ts(review, "updated_at"),
        field_ts(review, "submitted_at"),
        field_ts(review, "created_at"),
    ]
    .into_iter()
    .flatten()
    .max();
    if !ts.is_some_and(|t| t >= since) {
        return None;
    }
    Some(Post {
        thread: thread.to_string(),
        author: review["user"]["login"].as_str().unwrap_or("").to_string(),
        body: body.to_string(),
        kind: "review".into(),
        url: review["html_url"].as_str().unwrap_or("").to_string(),
        agent_ctx: None,
    })
}

/// URL 경로·질의에 넣을 값을 퍼센트 인코딩한다. 저장소 이름이나 시각 값에 든 `&`, `#`,
/// `../` 가 조회 대상을 바꾸지 못하게 한다.
fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn validate_repo(repo: &str) -> Result<(), String> {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = RX.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").expect("valid repo regex")
    });
    if !rx.is_match(repo) {
        return Err(format!("--repo 는 owner/repo 형식이어야 함: {repo:?}"));
    }
    // `.`·`..` 구성요소는 점이 인코딩되지 않아 API 경로를 조작할 수 있다.
    if let Some((owner, name)) = repo.split_once('/') {
        if matches!(owner, "." | "..") || matches!(name, "." | "..") {
            return Err(format!(
                "--repo 에 `.` 또는 `..` 경로 구성요소를 쓸 수 없음: {repo:?}"
            ));
        }
    }
    Ok(())
}

/// `gh api` 응답 본문을 목록으로 읽는다. 빈 본문이나 목록이 아닌 응답(객체·스칼라)을
/// 0건 또는 1건으로 세면 부분 수집·전송 이상이 조용히 성공(INV-03 공허 통과)하므로 오류로 끝낸다.
pub fn parse_gh_list(body: &str) -> Result<Vec<Value>, String> {
    if body.trim().is_empty() {
        return Err("빈 응답 본문 (최소 `[]` JSON 배열이어야 함)".into());
    }
    let data: Value = serde_json::from_str(body).map_err(|e| format!("JSON 파싱 실패: {e}"))?;
    match data {
        Value::Array(items) => Ok(items),
        other => {
            let shown: String = other.to_string().chars().take(120).collect();
            Err(format!("목록이 아닌 응답: {shown}"))
        }
    }
}

/// REST 목록 한 쪽의 결정론적 지문(직렬화 바이트 길이 + 두 개의 고정 시드 64-bit FNV-1a 해시).
/// 쪽 전체 문자열을 `BTreeSet`에 전량 보관하지 않고 24바이트 고정 크기 지문만 보관한다.
type RestPageDigest = (usize, u64, u64);

struct DualFnvWriter {
    len: usize,
    h1: u64,
    h2: u64,
}

impl DualFnvWriter {
    fn new() -> Self {
        Self {
            len: 0,
            h1: 0xcbf2_9ce4_8422_2325,
            h2: 0x8422_2325_cbf2_9ce4,
        }
    }

    fn finish(self) -> RestPageDigest {
        (self.len, self.h1, self.h2)
    }
}

impl std::io::Write for DualFnvWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.len = self.len.saturating_add(buf.len());
        for &b in buf {
            self.h1 ^= u64::from(b);
            self.h1 = self.h1.wrapping_mul(0x0100_0000_01b3);
            self.h2 = self
                .h2
                .wrapping_add(u64::from(b))
                .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn rest_page_digest(items: &[Value]) -> RestPageDigest {
    let mut w = DualFnvWriter::new();
    let _ = serde_json::to_writer(&mut w, items);
    w.finish()
}

/// REST 목록 다음 쪽 번호를 검증한다. 쪽 상한 초과와 같은 내용의 쪽 반복은 오류다.
/// 페이지 인자를 무시하는 프록시·셰임이나 응답 이상이 무한 루프·API 소진으로 이어지지 않게
/// GraphQL 리뷰 경로 `advance_cursor`와 대칭으로 fail-closed 한다.
fn advance_rest_page(
    seen_pages: &mut std::collections::BTreeSet<RestPageDigest>,
    page: usize,
    items: &[Value],
) -> Result<usize, String> {
    const MAX_PAGES: usize = 1000;
    if page >= MAX_PAGES {
        return Err(format!("REST 목록 쪽이 {MAX_PAGES}쪽을 넘음"));
    }
    let key = rest_page_digest(items);
    if !seen_pages.insert(key) {
        return Err(format!("REST 목록 {page}쪽이 이전 쪽과 반복됨"));
    }
    Ok(page + 1)
}

fn gh_get_all_with_bin(gh_bin: &std::ffi::OsStr, path: &str) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let mut page = 1usize;
    let mut seen_pages: std::collections::BTreeSet<RestPageDigest> =
        std::collections::BTreeSet::new();
    loop {
        let sep = if path.contains('?') { '&' } else { '?' };
        let url = format!("{path}{sep}per_page=100&page={page}");
        let res = Command::new(gh_bin)
            .args(["api", "-X", "GET", &url])
            .output()
            .map_err(|e| format!("gh 실행 실패: {e}"))?;
        if !res.status.success() {
            let msg = String::from_utf8_lossy(&res.stderr).trim().to_string();
            return Err(if msg.is_empty() {
                format!("gh api 비정상 종료 ({:?})", res.status.code())
            } else {
                msg
            });
        }
        let body = String::from_utf8_lossy(&res.stdout);
        let items = parse_gh_list(&body)?;
        let n = items.len();
        if n < 100 {
            out.extend(items);
            return Ok(out);
        }
        let next =
            advance_rest_page(&mut seen_pages, page, &items).map_err(|e| format!("{e}: {path}"))?;
        out.extend(items);
        page = next;
    }
}

/// GraphQL 리뷰 응답 한 쪽을 검증한다. `pullRequest` 가 null 이거나 `nodes` 가 배열이 아니거나
/// `hasNextPage` 인데 `endCursor` 가 없으면 빈·부분 목록으로 성공시키지 않고 오류다.
fn parse_graphql_reviews_page(data: &Value) -> Result<(Vec<Value>, bool, Option<String>), String> {
    let repo_val = data
        .get("data")
        .and_then(|d| d.get("repository"))
        .ok_or_else(|| "GraphQL 응답에 data.repository 가 없음".to_string())?;
    if !repo_val.is_object() {
        return Err("GraphQL 응답의 repository 가 객체가 아님".to_string());
    }
    let pr = repo_val
        .get("pullRequest")
        .filter(|v| v.is_object())
        .ok_or_else(|| "GraphQL 응답의 pullRequest 가 null 이거나 객체가 아님".to_string())?;
    let conn = pr
        .get("reviews")
        .filter(|v| v.is_object())
        .ok_or_else(|| "GraphQL 응답의 reviews 가 객체가 아님".to_string())?;
    let nodes = conn
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| "GraphQL 응답의 reviews.nodes 가 배열이 아님".to_string())?;
    let page_info = conn
        .get("pageInfo")
        .filter(|v| v.is_object())
        .ok_or_else(|| "GraphQL 응답의 reviews.pageInfo 가 객체가 아님".to_string())?;
    let has_next = page_info
        .get("hasNextPage")
        .and_then(Value::as_bool)
        .ok_or_else(|| "GraphQL 응답의 pageInfo.hasNextPage 가 불리언이 아님".to_string())?;
    let mut out = Vec::new();
    for node in nodes {
        if !node.is_object() {
            return Err("GraphQL 응답의 reviews.nodes 항목이 객체가 아님".to_string());
        }
        let body = node
            .get("body")
            .and_then(Value::as_str)
            .ok_or_else(|| "GraphQL 응답의 review.body 가 문자열이 아님".to_string())?;
        let url = node
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| "GraphQL 응답의 review.url 이 문자열이 아님".to_string())?;
        if let Some(author) = node.get("author") {
            if !author.is_null() && !author.is_object() {
                return Err("GraphQL 응답의 review.author 가 객체나 null 이 아님".to_string());
            }
            if let Some(l) = author.get("login") {
                if !l.is_null() && !l.is_string() {
                    return Err("GraphQL 응답의 review.author.login 이 문자열이 아님".to_string());
                }
            }
        }
        for ts_key in ["submittedAt", "updatedAt"] {
            if let Some(v) = node.get(ts_key) {
                if !v.is_null() && !v.is_string() {
                    return Err(format!("GraphQL 응답의 review.{ts_key} 가 문자열이 아님"));
                }
            }
        }
        let is_bot = node["author"]["__typename"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("Bot"));
        let login_val = match node["author"]["login"].as_str() {
            Some(l) if is_bot && !l.is_empty() && !l.to_ascii_lowercase().ends_with("[bot]") => {
                Value::String(format!("{l}[bot]"))
            }
            _ => node["author"]["login"].clone(),
        };
        out.push(json!({
            "body": body,
            "html_url": url,
            "user": {"login": login_val},
            "submitted_at": node["submittedAt"],
            "updated_at": node["updatedAt"],
        }));
    }
    let next = if has_next {
        Some(
            page_info
                .get("endCursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "hasNextPage 가 true 인데 endCursor 가 없음".to_string())?
                .to_string(),
        )
    } else {
        None
    };
    Ok((out, has_next, next))
}

/// PR 리뷰를 GraphQL 로 읽어 수정 시각(`updatedAt`)까지 받는다. REST 리뷰 응답에는
/// 수정 시각이 없어서, 기간 안에 고친 리뷰 본문이 빠진다.
fn gh_graphql_reviews_with_bin(
    gh_bin: &std::ffi::OsStr,
    owner: &str,
    name: &str,
    number: u64,
) -> Result<Vec<Value>, String> {
    const QUERY: &str = "query($owner:String!,$name:String!,$num:Int!,$after:String){\
        repository(owner:$owner,name:$name){pullRequest(number:$num){reviews(first:100,after:$after){\
        pageInfo{hasNextPage endCursor} nodes{author{__typename login} body url submittedAt updatedAt}}}}}";
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors: std::collections::BTreeSet<String> = Default::default();
    loop {
        let mut cmd = Command::new(gh_bin);
        cmd.args([
            "api",
            "graphql",
            "-f",
            &format!("query={QUERY}"),
            "-f",
            &format!("owner={owner}"),
            "-f",
            &format!("name={name}"),
            "-F",
            &format!("num={number}"),
        ]);
        if let Some(c) = cursor.as_deref() {
            cmd.args(["-f", &format!("after={c}")]);
        }
        let res = cmd.output().map_err(|e| format!("gh 실행 실패: {e}"))?;
        if !res.status.success() {
            return Err(String::from_utf8_lossy(&res.stderr).trim().to_string());
        }
        let data: Value = serde_json::from_str(&String::from_utf8_lossy(&res.stdout))
            .map_err(|e| format!("JSON 파싱 실패: {e}"))?;
        if let Some(errors) = data
            .get("errors")
            .filter(|e| e.as_array().is_none_or(|a| !a.is_empty()))
        {
            return Err(format!("GraphQL 오류: {errors}"));
        }
        let (nodes, has_next, next) = parse_graphql_reviews_page(&data)?;
        out.extend(nodes);
        if !has_next {
            break;
        }
        // 같은 커서가 반복되거나 쪽이 끝없이 이어지면 무한 루프 대신 오류로 끝낸다.
        cursor = Some(advance_cursor(&mut seen_cursors, next)?);
    }
    Ok(out)
}

/// 다음 쪽 커서를 검증한다. 이미 본 커서 반복과 쪽 상한 초과는 오류다.
fn advance_cursor(
    seen: &mut std::collections::BTreeSet<String>,
    next: Option<String>,
) -> Result<String, String> {
    const MAX_PAGES: usize = 1000;
    let next = next.ok_or_else(|| "hasNextPage 가 true 인데 endCursor 가 없음".to_string())?;
    if seen.len() >= MAX_PAGES {
        return Err(format!("GraphQL 리뷰 쪽이 {MAX_PAGES}쪽을 넘음"));
    }
    if !seen.insert(next.clone()) {
        return Err("GraphQL 리뷰 커서가 반복됨".to_string());
    }
    Ok(next)
}

fn collect_with_gh(gh_bin: &std::ffi::OsStr, repo: &str, since: i64) -> Result<Collection, String> {
    validate_repo(repo)?;
    let mut collected = Collection::default();
    let mut graphql_ok = true;
    let since_q = pct_encode(&fmt_utc_iso(since));
    let repo_path = repo
        .split('/')
        .map(pct_encode)
        .collect::<Vec<_>>()
        .join("/");
    let items = gh_get_all_with_bin(
        gh_bin,
        &format!("repos/{repo_path}/issues?state=all&since={since_q}"),
    )?;
    for item in items {
        let Some(number) = issue_number(&item) else {
            collected.warnings.push(format!(
                "번호가 없는 항목을 건너뜀: {}",
                item["html_url"].as_str().unwrap_or("(주소 없음)")
            ));
            continue;
        };
        let is_pr = item.get("pull_request").is_some();
        let thread = format!("{} #{number}", if is_pr { "PR" } else { "issue" });
        collected
            .posts
            .extend(posts_from_issue(&item, since, &thread));
        for comment in gh_get_all_with_bin(
            gh_bin,
            &format!("repos/{repo_path}/issues/{number}/comments?since={since_q}"),
        )? {
            if let Some(post) = posts_from_comment(&comment, since, &thread, "comment") {
                collected.posts.push(post);
            }
        }
        if is_pr {
            let (owner, name) = repo.split_once('/').unwrap_or((repo, ""));
            let reviews = if graphql_ok {
                match gh_graphql_reviews_with_bin(gh_bin, owner, name, number) {
                    Ok(reviews) => reviews,
                    Err(e) => {
                        graphql_ok = false;
                        collected.warnings.push(format!(
                            "리뷰 수정 시각을 GraphQL 로 받지 못해 이 실행은 리뷰 제출 시각만 사용: {e}"
                        ));
                        gh_get_all_with_bin(
                            gh_bin,
                            &format!("repos/{repo_path}/pulls/{number}/reviews"),
                        )?
                    }
                }
            } else {
                gh_get_all_with_bin(gh_bin, &format!("repos/{repo_path}/pulls/{number}/reviews"))?
            };
            for review in reviews {
                if let Some(post) = posts_from_review(&review, since, &thread) {
                    collected.posts.push(post);
                }
            }
            for comment in gh_get_all_with_bin(
                gh_bin,
                &format!("repos/{repo_path}/pulls/{number}/comments?since={since_q}"),
            )? {
                if let Some(post) = posts_from_comment(&comment, since, &thread, "inline") {
                    collected.posts.push(post);
                }
            }
        }
    }
    Ok(collected)
}

fn usage() {
    eprintln!(
        "usage:\n\
         1) klaw-gov mention-audit [--text TEXT]  (인자 생략 시 stdin 감사)\n\
         2) klaw-gov mention-audit --repo owner/repo [--since ISO8601] [--format table|json]\n\
         --since 에 날짜만(YYYY-MM-DD) 주면 UTC 자정(한국 시각 09:00)으로 해석합니다.\n\
         한국 시각 자정부터 보려면 오프셋을 붙이세요(예: 2026-12-10T00:00:00+09:00)."
    );
}

/// 값이 필요한 옵션 뒤에서 값을 읽는다. 값이 없거나 다음 옵션을 흡수하면 오류다.
fn take_value(args: &[String], i: &mut usize, name: &str) -> Result<String, String> {
    let Some(value) = args.get(*i + 1) else {
        return Err(format!("{name} 뒤에 값이 없습니다"));
    };
    if value.starts_with('-') {
        return Err(format!("{name} 뒤에 값이 없습니다 (다음 인자 {value:?})"));
    }
    *i += 1;
    Ok(value.clone())
}

/// `--text` 인자는 하이픈으로 시작하는 본문(예: `"- @alice"`)도 받을 수 있어야 하므로
/// 값 부재만 오류로 처리한다.
fn take_text_value(args: &[String], i: &mut usize) -> Result<String, String> {
    let Some(value) = args.get(*i + 1) else {
        return Err("--text 뒤에 값이 없습니다".to_string());
    };
    *i += 1;
    Ok(value.clone())
}

fn run_text_gate_with_input(text: String) -> i32 {
    let flagged = audit_thread(&[text]);
    if flagged.is_empty() {
        println!("mention-audit OK");
        0
    } else {
        for (login, count) in flagged {
            eprintln!("FLAG: @{login} mentioned {count} times (>= 2)");
        }
        1
    }
}

pub fn run(args: &[String]) -> i32 {
    run_with_gh(args, std::ffi::OsStr::new("gh"))
}

fn run_with_gh(args: &[String], gh_bin: &std::ffi::OsStr) -> i32 {
    if args.is_empty() {
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            eprintln!("stdin 읽기 실패: {e}");
            return 2;
        }
        return run_text_gate_with_input(buf);
    }

    let mut text: Option<String> = None;
    let mut repo: Option<String> = None;
    let mut since: Option<String> = None;
    let mut format: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--text" => match take_text_value(args, &mut i) {
                Ok(v) => {
                    if text.is_some() {
                        eprintln!("--text 는 한 번만 지정할 수 있습니다");
                        return 2;
                    }
                    text = Some(v);
                }
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            "--repo" => match take_value(args, &mut i, "--repo") {
                Ok(v) => {
                    if repo.is_some() {
                        eprintln!("--repo 는 한 번만 지정할 수 있습니다");
                        return 2;
                    }
                    repo = Some(v);
                }
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            "--since" => match take_value(args, &mut i, "--since") {
                Ok(v) => {
                    if since.is_some() {
                        eprintln!("--since 는 한 번만 지정할 수 있습니다");
                        return 2;
                    }
                    since = Some(v);
                }
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            "--format" => match take_value(args, &mut i, "--format") {
                Ok(v) => {
                    if format.is_some() {
                        eprintln!("--format 은 한 번만 지정할 수 있습니다");
                        return 2;
                    }
                    format = Some(v);
                }
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            },
            "-h" | "--help" => {
                usage();
                return 0;
            }
            other => {
                eprintln!("알 수 없는 인자: {other}");
                return 2;
            }
        }
        i += 1;
    }

    if let Some(txt) = text {
        if repo.is_some() || since.is_some() || format.is_some() {
            eprintln!("--text 모드는 --repo/--since/--format 과 함께 쓸 수 없습니다");
            return 2;
        }
        return run_text_gate_with_input(txt);
    }

    let Some(repo) = repo else {
        eprintln!("--repo 가 필요합니다 (단일 텍스트 감사는 --text <내용> 또는 무인자 stdin)");
        return 2;
    };
    let since = since.unwrap_or_else(|| "2026-12-10T00:00:00Z".to_string());
    let format = format.unwrap_or_else(|| "table".to_string());
    if let Err(e) = validate_repo(&repo) {
        eprintln!("{e}");
        return 2;
    }
    if !matches!(format.as_str(), "table" | "json") {
        eprintln!("--format 은 table 또는 json 이어야 함: {format:?}");
        return 2;
    }
    let since_ts = match parse_ts(&since) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("--since: {e}");
            return 2;
        }
    };
    let since_iso = fmt_utc_iso(since_ts);
    let collected = match collect_with_gh(gh_bin, &repo, since_ts) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("수집 실패: {e}");
            return 1;
        }
    };
    for warning in &collected.warnings {
        eprintln!("주의: {warning}");
    }
    let mut res = audit_posts(&collected.posts);
    let now = now_utc_iso();
    if let Some(obj) = res.as_object_mut() {
        obj.insert("measured_at".into(), json!(now));
        obj.insert(
            "query".into(),
            json!({
                "repo": repo,
                "since": since_iso,
                "window": "created_at 또는 updated_at(수정 시각)이 --since 이후",
                "sources": [
                    "issue/PR title",
                    "issue/PR body",
                    "issue comments",
                    "review bodies",
                    "inline review comments",
                ],
                "warnings": collected.warnings,
            }),
        );
    }
    if format == "json" {
        println!("{}", serde_json::to_string_pretty(&res).unwrap());
        return 0;
    }
    println!("측정 {now}, 저장소 {repo}, since {since_iso}");
    println!(
        "{:<12} {:<20} {:>6} {:>4} {:>3}",
        "스레드", "대상", "에이전트", "사람", "계"
    );
    if let Some(rows) = res["rows"].as_array() {
        for r in rows {
            println!(
                "{:<12} {:<20} {:>6} {:>4} {:>3}",
                r["thread"].as_str().unwrap_or(""),
                r["login"].as_str().unwrap_or(""),
                r["agent"].as_u64().unwrap_or(0),
                r["human"].as_u64().unwrap_or(0),
                r["total"].as_u64().unwrap_or(0)
            );
        }
    }
    let viols = res["violations"].as_array().cloned().unwrap_or_default();
    println!(
        "\n위반(에이전트의 사람 멘션 1회 이상 또는 같은 스레드에서 같은 대상 2회 이상): {}건",
        viols.len()
    );
    for r in viols {
        let wh: Vec<&str> = r["where"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .collect();
        println!(
            "  {} {} {}회: {}",
            r["thread"].as_str().unwrap_or(""),
            r["login"].as_str().unwrap_or(""),
            r["total"].as_u64().unwrap_or(0),
            wh.join(", ")
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mention_extraction_ignores_code_and_quotes() {
        let body = "확인 @Alice\n`@bob` 금지\n> @carol 인용\n```\n@dave\n```\nemail a@example.com\nhttps://x.com/@eve";
        assert_eq!(extract_mentions(body), vec!["alice"]);
    }

    #[test]
    fn audit_detects_repeat_mentions() {
        let posts = vec![
            Post {
                thread: "PR #1".into(),
                author: "bot[bot]".into(),
                body: "@Alice 확인".into(),
                kind: "comment".into(),
                url: "u1".into(),
                agent_ctx: None,
            },
            Post {
                thread: "PR #1".into(),
                author: "bot[bot]".into(),
                body: "@alice 다시 확인".into(),
                kind: "comment".into(),
                url: "u2".into(),
                agent_ctx: None,
            },
        ];
        let res = audit_posts(&posts);
        assert_eq!(res["violations"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn korean_particles_and_trailing_hyphen_keep_the_login() {
        // GitHub 은 `@alice님` 처럼 뒤에 한글 조사가 붙어도 멘션으로 만든다.
        assert_eq!(
            extract_mentions("@alice님 확인 부탁드립니다"),
            vec!["alice"]
        );
        assert_eq!(extract_mentions("@alice의 의견"), vec!["alice"]);
        assert_eq!(extract_mentions("@alice- 확인"), vec!["alice"]);
        // 하이픈이 로그인 안에 있으면 그대로 둔다.
        assert_eq!(extract_mentions("@alice-x 는 다른 사람"), vec!["alice-x"]);
        assert_eq!(extract_mentions("(@alice)"), vec!["alice"]);
    }

    #[test]
    fn escaped_and_joined_mentions_are_not_counted() {
        assert!(extract_mentions("\\@alice").is_empty());
        assert!(extract_mentions("메일 a@example.com").is_empty());
        assert!(extract_mentions("@alice_x").is_empty());
        assert!(extract_mentions("@").is_empty());
    }

    #[test]
    fn team_mentions_keep_org_and_team() {
        assert_eq!(
            extract_mentions("@myorg/team-a 와 @myorg/team-b"),
            vec!["myorg/team-a", "myorg/team-b"]
        );
    }

    #[test]
    fn unclosed_comment_quote_continuation_and_html_attributes_are_not_mentions() {
        assert!(extract_mentions("<!-- 미닫힘 @alice").is_empty());
        assert!(extract_mentions("> 인용\n@alice 계속").is_empty());
        assert!(extract_mentions("<span title=\"@alice\">본문</span>").is_empty());
        // 속성이 아니라 본문 글자는 그대로 센다.
        assert_eq!(extract_mentions("<span>@bob</span>"), vec!["bob"]);
        // 닫힌 주석 뒤의 글자는 살아 있다.
        assert_eq!(extract_mentions("<!-- @alice --> @bob"), vec!["bob"]);
    }

    #[test]
    fn indented_paragraph_continuation_is_a_mention_but_code_block_is_not() {
        assert_eq!(extract_mentions("문단 첫 줄\n    @alice"), vec!["alice"]);
        assert!(extract_mentions("문단\n\n    @alice\n").is_empty());
    }

    #[test]
    fn fenced_and_inline_code_stay_hidden() {
        assert_eq!(extract_mentions("```\n@alice\n```\n@bob"), vec!["bob"]);
        assert_eq!(extract_mentions("~~~\n@alice\n~~~\n@bob"), vec!["bob"]);
        assert_eq!(extract_mentions("``@alice`` @bob"), vec!["bob"]);
    }

    #[test]
    fn is_agent_recognizes_owner_agent_signatures_only_in_tail() {
        assert!(is_agent(
            "Fnhid",
            "검토 결과입니다.\n\n_Claude (`Fnhid` agent)_"
        ));
        assert!(is_agent(
            "srain0626",
            "수정 완료.\n\n_Codex (`srain0626` agent)_"
        ));
        assert!(is_agent(
            "user",
            "ok\n_Generated by [Claude Code](https://claude.ai/code)_"
        ));
        assert!(!is_agent("Fnhid", "agent 설정을 바꿨습니다."));
    }

    #[test]
    fn is_agent_recognizes_generated_and_written_signatures() {
        assert!(is_agent(
            "someuser",
            "본문입니다.\n\n_Generated by GemBridge_"
        ));
        assert!(is_agent("someuser", "본문입니다.\n\n_Generated by Muse_"));
        assert!(is_agent("someuser", "본문입니다.\n\n_Written by Muse_"));
        assert!(!is_agent(
            "someuser",
            "본문입니다.\n\n_Generated by 사람이 직접 씀_ 문장"
        ));
    }

    #[test]
    fn is_agent_sees_signature_beyond_five_lines_quotes_and_period() {
        // 서명 뒤에 여러 줄이 붙어도 끝자락이면 에이전트 글이다.
        let long_tail = format!("본문\n\n_Generated by Muse_\n{}", "덧붙임 줄\n".repeat(7));
        assert!(is_agent("someone", &long_tail));
        // 인용 블록 안 서명이 마지막 내용 줄이면 저자 서명이다.
        assert!(is_agent("someone", "본문\n\n> _Generated by Muse_"));
        // 사람이 서명을 인용하고 자기 글을 이어 쓰면 에이전트 글이 아니다.
        assert!(!is_agent(
            "someone",
            "> _Generated by Muse_\n\n제 의견은 다릅니다."
        ));
        // 마침표가 붙은 서명도 읽는다.
        assert!(is_agent("someone", "본문\n\n_Generated by Muse._"));
        assert!(is_agent("Fnhid", "본문\n\n_Claude (`Fnhid` agent)._"));
        assert!(!is_agent(
            "someone",
            "본문\n\n> _Generated by [Claude Code](https://claude.ai/code)_\n\n동의합니다."
        ));
    }

    #[test]
    fn quoted_fence_and_comment_do_not_hide_body_signature_or_mentions() {
        // 인용 안 펜스가 인용 뒤 본문 서명을 숨기지 않는다.
        assert!(is_agent("someone", "> ```\n> code\n\n_Generated by Muse_"));
        // 본문 펜스 안의 인용 펜스 줄이 펜스를 조기 종료하지 않는다.
        assert!(!is_agent("someone", "```\n> ```\n_Generated by Muse_\n```"));
        // 인용 안 미닫힘 주석이 인용 밖 멘션·서명을 지우지 않는다.
        assert_eq!(
            extract_mentions("> <!-- 미닫힘\n\n@alice 확인"),
            vec!["alice"]
        );
        assert!(is_agent("someone", "> <!-- 미닫힘\n\n_Generated by Muse_"));
        // 인용 밖 미닫힘 주석은 문서 끝까지 숨긴다(기존 동작 유지).
        assert!(extract_mentions("<!-- 미닫힘\n\n@alice").is_empty());
        // 인용 문단 안 미닫힘 주석의 lazy 연속 줄은 인용 안이다.
        assert_eq!(
            extract_mentions("> 인용 <!-- 미닫힘\n@alice\n\n@bob"),
            vec!["bob"]
        );
        // 인용 펜스 뒤 인용 없는 줄은 연속 줄이 아니라 본문이다.
        assert_eq!(
            extract_mentions("> ```\n> code\n@alice 확인"),
            vec!["alice"]
        );
    }

    #[test]
    fn non_link_parentheses_keep_mentions_but_link_destinations_drop() {
        // 여는 `[` 짝이 없는 괄호 구간은 링크가 아니다.
        assert_eq!(extract_mentions("설명 ]( @alice ) 끝"), vec!["alice"]);
        assert_eq!(extract_mentions("수식 f(x, @alice) 끝"), vec!["alice"]);
        // 여러 줄에 걸친 `](` … `)` 구간도 링크가 아니다.
        assert_eq!(extract_mentions("설명 ](\n@alice\n) 끝"), vec!["alice"]);
        // 공백이 든 비링크 구간도 그대로 둔다.
        assert_eq!(extract_mentions("[설명](앞 @alice 뒤)"), vec!["alice"]);
        // 실제 링크 목적지·제목 안 멘션은 세지 않고, 링크 글 안 멘션은 센다.
        assert!(extract_mentions("[설명](https://example.com/@alice)").is_empty());
        assert!(extract_mentions("[설명](https://example.com \"제목 @alice\")").is_empty());
        assert!(extract_mentions("[설명](<https://example.com/@alice>)").is_empty());
        assert_eq!(
            extract_mentions("[@alice 확인](https://example.com)"),
            vec!["alice"]
        );
        // 이스케이프된 대괄호는 링크가 아니고, 상대 목적지 링크는 숨긴다.
        assert_eq!(extract_mentions("\\[참고](@alice)"), vec!["alice"]);
        assert!(extract_mentions("[참고](@alice)").is_empty());
        // 줄바꿈 하나로 갈린 목적지는 링크지만 빈 줄이 끼면 아니다.
        assert!(extract_mentions("[참고](\n@alice\n)").is_empty());
        assert_eq!(extract_mentions("[참고](\n\n@alice)"), vec!["alice"]);
        // 중첩 이미지 목적지도 지운다.
        assert!(
            extract_mentions("[![그림](https://example.com/@alice.png)](https://example.com)")
                .is_empty()
        );
    }

    #[test]
    fn html_attribute_apostrophe_does_not_swallow_tag_end() {
        // 따옴표 없는 속성값 안 아포스트로피 뒤의 멘션은 속성 안이라 세지 않는다.
        assert!(extract_mentions("<span title=don't data-x=@alice>본문</span>").is_empty());
        // 태그가 제대로 끝나면 본문 멘션은 센다.
        assert_eq!(
            extract_mentions("<span title=don't>@alice</span>"),
            vec!["alice"]
        );
        // `=` 뒤 인용 속성값 안 `>` 는 태그 끝이 아니다.
        assert!(extract_mentions("<span title=\"a > @alice\">본문</span>").is_empty());
        assert!(extract_mentions("<span title = 'a > @alice'>본문</span>").is_empty());
        // 따옴표 없는 값 안 `=` 뒤 따옴표도 인용이 아니다.
        assert_eq!(
            extract_mentions("<span title=a='x>@alice</span>"),
            vec!["alice"]
        );
    }

    #[test]
    fn graphql_cursor_repeat_and_page_cap_are_errors() {
        let mut seen = std::collections::BTreeSet::new();
        assert_eq!(advance_cursor(&mut seen, Some("c1".into())).unwrap(), "c1");
        assert!(advance_cursor(&mut seen, Some("c1".into())).is_err());
        assert!(advance_cursor(&mut seen, None).is_err());
    }

    #[test]
    fn audit_flags_single_agent_mention_of_human() {
        let posts = vec![Post {
            thread: "PR #2".into(),
            author: "srain0626".into(),
            body: "확인 부탁드립니다 @Alice\n\n_Generated by GemBridge_".into(),
            kind: "comment".into(),
            url: "u1".into(),
            agent_ctx: None,
        }];
        let res = audit_posts(&posts);
        assert_eq!(res["rows"][0]["agent"], 1);
        assert_eq!(res["rows"][0]["total"], 1);
        assert_eq!(res["violations"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn audit_does_not_flag_single_human_mention() {
        let posts = vec![Post {
            thread: "PR #3".into(),
            author: "humanuser".into(),
            body: "확인 부탁드립니다 @Alice".into(),
            kind: "comment".into(),
            url: "u1".into(),
            agent_ctx: None,
        }];
        let res = audit_posts(&posts);
        assert!(res["violations"].as_array().unwrap().is_empty());
    }

    #[test]
    fn since_is_compared_as_time_not_as_text() {
        let since = parse_ts("2026-12-10T09:00:00+09:00").unwrap();
        assert_eq!(fmt_utc_iso(since), "2026-12-10T00:00:00Z");
        assert_eq!(parse_ts("2026-12-10").unwrap(), since);
        assert!(parse_ts("2026-13-01").is_err());
        assert!(parse_ts("2026-02-30").is_err());
        assert!(parse_ts("yesterday").is_err());
        assert!(parse_ts("").is_err());
        // 문자열 비교로는 `2026-12-10T01:00:00Z` 가 `2026-12-10T09:00:00+09:00` 보다
        // 뒤로 정렬되지만, 시각으로는 같은 날 01시라 기간 안이다.
        let item = json!({
            "created_at": "2026-12-10T01:00:00Z",
            "updated_at": "2026-12-10T01:00:00Z",
        });
        assert!(in_window(&item, since));
        let older =
            json!({"created_at": "2026-12-09T23:00:00Z", "updated_at": "2026-12-09T23:00:00Z"});
        assert!(!in_window(&older, since));
    }

    #[test]
    fn edited_title_and_body_inside_window_are_audited() {
        let since = parse_ts("2026-12-10T00:00:00Z").unwrap();
        let item = json!({
            "number": 7,
            "title": "@alice 봐 주세요",
            "body": "본문에는 멘션이 없습니다",
            "html_url": "u",
            "user": {"login": "someone"},
            "created_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-12-11T00:00:00Z",
        });
        let posts = posts_from_issue(&item, since, "PR #7");
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0].kind, "title");
        assert_eq!(posts[1].kind, "body");
        assert_eq!(extract_mentions(&posts[0].body), vec!["alice"]);

        // 수정 시각이 기간 밖이면 넣지 않는다.
        let old = json!({
            "number": 8,
            "title": "@alice",
            "body": "본문",
            "created_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-11-02T00:00:00Z",
        });
        assert!(posts_from_issue(&old, since, "issue #8").is_empty());
    }

    #[test]
    fn edited_review_body_inside_window_is_audited() {
        let since = parse_ts("2026-12-10T00:00:00Z").unwrap();
        let edited = json!({
            "body": "@alice 확인",
            "html_url": "u",
            "user": {"login": "agent"},
            "submitted_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-12-11T00:00:00Z",
        });
        assert!(posts_from_review(&edited, since, "PR #1").is_some());
        let untouched = json!({
            "body": "@alice 확인",
            "submitted_at": "2026-11-01T00:00:00Z",
        });
        assert!(posts_from_review(&untouched, since, "PR #1").is_none());
        let empty = json!({"body": "   ", "submitted_at": "2026-12-11T00:00:00Z"});
        assert!(posts_from_review(&empty, since, "PR #1").is_none());
    }

    #[test]
    fn items_without_number_are_skipped_not_read_as_zero() {
        assert!(issue_number(&json!({"title": "x"})).is_none());
        assert!(issue_number(&json!({"number": 0})).is_none());
        assert_eq!(issue_number(&json!({"number": 3})), Some(3));
    }

    #[test]
    fn gh_response_must_be_a_list() {
        assert!(parse_gh_list("").is_err());
        assert!(parse_gh_list("   \n\t ").is_err());
        assert!(parse_gh_list("[]").unwrap().is_empty());
        assert_eq!(parse_gh_list("[{\"a\":1}]").unwrap().len(), 1);
        assert!(parse_gh_list("{\"message\":\"Not Found\"}").is_err());
    }

    #[test]
    fn repo_and_values_are_validated_and_encoded() {
        assert_eq!(pct_encode("a b&c#d"), "a%20b%26c%23d");
        assert_eq!(pct_encode("../x"), "..%2Fx");
        assert_eq!(
            pct_encode("2026-12-10T00:00:00Z"),
            "2026-12-10T00%3A00%3A00Z"
        );
        assert!(validate_repo("owner/repo").is_ok());
        assert!(validate_repo("owner/repo&x=1").is_err());
        assert!(validate_repo("owner/repo/extra").is_err());
        assert!(validate_repo("repo").is_err());
    }

    #[test]
    fn option_values_and_format_are_validated() {
        assert_eq!(run(&["--repo".into()]), 2);
        assert_eq!(
            run(&["--repo".into(), "owner/repo".into(), "--since".into()]),
            2
        );
        assert_eq!(
            run(&[
                "--repo".into(),
                "owner/repo".into(),
                "--format".into(),
                "xml".into()
            ]),
            2
        );
        assert_eq!(run(&["--repo".into(), "owner/repo&x".into()]), 2);
        assert_eq!(
            run(&[
                "--repo".into(),
                "owner/repo".into(),
                "--since".into(),
                "not-a-date".into()
            ]),
            2
        );
    }
}

// ---- #878 회귀 시험: mention-audit ----
#[cfg(test)]
mod tests_878 {
    use super::*;

    #[test]
    fn title_mention_inherits_agent_signature_from_body() {
        let since = parse_ts("2026-12-10T00:00:00Z").unwrap();
        let item = json!({
            "number": 9,
            "title": "@alice 제목 멘션",
            "body": "본문입니다.\n\n_Generated by Muse_",
            "html_url": "u",
            "user": {"login": "someone"},
            "created_at": "2026-12-11T00:00:00Z",
            "updated_at": "2026-12-11T00:00:00Z",
        });
        let posts = posts_from_issue(&item, since, "issue #9");
        let res = audit_posts(&posts);
        assert_eq!(res["rows"][0]["agent"], 1, "{res}");
        assert_eq!(res["rows"][0]["human"], 0, "{res}");
        assert_eq!(res["violations"].as_array().unwrap().len(), 1, "{res}");
    }

    #[test]
    fn repo_dot_components_are_rejected() {
        for bad in ["../..", "a/..", "./repo", "a/.", "owner/..", "../owner"] {
            assert!(validate_repo(bad).is_err(), "{bad:?} 가 통과함");
        }
        assert!(validate_repo("owner/repo.js").is_ok());
    }

    #[test]
    fn malformed_graphql_review_pages_are_errors_not_silent_partial() {
        // pullRequest null
        let null_pr = json!({"data": {"repository": {"pullRequest": null}}});
        assert!(parse_graphql_reviews_page(&null_pr).is_err());
        // nodes 가 배열이 아님
        let bad_nodes = json!({"data": {"repository": {"pullRequest": {"reviews": {"nodes": {}, "pageInfo": {"hasNextPage": false}}}}}});
        assert!(parse_graphql_reviews_page(&bad_nodes).is_err());
        // hasNextPage 인데 endCursor 없음
        let no_cursor = json!({"data": {"repository": {"pullRequest": {"reviews": {"nodes": [], "pageInfo": {"hasNextPage": true}}}}}});
        assert!(parse_graphql_reviews_page(&no_cursor).is_err());
        // 정상 페이지
        let ok = json!({"data": {"repository": {"pullRequest": {"reviews": {
            "nodes": [
                {"body": "hi", "url": "u", "author": {"login": "a"}, "submittedAt": "t", "updatedAt": "t"},
                {"body": "bot", "url": "u2", "author": {"__typename": "Bot", "login": "gemini-code-assist"}, "submittedAt": "t", "updatedAt": "t"}
            ],
            "pageInfo": {"hasNextPage": false}
        }}}}});
        let (nodes, has_next, next) = parse_graphql_reviews_page(&ok).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[1]["user"]["login"], "gemini-code-assist[bot]");
        assert!(!has_next);
        assert!(next.is_none());
    }

    #[test]
    fn bot_target_mentions_keep_bot_suffix_and_self_mentions_are_excluded() {
        assert_eq!(
            extract_mentions("@dependabot[bot] 확인"),
            vec!["dependabot[bot]"]
        );
        assert_eq!(
            extract_mentions("@Dependabot[BOT]님"),
            vec!["dependabot[bot]"]
        );
        assert_eq!(extract_mentions("@renovate[bot]x"), Vec::<String>::new());
        let posts = vec![Post {
            thread: "PR #1".into(),
            author: "dependabot[bot]".into(),
            body: "@dependabot[bot] 업데이트\n\n_Generated by Muse_".into(),
            kind: "comment".into(),
            url: "u".into(),
            agent_ctx: None,
        }];
        let res = audit_posts(&posts);
        assert!(res["violations"].as_array().unwrap().is_empty(), "{res}");
    }

    #[test]
    fn html_quoted_attrs_code_pre_and_inline_code_comments_are_handled() {
        assert_eq!(
            extract_mentions("<a title=\"x>@alice\">본문 @bob</a>"),
            vec!["bob"]
        );
        assert_eq!(
            extract_mentions("<code>@alice</code> <pre>\n@carol\n</pre> @bob"),
            vec!["bob"]
        );
        // 인라인 코드 안의 `<!--` 가 뒤 멘션을 지우면 안 된다.
        assert_eq!(extract_mentions("`<!--` @bob"), vec!["bob"]);
        // 빈 줄을 건너 인라인 코드 쌍을 만들면 안 된다.
        assert_eq!(
            extract_mentions("`[x]\n\n@bob` @carol"),
            vec!["bob", "carol"]
        );
        // HTML 주석 안 펜스 표시가 펜스를 열면 안 된다.
        assert_eq!(extract_mentions("<!--\n```\n-->\n@bob"), vec!["bob"]);
        assert_eq!(
            extract_mentions("<!--\n```\n@alice\n```\n-->\n@bob"),
            vec!["bob"]
        );
        // 한 줄 3백틱 인라인 코드가 미닫힘 펜스로 바뀌어 뒤 멘션을 지우면 안 된다.
        assert_eq!(extract_mentions("```@alice```\n@bob"), vec!["bob"]);
        // 인라인 코드 안의 `<code>`·`</code>` 사이에 있는 본문 멘션이 지워지면 안 되고,
        // `<pre><code>...</code> @alice</pre>` 의 중첩 닫힘 뒤에 남은 `<pre>` 안 멘션도 세지 않아야 한다.
        assert_eq!(
            extract_mentions("`<code>` 태그와 @bob 멘션 그리고 `</code>`"),
            vec!["bob"]
        );
        assert_eq!(
            extract_mentions("<pre><code>x</code> @alice</pre> @bob"),
            vec!["bob"]
        );
        // 따옴표 없는 속성값 안 아포스트로피(`title=don't`)가 태그 범위를 뒤 `>` 까지 넓히면 안 된다.
        assert_eq!(
            extract_mentions("<span title=don't>@bob</span> <a href='x'>"),
            vec!["bob"]
        );
    }

    #[test]
    fn agent_signature_requires_trimmed_line_and_ignores_fenced_example() {
        assert!(is_agent("someone", "본문\n\n_Generated by Muse_   "));
        assert!(is_agent("someone", "본문\n\n_Generated by Muse_\t"));
        assert!(!is_agent("someone", "```\n_Generated by Muse_\n```\n"));
        assert!(!is_agent(
            "someone",
            "~~~md\n_Claude (`someone` agent)_\n~~~"
        ));
        assert!(is_agent("someone", "본문\n\n_Generated by Muse_"));
        // REVIEW_TEMPLATE.md 리뷰 서명 및 본문 내 한 줄 3백틱·HTML 주석 펜스 뒤 서명 인식
        assert!(is_agent(
            "someone",
            "리뷰 본문\n\n_리뷰 쓴 이: GemBridge (klaw agent). 다른 리뷰를 읽기 전에 썼음: 예_"
        ));
        assert!(is_agent(
            "someone",
            "```인라인``` 확인\n<!--\n```\n-->\n\n_Generated by Muse_"
        ));
        assert!(!is_agent("someone", "본문\n<!--\n_Generated by Muse_\n-->"));
        // 인용 안의 미닫힘 펜스가 인용 밖의 실제 서명을 숨기면 안 된다.
        assert!(is_agent(
            "someone",
            "> ```\n> 인용 예시\n\n_Generated by Muse_"
        ));
    }

    #[test]
    fn quoted_unclosed_comment_release_keeps_body_mentions_and_quoted_mentions() {
        // 인용 안 미닫힘 주석이 인용 밖에서 닫히면 그 뒤 본문 멘션을 lazy 연속으로 버리지 않는다.
        assert_eq!(
            extract_mentions("> <!-- 미닫힘\n--> @alice\n@bob"),
            vec!["alice", "bob"]
        );
        assert_eq!(extract_mentions("> <!-- 미닫힘\n-->\n@bob"), vec!["bob"]);
        // 다줄 주석 닫힘 뒤 같은 인용 줄에 있는 멘션은 인용 안이므로 본문으로 세지 않는다.
        assert!(extract_mentions("> <!--\n> --> @alice\n").is_empty());
        assert!(extract_mentions(">> <!--\n>> --> @alice\n").is_empty());
        // 인용 문단의 lazy 연속 줄은 여전히 인용 안이다.
        assert_eq!(
            extract_mentions("> 인용 <!-- 미닫힘\n@alice\n\n@bob"),
            vec!["bob"]
        );
    }

    #[test]
    fn audit_posts_excludes_bot_mention_targets() {
        let posts = vec![Post {
            thread: "PR #1".into(),
            author: "someone".into(),
            body: "@dependabot[bot] 확인 @alice".into(),
            kind: "comment".into(),
            url: "u".into(),
            agent_ctx: Some(false),
        }];
        let v = audit_posts(&posts);
        let rows = v["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "봇 멘션이 대상에 남음: {v}");
        assert_eq!(rows[0]["login"], "alice");
        assert_eq!(rows[0]["human"], 1);
    }

    #[test]
    fn is_agent_hides_signatures_in_html_code_and_multiline_code_spans() {
        assert!(!is_agent(
            "someone",
            "본문\n\n<pre>\n_Generated by Muse_\n</pre>"
        ));
        assert!(!is_agent(
            "someone",
            "본문\n\n<code>\n_Generated by Muse_\n</code>"
        ));
        assert!(!is_agent(
            "someone",
            "본문\n\n<pre>_Generated by Muse_</pre>"
        ));
        assert!(!is_agent(
            "someone",
            "본문\n\n`예시\n_Generated by Muse_\n`"
        ));
        assert!(is_agent(
            "someone",
            "본문\n\n`예시\n코드 끝`\n\n_Generated by Muse_"
        ));
    }
}

// ---- klaw-spec#7 / lean4#1160 정본 통합 INV-03·INV-10 대조 시험 ----
#[cfg(test)]
mod tests_canonical_gov {
    use super::*;

    #[test]
    fn flags_repeated_mentions() {
        let msgs = vec!["hi @alice".to_string(), "ping @alice again".to_string()];
        let flagged = audit_thread(&msgs);
        assert_eq!(flagged, vec![("alice".to_string(), 2)]);
    }

    #[test]
    fn inv10_text_gate_positive_and_negative_controls_respect_markdown_and_html_exclusions() {
        assert_eq!(run(&["--text".into(), "확인 @alice".into()]), 0);
        assert_eq!(run(&["--text".into(), "`@alice` and `@alice`".into()]), 0);
        assert_eq!(run(&["--text".into(), "```\n@bob\n@bob\n```".into()]), 0);
        assert_eq!(run(&["--text".into(), "<!-- @carol @carol -->".into()]), 0);
        assert_eq!(run(&["--text".into(), "> @dave\n> @dave".into()]), 0);
        assert_eq!(
            run(&["--text".into(), "@dependabot[bot] @dependabot[bot]".into()]),
            0
        );
        assert_eq!(run(&["--text".into(), "- 항목 확인 @alice".into()]), 0);

        assert_eq!(
            run(&["--text".into(), "@alice 확인 후 @ALICE 재언급".into()]),
            1
        );
        assert_eq!(run(&["--text".into(), "- 1차 @bob\n- 2차 @bob".into()]), 1);
    }

    #[test]
    fn inv03_rejects_unknown_flags_missing_values_and_mixed_modes_fail_closed() {
        assert_eq!(run(&["--bogus-flag".into()]), 2);
        assert_eq!(
            run(&[
                "--bogus-flag".into(),
                "--since".into(),
                "2026-01-01".into(),
                "--format".into(),
                "json".into()
            ]),
            2
        );
        assert_eq!(run(&["--since".into(), "2026-12-10".into()]), 2);
        assert_eq!(run(&["--format".into(), "json".into()]), 2);
        assert_eq!(run(&["--text".into()]), 2);
        assert_eq!(
            run(&[
                "--text".into(),
                "hi".into(),
                "--repo".into(),
                "owner/repo".into()
            ]),
            2
        );
        assert_eq!(
            run(&[
                "--text".into(),
                "hi".into(),
                "--format".into(),
                "json".into()
            ]),
            2
        );
    }

    #[test]
    fn parse_ts_and_fmt_utc_iso_cover_leap_years_offsets_and_calendar_boundaries() {
        assert_eq!(
            fmt_utc_iso(parse_ts("2024-02-29T00:00:00Z").unwrap()),
            "2024-02-29T00:00:00Z"
        );
        assert!(parse_ts("2026-02-29").is_err());
        assert!(parse_ts("1900-02-29").is_err());
        assert!(parse_ts("2000-02-29").is_ok());

        assert_eq!(
            fmt_utc_iso(parse_ts("2026-12-22t14:30:45.123456z").unwrap()),
            "2026-12-22T14:30:45Z"
        );
        assert_eq!(
            fmt_utc_iso(parse_ts("2026-12-22T09:30:00-05:00").unwrap()),
            "2026-12-22T14:30:00Z"
        );
        assert_eq!(
            fmt_utc_iso(parse_ts("2026-12-31T23:59:60Z").unwrap()),
            "2026-12-31T23:59:59Z"
        );
        assert!(parse_ts("2026-12-10T12:00:00").is_err());
        assert!(parse_ts("2026-12-10T12:00:00+24:00").is_err());
        assert!(parse_ts("2026-12-10T12:00:00.Z").is_err());
        assert!(parse_ts("2026-04-31").is_err());
    }

    #[test]
    fn inv10_multibyte_since_never_panics_and_exits_2() {
        for bad in [
            "2026-12-€x",
            "2026-€-10",
            "€026-12-10",
            "2026-12-10€12:00:00Z",
            "2026-12-10T€:00:00Z",
            "2026-12-10T12:€:00Z",
            "2026-12-10T12:00:€Z",
            "2026-12-10T12:00:00.€Z",
            "2026-12-10T12:00:00+€:00",
            "2026-12-10T12:00:00+09:€",
            "2026-12-10T12:00:00+09:00한글",
            "한글날짜입력",
        ] {
            assert!(parse_ts(bad).is_err(), "expected Err on {bad:?}");
            assert_eq!(
                run(&[
                    "--repo".into(),
                    "owner/repo".into(),
                    "--since".into(),
                    bad.into()
                ]),
                2,
                "expected rc=2 on {bad:?}"
            );
        }
        // Positive control: valid RFC3339 and YYYY-MM-DD timestamps parse deterministically.
        assert_eq!(parse_ts("2026-12-10").unwrap(), 1_796_860_800);
        assert_eq!(
            parse_ts("2026-12-10T09:00:00+09:00").unwrap(),
            1_796_860_800
        );
    }

    #[test]
    fn inv10_empty_gh_api_stdout_fails_closed_while_empty_json_array_succeeds() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!(
            "klaw_gov_ma_fake_gh_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let empty_gh = tmp.join("gh_empty");
        std::fs::write(&empty_gh, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&empty_gh, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ok_gh = tmp.join("gh_ok");
        std::fs::write(&ok_gh, "#!/bin/sh\nprintf '[]\\n'\n").unwrap();
        std::fs::set_permissions(&ok_gh, std::fs::Permissions::from_mode(0o755)).unwrap();

        let partial_gh = tmp.join("gh_partial");
        std::fs::write(
            &partial_gh,
            "#!/bin/sh\ncase \"$*\" in\n  *\"/comments\"*) exit 0 ;;\n  *) printf '[{\"number\":1,\"title\":\"t\",\"body\":\"hi\",\"user\":{\"login\":\"u\"},\"created_at\":\"2026-12-11T00:00:00Z\",\"updated_at\":\"2026-12-11T00:00:00Z\"}]\\n' ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&partial_gh, std::fs::Permissions::from_mode(0o755)).unwrap();

        let since = parse_ts("2026-12-01").unwrap();
        // Negative controls: empty root list OR empty sub-endpoint body must fail closed (Err).
        assert!(collect_with_gh(empty_gh.as_os_str(), "owner/repo", since).is_err());
        assert!(collect_with_gh(partial_gh.as_os_str(), "owner/repo", since).is_err());
        // Positive control: explicit JSON array `[]` succeeds with 0 posts.
        let collected = collect_with_gh(ok_gh.as_os_str(), "owner/repo", since).unwrap();
        assert!(collected.posts.is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inv10_duplicate_repo_since_format_and_text_flags_are_rejected_with_exit_2() {
        for dup in [
            vec!["--repo", "bad", "--repo", "a/b", "--since", "2999-01-01"],
            vec!["--repo", "a/b", "--repo", "c/d"],
            vec!["--repo", "a/b", "--since", "bad", "--since", "2999-01-01"],
            vec!["--repo", "a/b", "--format", "bad", "--format", "json"],
            vec!["--repo", "a/b", "--format", "json", "--format", "table"],
            vec!["--text", "hi", "--text", "there"],
        ] {
            let args: Vec<String> = dup.into_iter().map(String::from).collect();
            assert_eq!(run(&args), 2, "expected rc=2 on duplicate flags {args:?}");
        }
        // Positive control: single valid --text invocation exits 0.
        assert_eq!(run(&["--text".into(), "single @alice".into()]), 0);
    }

    #[test]
    fn inv10_unclosed_inline_code_tag_closes_at_paragraph_boundary_but_pre_persists() {
        // Negative controls: unclosed `<code>` must not hide repeated mentions or signatures
        // after a blank line, ATX heading, blockquote, or fenced block boundary.
        assert_eq!(
            run(&["--text".into(), "<code> x\n\n@alice @alice".into()]),
            1
        );
        assert_eq!(
            run(&["--text".into(), "<code> x\n# 제목\n@alice @alice".into()]),
            1
        );
        assert_eq!(
            run(&["--text".into(), "# <code> 제목\n@alice @alice".into()]),
            1
        );
        assert_eq!(
            run(&[
                "--text".into(),
                "<code> x\n> quoted\n- @alice @alice".into()
            ]),
            1
        );
        assert_eq!(
            run(&[
                "--text".into(),
                "<code> x\n```\nfenced\n```\n@alice @alice".into()
            ]),
            1
        );
        assert!(is_agent(
            "someone",
            "<code> 미종결 예시\n\n_Generated by Gemini_"
        ));
        assert!(is_agent(
            "someone",
            "# <code> 미종결 제목\n_Generated by Gemini_"
        ));

        // Positive controls: closed multiline `<code>...</code>` within one paragraph and
        // `<pre>` blocks spanning blank lines remain excluded.
        assert_eq!(
            run(&["--text".into(), "<code>@alice\n@alice</code>".into()]),
            0
        );
        assert_eq!(
            run(&[
                "--text".into(),
                "<pre><code>@alice\n\n@alice</code></pre>".into()
            ]),
            0
        );
        assert!(!is_agent(
            "someone",
            "<pre><code>\n\n_Generated by Gemini_\n</code></pre>"
        ));
    }

    #[test]
    fn inv10_blockquote_boundary_aligns_signature_scan_with_mention_extraction() {
        // Negative controls: unclosed `<code>`, backticks, or quote-scoped `<pre>`/`<code>`
        // across blockquote transitions must not hide trailing agent signatures from `audit_posts`.
        for body in [
            "<code> x\n> quoted\n- @target\n_Generated by Agent_",
            "` x\n> quoted\n- `@ignored` @target\n_Generated by Agent_",
            "> <pre>\n> inside quoted pre\n- @target\n_Generated by Agent_",
            "> quoted\ntext <code> x\n- @target\n_Generated by Agent_",
            "<code> x\n```rust\nlet a = 1;\n```\n- @target\n_Generated by Agent_",
        ] {
            assert_eq!(extract_mentions(body), vec!["target"], "body={body:?}");
            assert!(is_agent("someone", body), "expected agent on body={body:?}");
            let res = audit_posts(&[Post {
                thread: "PR #34".into(),
                author: "someone".into(),
                body: body.into(),
                kind: "comment".into(),
                url: "u".into(),
                agent_ctx: None,
            }]);
            assert_eq!(res["rows"][0]["agent"], 1, "body={body:?} res={res}");
            assert_eq!(res["rows"][0]["human"], 0, "body={body:?} res={res}");
            assert_eq!(
                res["violations"].as_array().unwrap().len(),
                1,
                "expected single-mention agent violation on body={body:?}: {res}"
            );
        }

        // Positive controls:
        // 1) Human lazy-quoting an agent signature before adding their own single-mention reply remains human.
        let human_lazy_quote =
            "> 이전 에이전트 코멘트:\n_Generated by Agent_\n\n동의하지 않습니다 @target";
        assert!(!is_agent("humanuser", human_lazy_quote));
        let human_res = audit_posts(&[Post {
            thread: "PR #34".into(),
            author: "humanuser".into(),
            body: human_lazy_quote.into(),
            kind: "comment".into(),
            url: "u".into(),
            agent_ctx: None,
        }]);
        assert_eq!(human_res["rows"][0]["human"], 1, "{human_res}");
        assert!(
            human_res["violations"].as_array().unwrap().is_empty(),
            "{human_res}"
        );

        // 2) Enclosing `<pre>` (including across `>` lines or inner fences) and same-quote `<pre>`/`<code>`
        // continue to hide example signatures inside code/pre blocks.
        for non_agent in [
            "<pre>\n> _Generated by Agent_\n\n_Generated by Agent_\n</pre>",
            "<pre>\n```\n```\n_Generated by Agent_\n</pre>",
            "> <pre>\n>\n> _Generated by Agent_\n> </pre>",
            "> <code>\n> _Generated by Agent_\n> </code>",
            ">\n>     _Generated by Agent_",
        ] {
            assert!(
                !is_agent("someone", non_agent),
                "expected non-agent inside pre/code on {non_agent:?}"
            );
        }
    }

    #[test]
    fn inv10_unclosed_inline_backtick_is_literal_for_signature_and_mention_audit() {
        // Negative controls: a backtick run with no matching closing run in the same paragraph is
        // literal (CommonMark). It must not hide a single-mention agent violation or the trailing
        // signature from `audit_posts`.
        for body in [
            "` x\n@target\n_Generated by Agent_",
            "`` x\n@target\n_Generated by Agent_",
            "` x\n두 번째 줄 @target\n_Generated by Agent_",
            "검토 중 ` 하나가 누락되었습니다. @target 확인 부탁드립니다.\n_Generated by Gemini (klaw agent)_",
        ] {
            assert_eq!(extract_mentions(body), vec!["target"], "body={body:?}");
            assert!(is_agent("someone", body), "expected agent on body={body:?}");
            let res = audit_posts(&[Post {
                thread: "PR #34".into(),
                author: "someone".into(),
                body: body.into(),
                kind: "comment".into(),
                url: "u".into(),
                agent_ctx: None,
            }]);
            assert_eq!(res["rows"][0]["agent"], 1, "body={body:?} res={res}");
            assert_eq!(res["rows"][0]["human"], 0, "body={body:?} res={res}");
            assert_eq!(
                res["violations"].as_array().unwrap().len(),
                1,
                "expected single-mention agent violation on body={body:?}: {res}"
            );
        }

        // Positive controls: real backtick pairs still form code spans and hide their contents.
        // 1) Paired on the same line before the signature.
        let paired_same_line = "` x`\n@target\n_Generated by Agent_";
        assert_eq!(extract_mentions(paired_same_line), vec!["target"]);
        assert!(is_agent("someone", paired_same_line));
        // 2) Realistic single-line span before the signature.
        let paired_realistic = "검토 중 `x` 하나가 누락되었습니다. @target 확인 부탁드립니다.\n_Generated by Gemini (klaw agent)_";
        assert_eq!(extract_mentions(paired_realistic), vec!["target"]);
        assert!(is_agent("someone", paired_realistic));
        // 3) Closing run on a later line of the same paragraph still forms a multi-line code span
        //    that hides mentions and signatures inside it.
        let closed_multiline = "`코드\n@target\n_Generated by Agent_\n`";
        assert!(extract_mentions(closed_multiline).is_empty());
        assert!(!is_agent("someone", closed_multiline));
        // 4) A closing run in the same paragraph ends the span; a signature outside it still counts.
        let closed_then_sig = "`예시\n코드 끝`\n\n_Generated by Agent_";
        assert!(is_agent("someone", closed_then_sig));
    }

    #[test]
    fn inv10_rest_list_pagination_rejects_repeated_page_and_page_cap() {
        // Unit controls mirroring the GraphQL `advance_cursor` guard.
        let mut seen = std::collections::BTreeSet::new();
        let a = vec![serde_json::json!({"id": 1})];
        let b = vec![serde_json::json!({"id": 2})];
        assert_eq!(advance_rest_page(&mut seen, 1, &a).unwrap(), 2);
        assert!(advance_rest_page(&mut seen, 2, &a)
            .unwrap_err()
            .contains("반복"));
        assert_eq!(advance_rest_page(&mut seen, 2, &b).unwrap(), 3);
        assert!(advance_rest_page(&mut seen, 1000, &b)
            .unwrap_err()
            .contains("1000"));

        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!(
            "klaw_gov_ma_rest_page_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        // Negative control 1: fake gh ignores `page=` and returns the same 100 items forever.
        // Without the guard the loop never ends; it must fail closed on the repeated page.
        let repeat_count = tmp.join("repeat.count");
        let repeat_gh = tmp.join("gh_repeat");
        let fixed_items = Value::Array(
            (0..100)
                .map(|i| serde_json::json!({"id": i, "number": i, "title": "t", "body": "x"}))
                .collect(),
        )
        .to_string();
        std::fs::write(
            &repeat_gh,
            format!(
                "#!/bin/sh\nprintf '1' >> '{}'\nprintf '%s\\n' '{}'\n",
                repeat_count.display(),
                fixed_items.replace('\'', "'\\''")
            ),
        )
        .unwrap();
        std::fs::set_permissions(&repeat_gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = gh_get_all_with_bin(repeat_gh.as_os_str(), "repos/o/r/issues").unwrap_err();
        assert!(err.contains("반복"), "unexpected error: {err}");
        assert_eq!(
            std::fs::read_to_string(&repeat_count).unwrap().len(),
            2,
            "repeated page must stop on the second page request"
        );

        // Negative control 2: distinct 100-item pages forever must fail closed at the page cap.
        let cap_count = tmp.join("cap.count");
        let cap_gh = tmp.join("gh_cap");
        let mut cap_items = String::from("[{\"id\":\"p%s\"}");
        for i in 1..100 {
            cap_items.push_str(&format!(",{{\"id\":{i}}}"));
        }
        cap_items.push(']');
        std::fs::write(
            &cap_gh,
            format!(
                "#!/bin/sh\nprintf '1' >> '{}'\np=0\nfor a in \"$@\"; do case \"$a\" in *page=*) p=${{a##*page=}} ;; esac; done\nprintf '{}\\n' \"$p\"\n",
                cap_count.display(),
                cap_items
            ),
        )
        .unwrap();
        std::fs::set_permissions(&cap_gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = gh_get_all_with_bin(cap_gh.as_os_str(), "repos/o/r/issues").unwrap_err();
        assert!(err.contains("1000"), "unexpected error: {err}");
        assert_eq!(
            std::fs::read_to_string(&cap_count).unwrap().len(),
            1000,
            "page cap must stop after exactly MAX_PAGES requests"
        );

        // Positive control: a short page (<100) is returned without looping.
        let short_gh = tmp.join("gh_short");
        std::fs::write(
            &short_gh,
            "#!/bin/sh\nprintf '[{\"id\":1},{\"id\":2}]\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&short_gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let items = gh_get_all_with_bin(short_gh.as_os_str(), "repos/o/r/issues").unwrap();
        assert_eq!(items.len(), 2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inv10_lazy_backtick_tail_linear_time_and_compact_rest_page_digest() {
        // 1. validNB-1 positive/negative & linear-time regression probe:
        //    - 16,000 lines of single unclosed backtick (`\n` x 16,000) followed by `@target` + signature
        //    - 12,000 lines of same-line closed backtick pairs (`` `x` `` x 12,000) followed by `@target` + signature
        //    - 16,000 lines inside a multi-line code span (`open ... 16,000 lines ... close`) hiding signature (negative control)
        //    Previously debug `is_agent` took ~64.77s on 16,000 unclosed-backtick lines (O(N^2));
        //    with lazy scan + `no_close_ticks_in_para` memoization it completes in milliseconds.
        let mut unclosed_16k = String::with_capacity(16_000 * 3 + 64);
        for _ in 0..16_000 {
            unclosed_16k.push_str("`\n");
        }
        unclosed_16k.push_str("@target\n_Generated by Agent_");

        let t0 = std::time::Instant::now();
        assert!(is_agent("someone", &unclosed_16k));
        assert_eq!(extract_mentions(&unclosed_16k), vec!["target"]);
        let elapsed_unclosed = t0.elapsed();
        assert!(
            elapsed_unclosed < std::time::Duration::from_millis(500),
            "16,000-line unclosed-backtick scan must stay linear (<500ms even in debug), took {elapsed_unclosed:?}"
        );

        let mut paired_12k = String::with_capacity(12_000 * 4 + 64);
        for _ in 0..12_000 {
            paired_12k.push_str("`x`\n");
        }
        paired_12k.push_str("@target\n_Generated by Agent_");

        let t1 = std::time::Instant::now();
        assert!(is_agent("someone", &paired_12k));
        assert_eq!(extract_mentions(&paired_12k), vec!["target"]);
        let elapsed_paired = t1.elapsed();
        assert!(
            elapsed_paired < std::time::Duration::from_millis(500),
            "12,000-line paired-backtick scan must skip paragraph-tail walk (<500ms), took {elapsed_paired:?}"
        );

        // Negative control: when line 16,000 actually closes the opening backtick in the same paragraph,
        // the intermediate signature is inside the multi-line code span and must NOT be treated as author signature.
        let mut closed_at_end_16k = String::from("`open\n");
        for _ in 0..15_998 {
            closed_at_end_16k.push_str("plain line\n");
        }
        closed_at_end_16k.push_str("_Generated by Agent_\n`");
        let t2 = std::time::Instant::now();
        assert!(!is_agent("someone", &closed_at_end_16k));
        assert!(extract_mentions(&closed_at_end_16k).is_empty());
        assert!(
            t2.elapsed() < std::time::Duration::from_millis(500),
            "16,000-line closed multiline span must stay linear"
        );

        // 2. validNB-2 compact digest controls: `seen_pages` stores fixed 24-byte `RestPageDigest`,
        //    distinguishing single-byte body differences across large pages while rejecting exact repeats.
        assert_eq!(
            std::mem::size_of::<RestPageDigest>(),
            24,
            "RestPageDigest must be a fixed 24-byte (len, h1, h2) tuple, not a heap String"
        );
        let big_body_a = "x".repeat(32_768);
        let mut big_body_b = big_body_a.clone();
        big_body_b.replace_range(16_384..16_385, "y");
        let page_a = vec![serde_json::json!({"id": 1, "body": big_body_a})];
        let page_b = vec![serde_json::json!({"id": 1, "body": big_body_b})];
        assert_ne!(rest_page_digest(&page_a), rest_page_digest(&page_b));

        let mut seen_digests = std::collections::BTreeSet::new();
        assert_eq!(advance_rest_page(&mut seen_digests, 1, &page_a).unwrap(), 2);
        assert_eq!(advance_rest_page(&mut seen_digests, 2, &page_b).unwrap(), 3);
        assert!(advance_rest_page(&mut seen_digests, 3, &page_a)
            .unwrap_err()
            .contains("반복"));
    }

    #[test]
    fn inv10_comment_hidden_boundary_invalidates_tail_memo_with_visible_boundary_controls() {
        let audit = |body: &str| {
            audit_posts(&[Post {
                thread: "PR #34".into(),
                author: "someone".into(),
                body: body.into(),
                kind: "comment".into(),
                url: "u".into(),
                agent_ctx: None,
            }])
        };

        // Negative controls (regression): an ATX heading or fence hidden inside a multi-line
        // HTML comment must not leave a stale `no_close_ticks_in_para` memo behind. The second
        // unclosed backtick run pairs with the trailing closing run and hides the signature, so
        // the author is classified as human with no single-agent-mention violation.
        for body in [
            "@target\n`a\n<!--\n# heading\n-->\n`b\n_Generated by Agent_\n`",
            "@target\n`a\n<!--\n```\n-->\n`b\n_Generated by Agent_\n`",
            "@target\n`a <!--\n# heading\n-->\n`b\n_Generated by Agent_\n`",
            "@target\n``a\n<!--\n# heading\n-->\n``b\n_Generated by Agent_\n``",
        ] {
            assert_eq!(extract_mentions(body), vec!["target"], "body={body:?}");
            assert!(!is_agent("someone", body), "body={body:?}");
            let res = audit(body);
            assert_eq!(res["rows"][0]["human"], 1, "body={body:?} res={res}");
            assert_eq!(res["rows"][0]["agent"], 0, "body={body:?} res={res}");
            assert!(
                res["violations"].as_array().unwrap().is_empty(),
                "body={body:?} res={res}"
            );
        }

        // Negative controls: paragraph endings that are actually visible (ATX heading, blank line,
        // fence opening) still clear the memo at close_paragraph, so the next paragraph's closing
        // run continues to hide the signature.
        for body in [
            "@target\n`a\n# heading\n`b\n_Generated by Agent_\n`",
            "@target\n`a\n\n`b\n_Generated by Agent_\n`",
            "@target\n`a\n```\n`b\n_Generated by Agent_\n`",
        ] {
            assert_eq!(extract_mentions(body), vec!["target"], "body={body:?}");
            assert!(!is_agent("someone", body), "body={body:?}");
            let res = audit(body);
            assert_eq!(res["rows"][0]["human"], 1, "body={body:?} res={res}");
            assert_eq!(res["rows"][0]["agent"], 0, "body={body:?} res={res}");
            assert!(
                res["violations"].as_array().unwrap().is_empty(),
                "body={body:?} res={res}"
            );
        }

        // Positive controls: when no closing backtick run follows in the paragraph, the backtick
        // is literal (CommonMark) and the trailing signature is visible to the agent check.
        for body in [
            "@target\n`a\n<!--\n# heading\n-->\n`b\n_Generated by Agent_",
            "@target\n`a\n# heading\n_Generated by Agent_",
            "@target\n`a\n# heading\n_Generated by Agent_\n`",
        ] {
            assert_eq!(extract_mentions(body), vec!["target"], "body={body:?}");
            assert!(is_agent("someone", body), "body={body:?}");
            let res = audit(body);
            assert_eq!(res["rows"][0]["agent"], 1, "body={body:?} res={res}");
            assert_eq!(res["rows"][0]["human"], 0, "body={body:?} res={res}");
            assert_eq!(
                res["violations"].as_array().unwrap().len(),
                1,
                "body={body:?} res={res}"
            );
        }
    }

    #[test]
    fn inv10_paragraph_interrupt_boundaries_break_code_spans_but_non_interrupting_lines_do_not() {
        let audit = |body: &str| {
            audit_posts(&[Post {
                thread: "PR #34".into(),
                author: "someone".into(),
                body: body.into(),
                kind: "comment".into(),
                url: "u".into(),
                agent_ctx: None,
            }])
        };

        // Positive controls (validNB): thematic breaks, setext underlines, and
        // paragraph-interrupting list items end the paragraph, so an unclosed
        // backtick before the boundary cannot pair with one after it. Repeated
        // mentions after the boundary are flagged and a trailing signature is
        // visible, making the single mention an agent violation.
        for boundary in [
            "***", "___", "- - -", "* * *", "_ _ _", "---", "--", "===", "=", "- item", "+ item",
            "* item", "1. item", "1) item", "01. item", "  - item", "   ***",
        ] {
            let mentions = format!("`a\n{boundary}\n@alice @alice\n`b");
            assert_eq!(
                run(&["--text".into(), mentions.clone()]),
                1,
                "boundary={boundary:?} body={mentions:?}"
            );
            let signed = format!("@target\n`a\n{boundary}\n_Generated by Agent_\n`b");
            assert_eq!(extract_mentions(&signed), vec!["target"], "body={signed:?}");
            assert!(is_agent("someone", &signed), "body={signed:?}");
            let res = audit(&signed);
            assert_eq!(res["rows"][0]["agent"], 1, "body={signed:?} res={res}");
            assert_eq!(res["rows"][0]["human"], 0, "body={signed:?} res={res}");
            assert_eq!(
                res["violations"].as_array().unwrap().len(),
                1,
                "body={signed:?} res={res}"
            );
        }

        // Negative controls: lines that cannot interrupt a paragraph (ordered
        // lists not starting at 1, empty items, indented continuations, and
        // marker-like text) keep the multi-line code span intact, so mentions
        // and the signature inside it stay hidden.
        for line in [
            "2. item",
            "0. item",
            "2) item",
            "-",
            "- ",
            "+",
            "*",
            "1.",
            "1) ",
            "    - item",
            "    ***",
            "1234567890. item",
            "-item",
            "1.item",
            "== x",
            "-- x",
        ] {
            let mentions = format!("`a\n{line}\n@alice @alice\n`b");
            assert_eq!(
                run(&["--text".into(), mentions.clone()]),
                0,
                "line={line:?} body={mentions:?}"
            );
            let signed = format!("@target\n`a\n{line}\n_Generated by Agent_\n`b");
            assert!(!is_agent("someone", &signed), "body={signed:?}");
            let res = audit(&signed);
            assert_eq!(res["rows"][0]["human"], 1, "body={signed:?} res={res}");
            assert!(
                res["violations"].as_array().unwrap().is_empty(),
                "body={signed:?} res={res}"
            );
        }

        // A code span that opens after the boundary still hides its contents:
        // the no-closing-tick memo from the first paragraph must not leak
        // across the boundary into the next paragraph.
        for boundary in ["---", "***", "===", "- item", "1. item"] {
            let signed = format!("@target\n`a\n{boundary}\n`b\n_Generated by Agent_\n`");
            assert!(!is_agent("someone", &signed), "body={signed:?}");
            let res = audit(&signed);
            assert_eq!(res["rows"][0]["human"], 1, "body={signed:?} res={res}");
            assert!(
                res["violations"].as_array().unwrap().is_empty(),
                "body={signed:?} res={res}"
            );
            let mentions = format!("`a\n{boundary}\n`b @alice @alice\n`");
            assert_eq!(
                run(&["--text".into(), mentions.clone()]),
                0,
                "boundary={boundary:?} body={mentions:?}"
            );
        }

        // Boundaries hidden inside an HTML comment are not boundaries, and a
        // comment after a real boundary is a real comment again.
        for hidden in ["---", "- item", "***", "# heading"] {
            let signed = format!("@target\n`a\n<!--\n{hidden}\n-->\n`b\n_Generated by Agent_\n`");
            assert!(!is_agent("someone", &signed), "body={signed:?}");
            // Mention path must agree: a boundary line hidden inside an HTML
            // comment does not break the code span, so repeated mentions
            // inside the span stay hidden (INV-10 contrast).
            let mentions = format!("`a\n<!--\n{hidden}\n-->\n@alice @alice\n`b");
            assert_eq!(
                run(&["--text".into(), mentions.clone()]),
                0,
                "hidden={hidden:?} body={mentions:?}"
            );
            assert!(extract_mentions(&mentions).is_empty(), "body={mentions:?}");
        }
        // Controls: the same boundary outside a comment still breaks the
        // span, and a comment opened after the span closes is a real comment.
        assert_eq!(
            run(&["--text".into(), "`a\n***\n@alice @alice\n`b".into()]),
            1
        );
        assert_eq!(
            run(&["--text".into(), "`a` <!--\n***\n--> @alice @alice".into()]),
            1
        );
        for boundary in ["---", "- item"] {
            let mentions = format!("`a\n{boundary}\n<!-- @alice @alice -->\n`b");
            assert_eq!(
                run(&["--text".into(), mentions.clone()]),
                0,
                "boundary={boundary:?} body={mentions:?}"
            );
        }

        // Unclosed inline `<code>` also closes at these boundaries, while
        // `<pre>` persists across them. A thematic break ends a lazy quote,
        // and an indented line after it is an indented code block.
        assert_eq!(
            run(&["--text".into(), "<code> x\n---\n@alice @alice".into()]),
            1
        );
        assert!(is_agent(
            "someone",
            "<code> x\n- item\n_Generated by Agent_"
        ));
        assert_eq!(
            run(&["--text".into(), "<pre>\n---\n@alice @alice\n</pre>".into()]),
            0
        );
        assert!(!is_agent(
            "someone",
            "<pre>\n---\n_Generated by Agent_\n</pre>"
        ));
        assert_eq!(
            run(&["--text".into(), "> quoted\n***\n@alice @alice".into()]),
            1
        );
        assert!(is_agent("someone", "> quoted\n---\n_Generated by Agent_"));
        assert_eq!(run(&["--text".into(), "***\n    @alice @alice".into()]), 0);
        assert!(!is_agent("someone", "***\n    _Generated by Agent_"));

        // A code span inside a list item still spans its continuation lines.
        assert_eq!(
            run(&["--text".into(), "- `a\n  @alice @alice\n  `b".into()]),
            0
        );
        assert!(!is_agent("someone", "- `a\n  _Generated by Agent_\n  `b"));
    }

    #[test]
    fn inv10_hidden_comment_boundary_variants_and_signature_comment_quote_alignment() {
        let audit = |body: &str| {
            audit_posts(&[Post {
                thread: "PR #34".into(),
                author: "someone".into(),
                body: body.into(),
                kind: "comment".into(),
                url: "u".into(),
                agent_ctx: None,
            }])
        };

        // 1. validNB-1a (mention path `span_comment` overdetection & hidden-fence bypass):
        //    - Same-line open + `<!--`, multi-backtick span with shorter inner backtick before `<!--`,
        //      closed span followed by new open span + `<!--`, paired fences inside `span_comment`,
        //      and boundary prefixes on the `-->` closing line must NOT break the code span (rc=0).
        for hidden in ["---", "- item", "***", "# heading", "```"] {
            for mentions in [
                format!("`a <!--\n{hidden}\n-->\n@alice @alice\n`b"),
                format!("``a ` <!--\n{hidden}\n-->\n@alice @alice\n``b"),
                format!("`x` `a <!--\n{hidden}\n-->\n@alice @alice\n`b"),
                format!("`a\n<!--\n{hidden} -->\n@alice @alice\n`b"),
            ] {
                assert_eq!(
                    run(&["--text".into(), mentions.clone()]),
                    0,
                    "hidden={hidden:?} body={mentions:?}"
                );
                assert!(extract_mentions(&mentions).is_empty(), "body={mentions:?}");
            }
        }
        assert_eq!(
            run(&[
                "--text".into(),
                "`a\n<!--\n```\n```\n-->\n@alice @alice\n`b".into()
            ]),
            0
        );

        // Positive controls for validNB-1a:
        // - Unpaired fence hidden inside `span_comment` must NOT open a real fence that swallows
        //   mentions after the code span closes.
        assert_eq!(
            run(&[
                "--text".into(),
                "`a\n<!--\n```\n-->\n`b\n@alice @alice".into()
            ]),
            1
        );
        // - When the code span closes BEFORE `<!--` on a continuation line or right after `-->`,
        //   mentions outside both the code span and comment are still flagged (rc=1).
        assert_eq!(
            run(&[
                "--text".into(),
                "`a\nx ` <!--\n***\n-->\n@alice @alice".into()
            ]),
            1
        );
        assert_eq!(
            run(&[
                "--text".into(),
                "`a\n<!--\n# heading -->` @alice @alice".into()
            ]),
            1
        );
        // - Unclosed `<!--` literal inside a closed multi-line code span must NOT swallow the
        //   closing backtick line or mentions after the code span closes (including after a
        //   comment-closing line that re-opens `<!--` inside the same span).
        assert_eq!(
            run(&["--text".into(), "`a\nx <!--\n`b\n@alice @alice".into()]),
            1
        );
        assert_eq!(
            run(&[
                "--text".into(),
                "`a\n<!--\n# heading --> <!--\n`b\n@alice @alice".into()
            ]),
            1
        );
        // - Unpaired literal backtick followed by an HTML comment strips the comment (rc=0) while
        //   exposing mentions after `-->` (rc=1).
        assert_eq!(
            run(&["--text".into(), "`unclosed <!-- @alice @alice -->".into()]),
            0
        );
        assert_eq!(
            run(&[
                "--text".into(),
                "`unclosed\n<!--\n***\n-->\n@alice @alice".into()
            ]),
            1
        );

        // 2. validNB-1b (signature path comment-closing line & quote-depth lazy comment alignment):
        //    - Invisible HTML comments before/after an agent signature on the same line (including
        //      a multi-line comment closing with `-->`) must not mask the signature.
        for agent_body in [
            "@target\n<!--\nnote\n--> _Generated by Muse_",
            "@target\n<!-- note --> _Generated by Muse_",
            "@target\n_Generated by Muse_ <!-- note -->",
            "@target\n_Generated by Muse_ <!-- unclosed",
            "@target\n<!--\nnote\n--> _Generated by Muse_ <!-- unclosed",
            "@target\n<!-- meta --> _Claude (`Fnhid` agent)_",
            "@target\n> <!-- 미닫힘\n_Generated by Muse_\n\n본문",
            "@target\n> <!-- 미닫힘\n--> _Generated by Muse_\n\n본문",
        ] {
            assert!(is_agent("someone", agent_body), "body={agent_body:?}");
            let res = audit(agent_body);
            assert_eq!(res["rows"][0]["agent"], 1, "body={agent_body:?} res={res}");
            assert_eq!(
                res["violations"].as_array().unwrap().len(),
                1,
                "body={agent_body:?} res={res}"
            );
        }

        // Negative controls for validNB-1b:
        // - Lazy quote continuation of a quoted paragraph with an unclosed HTML comment stays
        //   inside the comment (no false agent classification).
        // - Visible inline code or HTML tags preceding signature-like text, or human replies after
        //   a quoted comment-closed signature, remain classified as human.
        for human_body in [
            "@target\n> 인용 <!-- 미닫힘\n_Generated by Muse_",
            "@target\n> 인용 <!-- 미닫힘\n> 중간\n_Generated by Muse_",
            "@target\n`예시` _Generated by Muse_",
            "@target\n<code>예시</code> _Generated by Muse_",
            "@target\n`_Generated by Muse_` <!-- note -->",
            "@target\n> <!--\n> --> _Generated by Muse_\n\n동의합니다.",
            "@target\n> _Generated by Muse_\n\n<!--\nnote\n--> 동의합니다.",
        ] {
            assert!(!is_agent("someone", human_body), "body={human_body:?}");
            let res = audit(human_body);
            assert_eq!(res["rows"][0]["human"], 1, "body={human_body:?} res={res}");
            assert!(
                res["violations"].as_array().unwrap().is_empty(),
                "body={human_body:?} res={res}"
            );
        }
    }

    #[test]
    fn inv10_repo_mode_run_with_gh_end_to_end_and_fail_closed_controls() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!(
            "klaw_gov_ma_repo_run_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let issues_json = tmp.join("issues.json");
        let comments_json = tmp.join("comments.json");
        let reviews_json = tmp.join("reviews.json");
        std::fs::write(
            &issues_json,
            serde_json::json!([{
                "number": 34,
                "pull_request": {},
                "title": "feat",
                "body": "`a <!--\n***\n-->\n@alice @alice\n`b\n@bob",
                "html_url": "https://example.invalid/pr/34",
                "user": {"login": "human1"},
                "created_at": "2026-12-20T00:00:00Z",
                "updated_at": "2026-12-20T00:00:00Z"
            }])
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            &comments_json,
            serde_json::json!([{
                "body": "확인 @carol\n<!-- meta --> _Generated by Muse_",
                "html_url": "https://example.invalid/pr/34#c1",
                "user": {"login": "dev1"},
                "created_at": "2026-12-21T00:00:00Z",
                "updated_at": "2026-12-21T00:00:00Z"
            }])
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            &reviews_json,
            serde_json::json!([{
                "body": "리뷰 @bob",
                "html_url": "https://example.invalid/pr/34#r1",
                "user": {"login": "rev1"},
                "submitted_at": "2026-12-22T00:00:00Z"
            }])
            .to_string(),
        )
        .unwrap();

        let fake_gh = tmp.join("gh_repo");
        std::fs::write(
            &fake_gh,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n  *\"graphql\"*) echo 'graphql offline' >&2; exit 1 ;;\n  *\"repos/owner/repo/issues?state=all\"*) cat '{}' ;;\n  *\"repos/owner/repo/issues/34/comments\"*) cat '{}' ;;\n  *\"repos/owner/repo/pulls/34/reviews\"*) cat '{}' ;;\n  *) printf '[]\\n' ;;\nesac\n",
                issues_json.display(),
                comments_json.display(),
                reviews_json.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_gh, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(
            run_with_gh(
                &[
                    "--repo".into(),
                    "owner/repo".into(),
                    "--since".into(),
                    "2026-12-10".into(),
                    "--format".into(),
                    "json".into(),
                ],
                fake_gh.as_os_str(),
            ),
            0
        );
        assert_eq!(
            run_with_gh(
                &[
                    "--repo".into(),
                    "owner/repo".into(),
                    "--since".into(),
                    "2026-12-10".into(),
                    "--format".into(),
                    "table".into(),
                ],
                fake_gh.as_os_str(),
            ),
            0
        );

        let collected = collect_with_gh(
            fake_gh.as_os_str(),
            "owner/repo",
            parse_ts("2026-12-10").unwrap(),
        )
        .unwrap();
        assert_eq!(collected.warnings.len(), 1);
        let audited = audit_posts(&collected.posts);
        let viols = audited["violations"].as_array().unwrap();
        // `@alice @alice` was inside the hidden-boundary code span (0 mentions), `@bob` was
        // mentioned twice by humans (violation), and `@carol` was mentioned once by an agent (violation).
        assert_eq!(viols.len(), 2, "audited={audited}");

        // Fail-closed control: empty stdout or non-zero gh exit returns rc=1.
        let fail_gh = tmp.join("gh_fail");
        std::fs::write(&fail_gh, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fail_gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            run_with_gh(
                &[
                    "--repo".into(),
                    "owner/repo".into(),
                    "--since".into(),
                    "2026-12-10".into(),
                ],
                fail_gh.as_os_str(),
            ),
            1
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
