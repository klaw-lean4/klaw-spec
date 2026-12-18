use regex::Regex;
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::LazyLock;

static MENTION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[^A-Za-z0-9_])@([A-Za-z0-9][A-Za-z0-9-]{0,38})").unwrap());

pub fn audit_thread(messages: &[String]) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for msg in messages {
        for cap in MENTION_RE.captures_iter(msg) {
            let login = cap[1].to_ascii_lowercase();
            *counts.entry(login).or_insert(0) += 1;
        }
    }
    counts.into_iter().filter(|(_, c)| *c >= 2).collect()
}

pub fn run(args: &[String]) -> i32 {
    let text = if let Some(idx) = args.iter().position(|a| a == "--text") {
        args.get(idx + 1).cloned().unwrap_or_default()
    } else {
        let mut buf = String::new();
        let _ = std::io::stdin().read_to_string(&mut buf);
        buf
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_repeated_mentions() {
        let msgs = vec!["hi @alice".to_string(), "ping @alice again".to_string()];
        let flagged = audit_thread(&msgs);
        assert_eq!(flagged, vec![("alice".to_string(), 2)]);
    }
}
