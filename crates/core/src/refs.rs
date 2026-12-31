//! KeePass field references: `{REF:P@I:<uuid>}` reads a field of another entry.
//! For display and filling only; a resolved value is never written back.
use crate::vault::{Entry, Uuid, Vault};

const MAX_DEPTH: usize = 10;
const MAX_LOOKUPS: usize = 100;
const MAX_OUTPUT: usize = 1 << 20;

pub fn contains_reference(s: &str) -> bool {
    find_ci(s, "{ref:").is_some()
}

fn find_ci(s: &str, needle: &str) -> Option<usize> {
    s.as_bytes().windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

enum Lookup {
    Value(String),
    Unresolved,
    Protected,
}

/// The text with its references filled in. `None` when one reaches a protected
/// value and `allow_protected` is off. References that lead nowhere stay as they are.
pub fn resolve(vault: &Vault, text: &str, allow_protected: bool) -> Option<String> {
    let (mut current, mut lookups) = (text.to_owned(), 0);
    for _ in 0..MAX_DEPTH {
        if !contains_reference(&current) {
            return Some(current);
        }
        let (mut out, mut rest, mut changed) = (String::new(), current.as_str(), false);
        while let Some(at) = find_ci(rest, "{ref:") {
            let Some(end) = rest[at..].find('}') else { break };
            out.push_str(&rest[..at]);
            lookups += 1;
            if lookups > MAX_LOOKUPS || out.len() > MAX_OUTPUT {
                return Some(text.into());
            }
            match lookup(vault, &rest[at + 5..at + end], allow_protected) {
                Lookup::Value(v) => {
                    out.push_str(&v);
                    changed = true;
                }
                Lookup::Unresolved => out.push_str(&rest[at..=at + end]),
                Lookup::Protected => return None,
            }
            rest = &rest[at + end + 1..];
        }
        out.push_str(rest);
        if !changed {
            return Some(out);
        }
        current = out;
    }
    Some(current)
}

fn field_name(code: u8) -> Option<&'static str> {
    Some(match code.to_ascii_uppercase() {
        b'T' => "Title",
        b'U' => "UserName",
        b'P' => "Password",
        b'A' => "URL",
        b'N' => "Notes",
        _ => return None,
    })
}

fn lookup(vault: &Vault, spec: &str, allow_protected: bool) -> Lookup {
    let b = spec.as_bytes();
    if b.len() < 4 || b[1] != b'@' || b[3] != b':' || !spec.is_char_boundary(4) {
        return Lookup::Unresolved;
    }
    let (search_in, text) = (b[2].to_ascii_uppercase(), &spec[4..]);
    let secret = |e: &Entry, name: &str| name == "Password" || (name != "Title" && e.is_protected(name));
    let (entry, matched_protected) = match search_in {
        b'I' => match Uuid::parse(text).and_then(|id| vault.entry(id)) {
            Some(e) => (e, false),
            None => return Lookup::Unresolved,
        },
        b'P' if !allow_protected => return Lookup::Protected,
        code => {
            if text.is_empty() {
                return Lookup::Unresolved;
            }
            let wanted = text.to_lowercase();
            let hit = vault.root().all_entries().into_iter().find_map(|e| {
                let hits: Vec<bool> = match field_name(code) {
                    Some(n) => e.get(n).to_lowercase().contains(&wanted).then(|| secret(&e, n)).into_iter().collect(),
                    None if code == b'O' => e.custom_fields().filter(|f| f.value.to_lowercase().contains(&wanted)).map(|f| f.protected).collect(),
                    None => vec![],
                };
                (!hits.is_empty()).then(|| (e, hits.iter().all(|p| *p)))
            });
            match hit {
                Some(h) => h,
                None => return Lookup::Unresolved,
            }
        }
    };
    if matched_protected && !allow_protected {
        return Lookup::Protected;
    }
    if b[0].eq_ignore_ascii_case(&b'I') {
        return Lookup::Value(entry.uuid().to_string().replace('-', ""));
    }
    match field_name(b[0]) {
        Some(n) if secret(&entry, n) && !allow_protected => Lookup::Protected,
        Some(n) => Lookup::Value(entry.get(n).into()),
        None => Lookup::Unresolved,
    }
}
