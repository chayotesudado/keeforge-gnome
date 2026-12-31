use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Options {
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Leaves out characters that are easily mistaken for each other.
    pub avoid_ambiguous: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { length: 20, upper: true, lower: true, digits: true, symbols: true, avoid_ambiguous: false }
    }
}

/// A random password holding at least one character of every chosen kind.
pub fn generate(o: &Options) -> Zeroizing<String> {
    let kinds = [
        (o.upper, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        (o.lower, "abcdefghijklmnopqrstuvwxyz"),
        (o.digits, "0123456789"),
        (o.symbols, "!@#$%^&*()-_=+[]{};:,.?"),
    ];
    let mut sets: Vec<Vec<char>> = kinds
        .iter()
        .filter(|k| k.0)
        .map(|k| k.1.chars().filter(|c| !o.avoid_ambiguous || !"O0Il1|".contains(*c)).collect())
        .collect();
    if sets.is_empty() {
        sets.push(('a'..='z').collect());
    }
    let all: Vec<char> = sets.concat();
    let length = o.length.clamp(sets.len().max(4), 128);
    let mut out: Vec<char> = sets.iter().map(|s| s[OsRng.gen_range(0..s.len())]).collect();
    while out.len() < length {
        out.push(all[OsRng.gen_range(0..all.len())]);
    }
    out.shuffle(&mut OsRng);
    Zeroizing::new(out.into_iter().collect())
}
