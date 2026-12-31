use gtk::glib;
use keeforge_core::{bridge::PairedBrowser, generator::Options, vault::Uuid};
use serde::{Deserialize, Serialize};
use std::{io::Write, os::unix::fs::OpenOptionsExt, path::PathBuf};

#[derive(Clone, Serialize, Deserialize)]
pub struct Recent {
    pub path: PathBuf,
    /// How the browser bridge names this database. Kept, so it stays the same between runs.
    pub id: String,
    pub name: String,
    pub key_file: Option<PathBuf>,
    #[serde(default = "yes")]
    pub fill: bool,
}
fn yes() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Newest first.
    pub recent: Vec<Recent>,
    /// Minutes without input before locking; 0 is never.
    pub lock_after: u32,
    pub lock_with_screen: bool,
    /// Seconds before a copied secret is cleared; 0 is never.
    pub clear_clipboard: u32,
    pub background: bool,
    /// Set-up browsers, by `browsers::Target` ID.
    pub browsers: Vec<String>,
    pub paired: Vec<PairedBrowser>,
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    pub width: i32,
    pub height: i32,
}

impl Default for Settings {
    fn default() -> Self {
        let o = Options::default();
        Settings {
            recent: vec![],
            lock_after: 10,
            lock_with_screen: true,
            clear_clipboard: 30,
            background: true,
            browsers: vec![],
            paired: vec![],
            length: o.length,
            upper: o.upper,
            lower: o.lower,
            digits: o.digits,
            symbols: o.symbols,
            avoid_ambiguous: o.avoid_ambiguous,
            width: 1050,
            height: 700,
        }
    }
}

fn file() -> PathBuf {
    glib::user_config_dir().join("keeforge").join("settings.json")
}
pub fn backups() -> PathBuf {
    glib::user_data_dir().join("keeforge").join("backups")
}

impl Settings {
    pub fn load() -> Self {
        let Ok(data) = std::fs::read(file()) else { return Self::default() };
        serde_json::from_slice(&data).unwrap_or_else(|e| {
            // Kept aside: it holds the paired browsers.
            eprintln!("keeforge: the settings file is damaged and was set aside: {e}");
            let _ = std::fs::rename(file(), file().with_extension("damaged"));
            Self::default()
        })
    }
    pub fn save(&self) {
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(file().parent().unwrap())?;
            let temp = file().with_extension("tmp");
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temp)?;
            f.write_all(&serde_json::to_vec_pretty(self)?)?;
            f.sync_all()?;
            std::fs::rename(temp, file())
        };
        if let Err(e) = write() {
            eprintln!("keeforge: could not save the settings: {e}");
        }
    }
    pub fn generator(&self) -> Options {
        Options { length: self.length, upper: self.upper, lower: self.lower, digits: self.digits, symbols: self.symbols, avoid_ambiguous: self.avoid_ambiguous }
    }
    /// Moves a database to the top of the list, adding it when it is new.
    pub fn remember(&mut self, path: &PathBuf, name: Option<&str>, key_file: Option<Option<PathBuf>>) -> Recent {
        let old = self.recent.iter().position(|r| r.path == *path).map(|i| self.recent.remove(i));
        let mut r = old.unwrap_or_else(|| Recent {
            path: path.clone(),
            id: Uuid::random().to_string(),
            name: path.file_stem().unwrap_or_default().to_string_lossy().into_owned(),
            key_file: None,
            fill: true,
        });
        if let Some(n) = name {
            r.name = n.into();
        }
        if let Some(k) = key_file {
            r.key_file = k;
        }
        self.recent.insert(0, r.clone());
        self.save();
        r
    }
}
