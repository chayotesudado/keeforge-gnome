//! A small element tree that keeps everything KeePass XML can hold, so fields
//! this app does not know survive a save. KeePass XML has no mixed content:
//! an element holds either children or text.
use crate::kdbx::Error;
use quick_xml::{events::Event, Reader};
use zeroize::Zeroize;

/// Deeper trees are refused, because the tree is walked recursively.
const MAX_DEPTH: usize = 200;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Elem {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub kids: Vec<Elem>,
    pub text: String,
}

impl std::fmt::Debug for Elem {
    /// Text can be a secret, so only the shape is printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{}>[{} children]", self.name, self.kids.len())
    }
}

impl Drop for Elem {
    fn drop(&mut self) {
        if self.is_protected() {
            self.text.zeroize();
        }
    }
}

impl Elem {
    pub fn new(name: &str) -> Self {
        Elem { name: name.into(), attrs: vec![], kids: vec![], text: String::new() }
    }
    pub fn with_text(name: &str, text: impl Into<String>) -> Self {
        Elem { name: name.into(), attrs: vec![], kids: vec![], text: text.into() }
    }
    pub fn with_kids(name: &str, kids: Vec<Elem>) -> Self {
        Elem { name: name.into(), attrs: vec![], kids, text: String::new() }
    }
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn is_protected(&self) -> bool {
        self.attr("Protected").is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }
    pub fn set_protected(&mut self, on: bool) {
        if on == self.is_protected() {
            return;
        }
        self.attrs.retain(|(k, _)| k != "Protected");
        if on {
            self.attrs.push(("Protected".into(), "True".into()));
        }
    }
    pub fn child(&self, name: &str) -> Option<&Elem> {
        self.kids.iter().find(|k| k.name == name)
    }
    pub fn child_mut(&mut self, name: &str) -> Option<&mut Elem> {
        self.kids.iter_mut().find(|k| k.name == name)
    }
    pub fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Elem> + 'a {
        self.kids.iter().filter(move |k| k.name == name)
    }
    pub fn child_text(&self, name: &str) -> &str {
        self.child(name).map_or("", |c| c.text.as_str())
    }
    /// Sets the text of the named child, adding the child when it is missing.
    pub fn set_child_text(&mut self, name: &str, text: impl Into<String>) {
        let text = text.into();
        match self.child_mut(name) {
            Some(c) => {
                c.kids.clear();
                c.text = text;
            }
            None => self.kids.push(Elem::with_text(name, text)),
        }
    }
    /// Visits elements in document order, which is the inner stream's order.
    pub fn visit_mut(&mut self, f: &mut dyn FnMut(&mut Elem) -> Result<(), Error>) -> Result<(), Error> {
        f(self)?;
        for k in &mut self.kids {
            k.visit_mut(f)?;
        }
        Ok(())
    }

    pub fn parse(data: &[u8]) -> Result<Elem, Error> {
        let bad = |_| Error::Corrupt("the database XML is damaged");
        let text = std::str::from_utf8(data).map_err(|_| Error::Corrupt("the database XML is not UTF-8"))?;
        let mut reader = Reader::from_str(text.trim_start_matches('\u{feff}'));
        let mut stack: Vec<Elem> = Vec::new();
        let mut root = None;
        let start = |e: &quick_xml::events::BytesStart| -> Result<Elem, Error> {
            let mut elem = Elem::new(std::str::from_utf8(e.name().as_ref()).map_err(|_| Error::Corrupt("the database XML is damaged"))?);
            for a in e.attributes() {
                let a = a.map_err(|_| Error::Corrupt("the database XML is damaged"))?;
                elem.attrs.push((
                    String::from_utf8_lossy(a.key.as_ref()).into_owned(),
                    a.normalized_value(quick_xml::XmlVersion::Implicit1_0).map_err(|_| Error::Corrupt("the database XML is damaged"))?.into_owned(),
                ));
            }
            Ok(elem)
        };
        loop {
            let event = reader.read_event().map_err(|_| Error::Corrupt("the database XML is damaged"))?;
            let done = match event {
                Event::Start(e) => {
                    if stack.len() >= MAX_DEPTH || root.is_some() {
                        return Err(Error::Corrupt("the database XML is nested too deeply"));
                    }
                    stack.push(start(&e)?);
                    None
                }
                Event::Empty(e) => Some(start(&e)?),
                Event::End(_) => {
                    let mut e = stack.pop().ok_or(Error::Corrupt("the database XML is damaged"))?;
                    if !e.kids.is_empty() {
                        e.text.clear(); // indentation
                    }
                    Some(e)
                }
                Event::Text(t) => {
                    if let Some(top) = stack.last_mut() {
                        let t = t.decode().map_err(|_| Error::Corrupt("the database XML is damaged"))?;
                        // XML line-end normalisation: a literal CR is never data.
                        top.text.push_str(&t.replace("\r\n", "\n").replace('\r', "\n"));
                    }
                    None
                }
                Event::CData(t) => {
                    if let Some(top) = stack.last_mut() {
                        top.text.push_str(std::str::from_utf8(&t).map_err(|_| Error::Corrupt("the database XML is damaged"))?);
                    }
                    None
                }
                Event::GeneralRef(r) => {
                    let ch = match r.resolve_char_ref().map_err(bad)? {
                        Some(c) => c,
                        None => match r.as_ref() {
                            b"lt" => '<',
                            b"gt" => '>',
                            b"amp" => '&',
                            b"quot" => '"',
                            b"apos" => '\'',
                            _ => return Err(Error::Corrupt("the database XML uses an unknown entity")),
                        },
                    };
                    if let Some(top) = stack.last_mut() {
                        top.text.push(ch);
                    }
                    None
                }
                Event::DocType(_) => return Err(Error::Corrupt("the database XML has a document type")),
                Event::Eof => break,
                _ => None,
            };
            if let Some(e) = done {
                match stack.last_mut() {
                    Some(parent) => parent.kids.push(e),
                    None => root = Some(e),
                }
            }
        }
        if !stack.is_empty() {
            return Err(Error::Corrupt("the database XML is cut short"));
        }
        root.ok_or(Error::Corrupt("the database XML is empty"))
    }

    /// Writes the tree. `protect` turns the text of a protected element into what is stored.
    pub fn write(&self, out: &mut String, protect: &mut dyn FnMut(&str) -> String) -> Result<(), Error> {
        out.push('<');
        out.push_str(&self.name);
        for (k, v) in &self.attrs {
            out.push(' ');
            out.push_str(k);
            out.push_str("=\"");
            // Line ends and tabs of an attribute only survive as references.
            let mut value = String::new();
            escape(v, &mut value)?;
            out.push_str(&value.replace('\n', "&#xA;").replace('\t', "&#x9;"));
            out.push('"');
        }
        if self.kids.is_empty() && self.text.is_empty() {
            out.push_str("/>");
            return Ok(());
        }
        out.push('>');
        if self.is_protected() {
            // Checked although it is stored encoded: it must be valid in an XML export too.
            if self.text.chars().any(|c| !is_xml_char(c)) {
                return Err(Error::InvalidText);
            }
            out.push_str(&protect(&self.text));
        } else if self.kids.is_empty() {
            escape(&self.text, out)?;
        }
        for k in &self.kids {
            k.write(out, protect)?;
        }
        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
        Ok(())
    }
}

pub fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

fn escape(s: &str, out: &mut String) -> Result<(), Error> {
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#xD;"),
            c if is_xml_char(c) => out.push(c),
            _ => return Err(Error::InvalidText),
        }
    }
    Ok(())
}
