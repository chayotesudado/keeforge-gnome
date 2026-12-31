//! The types an entry can have. The types, field names and protection are those of KeeForge
//! for Apple devices. The fields are ordinary custom fields, so other KeePass apps show them,
//! and nothing records which template an entry came from: it is recognised by its fields.
use crate::vault::Entry;

pub struct TemplateField {
    /// The name in the database.
    pub name: &'static str,
    pub label: &'static str,
    pub protected: bool,
}

pub struct Template {
    pub label: &'static str,
    pub fields: &'static [TemplateField],
    /// Whether it has a user name, password, website and verification code.
    pub login: bool,
}

const fn open(name: &'static str, label: &'static str) -> TemplateField {
    TemplateField { name, label, protected: false }
}
const fn secret(name: &'static str, label: &'static str) -> TemplateField {
    TemplateField { name, label, protected: true }
}

/// The first one is what a new entry is unless something else is chosen.
pub const TEMPLATES: [Template; 5] = [
    Template { label: "Login", fields: &[], login: true },
    Template {
        label: "Credit Card",
        fields: &[
            secret("CardNumber", "Card Number"),
            open("CardHolderName", "Cardholder Name"),
            open("Expiry", "Expiry Date"),
            secret("CVV", "Security Code (CVV)"),
            secret("PIN", "PIN"),
        ],
        login: false,
    },
    Template {
        label: "Bank Account",
        fields: &[
            open("AccountHolderName", "Account Holder Name"),
            open("BankName", "Bank Name"),
            secret("AccountNumber", "Account Number"),
            secret("IBAN", "IBAN"),
            open("BIC", "BIC"),
            secret("PIN", "PIN"),
        ],
        login: false,
    },
    Template {
        label: "Identity Document",
        fields: &[
            open("Name", "Name"),
            secret("DocumentNumber", "Document Number"),
            open("IssuingAuthority", "Issuing Authority"),
            open("IssueDate", "Issue Date"),
            open("Expiry", "Expiry Date"),
        ],
        login: false,
    },
    Template { label: "Secure Note", fields: &[], login: false },
];

/// The place in `TEMPLATES` of what the entry looks like. Anything with a part of a login is one.
pub fn recognise(e: &Entry) -> usize {
    let login = !e.username().is_empty() || !e.password().is_empty() || e.urls().iter().any(|u| !u.is_empty())
        || e.has_passkey() || e.fields().any(|f| crate::vault::is_otp_field(f.name));
    if login {
        return 0;
    }
    let shared = |t: &Template| t.fields.iter().filter(|f| e.field(f.name).is_some()).count();
    // The first of equals: a lone PIN is taken for a card's.
    match (1..TEMPLATES.len()).rev().max_by_key(|&i| shared(&TEMPLATES[i])).filter(|&i| shared(&TEMPLATES[i]) > 0) {
        Some(i) => i,
        None if !e.notes().is_empty() => TEMPLATES.len() - 1,
        None => 0,
    }
}

/// How to show a field's name: the label for one that a template uses, any other as it is.
pub fn label(name: &str) -> &str {
    TEMPLATES.iter().flat_map(|t| t.fields).find(|f| f.name == name).map_or(name, |f| f.label)
}
