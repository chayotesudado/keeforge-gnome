//! The app side of KeeForge's browser bridge, protocol version 1
//! (upstream `docs/browser-bridge-protocol.md`, sections 1 to 8), and its addition for passkeys.
pub mod handler;
pub mod passkeys;
pub mod server;
pub mod session;

pub use handler::{OpenDatabase, Proposal, Registry};
pub use server::{Event, PairedBrowser, Server};

/// This app's own add-on, in the folder `addon`.
pub const PASSKEY_EXTENSION: &str = "keeforge-passkeys@chayotesudado.github.io";
pub const HOST_NAME: &str = "com.keevault.browser";
pub const FIREFOX_EXTENSION: &str = "browser-extension@keeforge.com";
/// Beside the host program, because a sandboxed browser may see no other folder.
pub const SOCKET_NAME: &str = "keeforge.sock";
pub const HOST_BINARY: &str = "keeforge-browser-host";
pub const MAX_TO_APP: usize = 65_536;
pub const MAX_TO_EXTENSION: usize = 1_048_576;

/// Browser- and vault-supplied text made safe for one line of a dialog: no control, format or
/// bidirectional characters, whitespace collapsed, at most two combining marks and 64 characters.
pub fn sanitized(name: &str) -> String {
    use unicode_properties::{GeneralCategory as G, UnicodeGeneralCategory};
    use unicode_segmentation::UnicodeSegmentation;
    let (mut out, mut space, mut marks) = (String::new(), false, 0);
    for c in name.chars() {
        if c.is_whitespace() {
            space = !out.is_empty();
            marks = 0;
            continue;
        }
        match c.general_category() {
            G::Control | G::Format | G::LineSeparator | G::ParagraphSeparator => continue,
            G::NonspacingMark | G::SpacingMark | G::EnclosingMark => {
                marks += 1;
                if marks > 2 {
                    continue;
                }
            }
            _ => marks = 0,
        }
        if std::mem::take(&mut space) {
            out.push(' ');
        }
        out.push(c);
    }
    let (mut result, mut scalars) = (String::new(), 0);
    for g in out.graphemes(true).take(64) {
        scalars += g.chars().count();
        if scalars > 256 {
            break;
        }
        result.push_str(g);
    }
    result.trim().into()
}
