//! Operator-facing stdout. Every marker (`CLIENT:READY`, `HOST:READY`, `PAIR:OK`, `[iroh] ...`) is
//! parsed by Master or read by a human, and stdout is block-buffered when piped, so each line is
//! flushed immediately.

use std::io::Write;

pub fn flush() {
    let _ = std::io::stdout().flush();
}

/// Prints a plain informational line, tagging it with `[iroh]` unless it already carries a tag.
pub fn line(message: &str) {
    if message.starts_with('[') {
        println!("{message}");
    } else {
        println!("[iroh] {message}");
    }
    flush();
}

/// Prints a machine marker exactly as given.
pub fn raw(message: &str) {
    println!("{message}");
    flush();
}
