//! High-Frequency L1 Commands
//!
//! Core system utilities implemented as L1 services for performance.
//! These bypass L2 overhead for common operations.
//! ls.k, cat.k, grep.k

use alloc::string::String;
use alloc::vec::Vec;

/// File entry returned by ls.k
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    pub permissions: u16,
}

/// ls.k — Directory listing service
pub struct LsCommand;

impl LsCommand {
    /// List directory contents
    ///
    /// In real implementation, this calls into fsdriver.k directly
    /// at L1 level, bypassing L2 overhead.
    pub fn list(path: &str, show_hidden: bool, long_format: bool) -> LsResult {
        LsResult {
            path: String::from(path),
            entries: Vec::new(), // Populated by fsdriver.k
            show_hidden,
            long_format,
        }
    }
}

#[derive(Debug)]
pub struct LsResult {
    pub path: String,
    pub entries: Vec<DirEntry>,
    pub show_hidden: bool,
    pub long_format: bool,
}

/// cat.k — File content service
pub struct CatCommand;

impl CatCommand {
    /// Read file contents
    ///
    /// Zero-copy: returns a reference to the file's memory mapping
    /// when possible, avoiding buffer copies.
    pub fn read(path: &str, _line_numbers: bool) -> CatResult {
        CatResult {
            path: String::from(path),
            data: Vec::new(), // Populated by fsdriver.k
        }
    }
}

#[derive(Debug)]
pub struct CatResult {
    pub path: String,
    pub data: Vec<u8>,
}

/// Grep match result
#[derive(Debug, Clone)]
pub struct GrepMatch {
    pub file: String,
    pub line_number: u32,
    pub line: String,
}

/// grep.k — Pattern search service
pub struct GrepCommand;

impl GrepCommand {
    /// Search for pattern in file contents
    ///
    /// Uses L1-level access to file system for reduced latency.
    /// Supports simple byte-pattern matching (no regex in no_std MVP).
    pub fn search(
        pattern: &[u8],
        data: &[u8],
        file_name: &str,
    ) -> Vec<GrepMatch> {
        let mut matches = Vec::new();
        let mut line_number: u32 = 1;
        let mut line_start = 0;

        for (i, &byte) in data.iter().enumerate() {
            if byte == b'\n' || i == data.len() - 1 {
                let line_end = if byte == b'\n' { i } else { i + 1 };
                let line = &data[line_start..line_end];

                // Simple byte pattern search
                if contains_pattern(line, pattern) {
                    if let Ok(line_str) = core::str::from_utf8(line) {
                        matches.push(GrepMatch {
                            file: String::from(file_name),
                            line_number,
                            line: String::from(line_str),
                        });
                    }
                }

                line_number += 1;
                line_start = i + 1;
            }
        }

        matches
    }
}

/// Simple byte pattern containment check (no regex)
fn contains_pattern(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return needle.is_empty();
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}
