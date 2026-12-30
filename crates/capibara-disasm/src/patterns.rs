//! Function start patterns, from Ghidra's processor data.
//!
//! Compilers emit recognizable prologues, and padding or a return before
//! them. Ghidra describes these as byte patterns for each processor and
//! compiler. Capibara searches the gaps between recovered functions for
//! them, to find functions that nothing calls directly and no symbol or
//! table names, such as functions that are only reached through pointers
//! computed at run time.
//!
//! The pattern files describe two kinds of rule:
//!
//! - A single pattern, whose bytes can include context before the function
//!   start, which a `*` marks.
//! - Pattern pairs: a function starts where one of the post-patterns
//!   matches, right after one of the pre-patterns, if together they fix
//!   enough bits.
//!
//! Capibara uses the rules that mark function starts and skips the ones
//! that only name known library functions or mark code boundaries.

use std::sync::OnceLock;

use capibara_loader::{Arch, Format};

/// A sequence of bytes with masks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BytePattern {
    /// The mask and value of each byte.
    bytes: Vec<(u8, u8)>,
    /// The offset of the function start within the bytes.
    mark: usize,
    /// The number of bits that the pattern fixes.
    bits: u32,
}

impl BytePattern {
    /// Parses the text of a `data` element: hexadecimal tokens such as
    /// `0x5589e5` or `0x5.`, binary tokens such as `01010...`, and `*` for
    /// the function start.
    pub(crate) fn parse(text: &str) -> Result<BytePattern, String> {
        let mut nibbles: Vec<(u8, u8)> = Vec::new();
        let mut bytes = Vec::new();
        let mut mark = None;
        for token in text.split_whitespace() {
            if token == "*" {
                mark = Some(bytes.len());
                continue;
            }
            if let Some(hex) = token.strip_prefix("0x") {
                for character in hex.chars() {
                    nibbles.push(match character {
                        '.' => (0, 0),
                        _ => (
                            0xf,
                            character
                                .to_digit(16)
                                .ok_or_else(|| format!("bad hexadecimal digit in {token}"))?
                                as u8,
                        ),
                    });
                }
                if !nibbles.len().is_multiple_of(2) {
                    return Err(format!("odd number of digits in {token}"));
                }
                for pair in nibbles.chunks(2) {
                    bytes.push(((pair[0].0 << 4) | pair[1].0, (pair[0].1 << 4) | pair[1].1));
                }
                nibbles.clear();
                continue;
            }
            if !token.len().is_multiple_of(8) {
                return Err(format!("binary token {token} isn't whole bytes"));
            }
            for chunk in token.as_bytes().chunks(8) {
                let (mut mask, mut value) = (0u8, 0u8);
                for &bit in chunk {
                    mask <<= 1;
                    value <<= 1;
                    match bit {
                        b'0' => mask |= 1,
                        b'1' => {
                            mask |= 1;
                            value |= 1;
                        }
                        b'.' => {}
                        _ => return Err(format!("bad binary digit in {token}")),
                    }
                }
                bytes.push((mask, value));
            }
        }
        if bytes.is_empty() {
            return Err("empty pattern".into());
        }
        let bits = bytes.iter().map(|(mask, _)| mask.count_ones()).sum();
        Ok(BytePattern {
            bytes,
            mark: mark.unwrap_or(0),
            bits,
        })
    }

    /// Returns true if the pattern matches `data` from its first byte.
    fn matches(&self, data: &[u8]) -> bool {
        data.len() >= self.bytes.len()
            && self
                .bytes
                .iter()
                .zip(data)
                .all(|((mask, value), byte)| byte & mask == *value)
    }
}

/// What must come right before a function start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
    /// Anything.
    Anything,
    /// Recovered code, or the start of the section.
    Defined,
}

/// A rule that marks function starts.
#[derive(Clone, Debug)]
pub(crate) enum Rule {
    /// A single pattern.
    Single {
        pattern: BytePattern,
        after: After,
        /// The number of instructions that must decode in sequence from
        /// the start.
        valid_code: usize,
    },
    /// Pairs of patterns.
    Pairs {
        pre: Vec<BytePattern>,
        post: Vec<BytePattern>,
        total_bits: u32,
        post_bits: u32,
        valid_code: usize,
    },
}

/// The instructions that a weak match must decode.
const POSSIBLE_VALID_CODE: usize = 4;

/// Parses a pattern file.
pub(crate) fn parse_rules(text: &str) -> Result<Vec<Rule>, String> {
    let document = roxmltree::Document::parse(text).map_err(|error| error.to_string())?;
    let mut rules = Vec::new();
    for node in document
        .root_element()
        .children()
        .filter(|node| node.is_element())
    {
        match node.tag_name().name() {
            "pattern" => {
                let Some(start) = start_element(node) else {
                    continue;
                };
                let Some((after, valid_code)) = start_constraints(start)? else {
                    continue;
                };
                for data in elements(node, "data") {
                    rules.push(Rule::Single {
                        pattern: BytePattern::parse(data.text().unwrap_or_default())?,
                        after,
                        valid_code,
                    });
                }
            }
            "patternpairs" => {
                let number = |name: &str| -> Result<u32, String> {
                    node.attribute(name)
                        .unwrap_or("0")
                        .parse()
                        .map_err(|_| format!("bad {name}"))
                };
                let (Some(pre), Some(post)) = (
                    elements(node, "prepatterns").first().copied(),
                    elements(node, "postpatterns").first().copied(),
                ) else {
                    continue;
                };
                let Some(start) = start_element(post) else {
                    continue;
                };
                let Some((_, valid_code)) = start_constraints(start)? else {
                    continue;
                };
                let parse_all = |parent| -> Result<Vec<BytePattern>, String> {
                    elements(parent, "data")
                        .into_iter()
                        .map(|data| BytePattern::parse(data.text().unwrap_or_default()))
                        .collect()
                };
                rules.push(Rule::Pairs {
                    pre: parse_all(pre)?,
                    post: parse_all(post)?,
                    total_bits: number("totalbits")?,
                    post_bits: number("postbits")?,
                    valid_code,
                });
            }
            _ => {}
        }
    }
    Ok(rules)
}

/// Returns the child elements with the given name.
fn elements<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &'static str,
) -> Vec<roxmltree::Node<'a, 'input>> {
    node.children()
        .filter(|child| child.is_element() && child.tag_name().name() == name)
        .collect()
}

/// Returns the element that marks a function start, if the rule has one.
fn start_element<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
) -> Option<roxmltree::Node<'a, 'input>> {
    node.children().find(|child| {
        child.is_element() && matches!(child.tag_name().name(), "funcstart" | "possiblefuncstart")
    })
}

/// Reads the constraints of a function start. Returns `None` for starts
/// that Capibara doesn't use: ones that name library functions, mark thunks
/// in given sections, or apply only to existing functions.
fn start_constraints(start: roxmltree::Node<'_, '_>) -> Result<Option<(After, usize)>, String> {
    if start.attribute("label").is_some()
        || start.attribute("thunk").is_some()
        || start.attribute("section").is_some()
    {
        return Ok(None);
    }
    let possible = start.tag_name().name() == "possiblefuncstart";
    let after = match start.attribute("after") {
        None if possible => After::Defined,
        None => After::Anything,
        Some("defined" | "function" | "data") => After::Defined,
        Some(other) => return Err(format!("unknown after value {other}")),
    };
    let valid_code = match start.attribute("validcode") {
        None if possible => POSSIBLE_VALID_CODE,
        None => 0,
        Some("function") => return Ok(None),
        Some(count) => count
            .parse()
            .map_err(|_| format!("bad validcode {count}"))?,
    };
    Ok(Some((after, valid_code)))
}

macro_rules! patterns {
    ($processor:literal, $name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../third_party/ghidra/Ghidra/Processors/",
            $processor,
            "/data/patterns/",
            $name
        ))
    };
}

/// Returns the rules for files of a format and architecture, as Ghidra
/// picks them: Windows patterns for PE files and GCC patterns otherwise.
pub(crate) fn rules(arch: Arch, format: Format) -> &'static [Rule] {
    static RULES: OnceLock<[Vec<Rule>; 5]> = OnceLock::new();
    let rules = RULES.get_or_init(|| {
        [
            patterns!("x86", "x86win_patterns.xml"),
            patterns!("x86", "x86gcc_patterns.xml"),
            patterns!("x86", "x86-64win_patterns.xml"),
            patterns!("x86", "x86-64gcc_patterns.xml"),
            patterns!("AARCH64", "AARCH64_LE_patterns.xml"),
        ]
        .map(|text| parse_rules(text).expect("embedded pattern file"))
    });
    match (arch, format) {
        (Arch::X86, Format::Pe) => &rules[0],
        (Arch::X86, _) => &rules[1],
        (Arch::X86_64, Format::Pe) => &rules[2],
        (Arch::X86_64, _) => &rules[3],
        (Arch::Aarch64, _) => &rules[4],
    }
}

/// A match: a possible function start and the instructions that must
/// decode from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Match {
    pub(crate) address: u64,
    pub(crate) valid_code: usize,
}

/// Searches `data`, which holds the bytes at `base`, for function starts in
/// `gap`, the range of addresses that no recovered code covers.
pub(crate) fn search(rules: &[Rule], data: &[u8], base: u64, gap: (u64, u64)) -> Vec<Match> {
    let mut matches = Vec::new();
    for address in gap.0..gap.1 {
        let offset = (address - base) as usize;
        let mut found: Option<usize> = None;
        let mut note = |valid_code: usize| {
            found = Some(found.map_or(valid_code, |known| known.min(valid_code)));
        };
        for rule in rules {
            match rule {
                Rule::Single {
                    pattern,
                    after,
                    valid_code,
                } => {
                    if *after == After::Defined && address != gap.0 {
                        continue;
                    }
                    let Some(start) = offset.checked_sub(pattern.mark) else {
                        continue;
                    };
                    if pattern.matches(&data[start..]) {
                        note(*valid_code);
                    }
                }
                Rule::Pairs {
                    pre,
                    post,
                    total_bits,
                    post_bits,
                    valid_code,
                } => {
                    let best_post = post
                        .iter()
                        .filter(|pattern| {
                            pattern.bits >= *post_bits && pattern.matches(&data[offset..])
                        })
                        .map(|pattern| pattern.bits)
                        .max();
                    let Some(post) = best_post else {
                        continue;
                    };
                    let pre_matches = pre.iter().any(|pattern| {
                        offset
                            .checked_sub(pattern.bytes.len())
                            .is_some_and(|start| pattern.matches(&data[start..offset]))
                            && pattern.bits + post >= *total_bits
                    });
                    if pre_matches {
                        note(*valid_code);
                    }
                }
            }
        }
        if let Some(valid_code) = found {
            matches.push(Match {
                address,
                valid_code,
            });
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hexadecimal_and_binary_tokens() {
        let pattern = BytePattern::parse("0x5589e5 01010... 0x8. *").unwrap();
        assert_eq!(
            pattern.bytes,
            [
                (0xff, 0x55),
                (0xff, 0x89),
                (0xff, 0xe5),
                (0xf8, 0x50),
                (0xf0, 0x80)
            ]
        );
        assert_eq!(pattern.mark, 5);
        assert_eq!(pattern.bits, 8 * 3 + 5 + 4);
        assert!(pattern.matches(&[0x55, 0x89, 0xe5, 0x53, 0x8f]));
        assert!(!pattern.matches(&[0x55, 0x89, 0xe5, 0x5b, 0x8f]));
        assert!(BytePattern::parse("0x5").is_err());
        assert!(BytePattern::parse("0101").is_err());
        assert!(BytePattern::parse("").is_err());
    }

    #[test]
    fn every_embedded_file_parses() {
        for (arch, format) in [
            (Arch::X86, Format::Pe),
            (Arch::X86, Format::Elf),
            (Arch::X86_64, Format::Pe),
            (Arch::X86_64, Format::Elf),
            (Arch::Aarch64, Format::Elf),
        ] {
            assert!(!rules(arch, format).is_empty());
        }
    }

    #[test]
    fn finds_prologues_after_padding() {
        // A return, padding, then PUSH EBP; MOV EBP, ESP; SUB ESP, 8.
        let data = [0xc3, 0x90, 0x90, 0x55, 0x89, 0xe5, 0x83, 0xec, 0x08];
        let matches = search(
            rules(Arch::X86, Format::Elf),
            &data,
            0x1000,
            (0x1001, 0x1009),
        );
        assert!(
            matches.iter().any(|found| found.address == 0x1003),
            "{matches:?}"
        );
    }
}
