//! An example plugin: finds strings that a program decodes at run time.
//!
//! Programs hide strings by keeping them encoded and decoding them just
//! before use, often with a small function that takes a buffer for the
//! result, the encoded data, its size, and a key. When the data flow knows
//! every argument of a call, as constants or as addresses on the stack, the
//! plugin runs the call in Capibara's interpreter, with a buffer of scratch
//! memory for each address on the stack. When the call leaves readable
//! text that the file doesn't contain, in the file's data or in a buffer,
//! the plugin adds the fact `decoded_string(Site, Text)`, which the pack's
//! rules match.

use std::collections::{BTreeMap, BTreeSet};

use capibara_plugin::{Result, Value, add_fact, call, memory, query, scratch};

/// The most bytes to compare at each pointer argument.
const WINDOW: usize = 256;

/// The most calls to run.
const MOST_CALLS: usize = 500;

/// The shortest text to report.
const SHORTEST: usize = 4;

/// The size of the buffer in scratch memory for each address on the stack.
const BUFFER: u64 = 4096;

/// What the data flow knows about an argument.
#[derive(Clone, Copy)]
enum Argument {
    Unknown,
    Constant(u64),
    Stack,
}

fn int(value: &Value) -> u64 {
    value.as_int().unwrap_or(0)
}

/// Returns the readable text at the start of `bytes`, up to a zero byte,
/// if it is long enough.
fn text(bytes: &[u8]) -> Option<String> {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    let text = &bytes[..end];
    (text.len() >= SHORTEST && text.iter().all(|&byte| (0x20..0x7f).contains(&byte)))
        .then(|| String::from_utf8_lossy(text).into_owned())
}

fn main() -> Result<()> {
    // Text that the file contains, which a call that copies it doesn't
    // decode. Normalization may have decoded strings too; they don't count.
    let mut known: BTreeSet<String> = BTreeSet::new();
    let strings = query("string(_, T, _) from original")?;
    for row in strings
        .into_iter()
        .chain(query("file_string(T, _) from original")?)
    {
        if let Some(text) = row[0].as_str() {
            known.insert(text.to_string());
        }
    }
    // The arguments of each call to a function of the file, by index.
    let mut calls: BTreeMap<(u64, u64), BTreeMap<u64, Argument>> = BTreeMap::new();
    for row in query("call(S, F), function(F), arg(S, I, V)")? {
        calls
            .entry((int(&row[0]), int(&row[1])))
            .or_default()
            .insert(int(&row[2]), Argument::Unknown);
    }
    for row in query("call(S, F), function(F), arg(S, I, V), const(V, X)")? {
        if let Some(arguments) = calls.get_mut(&(int(&row[0]), int(&row[1]))) {
            arguments.insert(int(&row[2]), Argument::Constant(int(&row[4])));
        }
    }
    for row in query("call(S, F), function(F), arg(S, I, V), stack_address(V, _, _)")? {
        if let Some(arguments) = calls.get_mut(&(int(&row[0]), int(&row[1]))) {
            arguments.insert(int(&row[2]), Argument::Stack);
        }
    }
    let base = scratch();
    for ((site, function), arguments) in calls.into_iter().take(MOST_CALLS) {
        // Every argument, numbered from 0, must be known. Each address on
        // the stack gets a buffer of its own.
        let mut values = Vec::new();
        let mut buffers = Vec::new();
        for (position, (&index, argument)) in arguments.iter().enumerate() {
            if index != position as u64 {
                break;
            }
            match argument {
                Argument::Unknown => break,
                Argument::Constant(value) => values.push(*value),
                Argument::Stack => {
                    let buffer = base + BUFFER * buffers.len() as u64;
                    buffers.push(buffer);
                    values.push(buffer);
                }
            }
        }
        if values.len() != arguments.len() {
            continue;
        }
        // A call that doesn't return within the interpreter's limits
        // decodes nothing that the plugin can see.
        let Ok(done) = call(function, &values, &[]) else {
            continue;
        };
        let mut found = BTreeSet::new();
        for &pointer in &values {
            // What the pointer pointed to before: nothing for a buffer.
            let before = if buffers.contains(&pointer) {
                Vec::new()
            } else {
                memory(pointer, WINDOW)?
            };
            let after = done.memory(pointer, WINDOW)?;
            let Some(decoded) = text(&after) else {
                continue;
            };
            // The call must have changed the text itself.
            let span = decoded.len().min(before.len());
            if span == decoded.len() && before[..span] == after[..span] {
                continue;
            }
            if !known.contains(&decoded) {
                found.insert(decoded);
            }
        }
        for decoded in found {
            add_fact("decoded_string", &[Value::Int(site), Value::Str(decoded)])?;
        }
    }
    Ok(())
}

capibara_plugin::plugin!(main);
