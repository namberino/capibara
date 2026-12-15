//! Writes plugins for Capibara's rule packs in Rust.
//!
//! A plugin is a WebAssembly module that a rule pack ships. Capibara runs
//! it on each file it analyzes, in a sandbox: the plugin can read the
//! file's memory image, ask queries in the rule language, run the file's
//! functions in Capibara's interpreter, and add facts of the predicates
//! that the pack declares, which the pack's rules then match.
//!
//! ```ignore
//! use capibara_plugin::{Value, add_fact, query};
//!
//! fn main() -> capibara_plugin::Result<()> {
//!     for row in query("function(F)")? {
//!         add_fact("seen", &[row[0].clone()])?;
//!     }
//!     Ok(())
//! }
//!
//! capibara_plugin::plugin!(main);
//! ```
//!
//! Build the plugin with `cargo build --release --target
//! wasm32-unknown-unknown`, with `crate-type = ["cdylib"]` in its
//! manifest, and put the `.wasm` file in the pack's `plugins` directory.

use std::fmt;

// Capibara's functions, version 1 of the interface.
#[link(wasm_import_module = "capibara")]
unsafe extern "C" {
    fn read_memory(address: i64, buffer: *mut u8, length: i32) -> i32;
    #[link_name = "query"]
    fn query_raw(text: *const u8, length: i32) -> i32;
    fn query_rows(handle: i32) -> i32;
    fn query_row(handle: i32, row: i32, buffer: *mut u8, capacity: i32) -> i32;
    fn query_free(handle: i32) -> i32;
    #[link_name = "add_fact"]
    fn add_fact_raw(name: *const u8, name_length: i32, row: *const u8, row_length: i32) -> i32;
    #[link_name = "log"]
    fn log_raw(text: *const u8, length: i32) -> i32;
    #[link_name = "scratch"]
    fn scratch_raw() -> i64;
    #[link_name = "call"]
    fn call_raw(
        function: i64,
        arguments: *const i64,
        count: i32,
        input: *const u8,
        input_length: i32,
    ) -> i32;
    fn call_result(handle: i32, result: *mut i64) -> i32;
    fn call_read(handle: i32, address: i64, buffer: *mut u8, length: i32) -> i32;
    fn error(buffer: *mut u8, capacity: i32) -> i32;
}

/// A value of a fact or of a row of a query.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Value {
    /// An integer, such as an address.
    Int(u64),
    /// Text.
    Str(String),
}

impl Value {
    /// Returns the integer, if the value is one.
    pub fn as_int(&self) -> Option<u64> {
        match self {
            Value::Int(value) => Some(*value),
            Value::Str(_) => None,
        }
    }

    /// Returns the text, if the value is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(text) => Some(text),
            Value::Int(_) => None,
        }
    }
}

impl From<u64> for Value {
    fn from(value: u64) -> Value {
        Value::Int(value)
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Value {
        Value::Str(text.to_string())
    }
}

/// An error from one of Capibara's functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// The code: -1 for an invalid argument, -2 for a query with an error,
    /// -3 for a limit, -4 for a fact that doesn't match its declaration,
    /// and -5 for a function that didn't return.
    pub code: i32,
    /// What went wrong.
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (code {})", self.message, self.code)
    }
}

/// A result of one of Capibara's functions.
pub type Result<T> = std::result::Result<T, Error>;

/// Turns a negative code into an error, with Capibara's message.
fn check(code: i32) -> Result<i32> {
    if code >= 0 {
        return Ok(code);
    }
    let mut buffer = vec![0u8; 1024];
    // SAFETY: the buffer is valid for its length.
    let length = unsafe { error(buffer.as_mut_ptr(), buffer.len() as i32) };
    buffer.truncate(length.clamp(0, 1024) as usize);
    Err(Error {
        code,
        message: String::from_utf8_lossy(&buffer).into_owned(),
    })
}

/// Reads memory of the file at `address`, up to `length` bytes or the
/// first byte that the file doesn't map.
pub fn memory(address: u64, length: usize) -> Result<Vec<u8>> {
    let mut buffer = vec![0u8; length];
    // SAFETY: the buffer is valid for its length.
    let read = check(unsafe { read_memory(address as i64, buffer.as_mut_ptr(), length as i32) })?;
    buffer.truncate(read as usize);
    Ok(buffer)
}

fn encode(values: &[Value]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in values {
        match value {
            Value::Int(number) => {
                bytes.push(0);
                bytes.extend_from_slice(&number.to_le_bytes());
            }
            Value::Str(text) => {
                bytes.push(1);
                bytes.extend_from_slice(&(text.len() as u32).to_le_bytes());
                bytes.extend_from_slice(text.as_bytes());
            }
        }
    }
    bytes
}

fn decode(mut bytes: &[u8]) -> Vec<Value> {
    let mut values = Vec::new();
    while let Some((&tag, rest)) = bytes.split_first() {
        if tag == 0 && rest.len() >= 8 {
            let (number, rest) = rest.split_at(8);
            values.push(Value::Int(u64::from_le_bytes(
                number.try_into().unwrap_or_default(),
            )));
            bytes = rest;
        } else if tag == 1 && rest.len() >= 4 {
            let (length, rest) = rest.split_at(4);
            let length = u32::from_le_bytes(length.try_into().unwrap_or_default()) as usize;
            let (text, rest) = rest.split_at(length.min(rest.len()));
            values.push(Value::Str(String::from_utf8_lossy(text).into_owned()));
            bytes = rest;
        } else {
            break;
        }
    }
    values
}

/// Runs a query in the rule language over the facts of the file, such as
/// `call_api(S, _, "VirtualAlloc")`, and returns its rows: the values of
/// its variables in the order they first appear.
pub fn query(text: &str) -> Result<Vec<Vec<Value>>> {
    // SAFETY: the text is valid for its length.
    let handle = check(unsafe { query_raw(text.as_ptr(), text.len() as i32) })?;
    // SAFETY: the handle is valid.
    let count = check(unsafe { query_rows(handle) })?;
    let mut rows = Vec::with_capacity(count as usize);
    let mut buffer = vec![0u8; 256];
    for row in 0..count {
        loop {
            // SAFETY: the buffer is valid for its length.
            let length =
                check(unsafe { query_row(handle, row, buffer.as_mut_ptr(), buffer.len() as i32) })?
                    as usize;
            if length <= buffer.len() {
                rows.push(decode(&buffer[..length]));
                break;
            }
            buffer.resize(length, 0);
        }
    }
    // SAFETY: the handle is valid.
    unsafe { query_free(handle) };
    Ok(rows)
}

/// Adds a fact of a predicate that the plugin declares in the pack's
/// manifest.
pub fn add_fact(name: &str, values: &[Value]) -> Result<()> {
    let row = encode(values);
    // SAFETY: the name and the row are valid for their lengths.
    check(unsafe {
        add_fact_raw(
            name.as_ptr(),
            name.len() as i32,
            row.as_ptr(),
            row.len() as i32,
        )
    })?;
    Ok(())
}

/// Adds a message to the report.
pub fn log(message: &str) {
    // SAFETY: the message is valid for its length.
    unsafe { log_raw(message.as_ptr(), message.len() as i32) };
}

/// Returns the address of a megabyte of free memory, where [`call`]
/// writes its input.
pub fn scratch() -> u64 {
    // SAFETY: the function takes nothing.
    unsafe { scratch_raw() as u64 }
}

/// A call of a function of the file that returned.
pub struct Call {
    handle: i32,
}

/// Runs the function of the file at `function` in Capibara's interpreter,
/// with integer arguments, after writing `input` to the scratch memory.
pub fn call(function: u64, arguments: &[u64], input: &[u8]) -> Result<Call> {
    let arguments: Vec<i64> = arguments.iter().map(|&value| value as i64).collect();
    // SAFETY: the arguments and the input are valid for their lengths.
    let handle = check(unsafe {
        call_raw(
            function as i64,
            arguments.as_ptr(),
            arguments.len() as i32,
            input.as_ptr(),
            input.len() as i32,
        )
    })?;
    Ok(Call { handle })
}

impl Call {
    /// Returns the function's result.
    pub fn result(&self) -> Result<u64> {
        let mut value = 0i64;
        // SAFETY: the value is valid for writing.
        check(unsafe { call_result(self.handle, &mut value) })?;
        Ok(value as u64)
    }

    /// Reads memory as the call left it.
    pub fn memory(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        let mut buffer = vec![0u8; length];
        // SAFETY: the buffer is valid for its length.
        let read = check(unsafe {
            call_read(
                self.handle,
                address as i64,
                buffer.as_mut_ptr(),
                length as i32,
            )
        })?;
        buffer.truncate(read as usize);
        Ok(buffer)
    }
}

/// Exports a function as the plugin's entry point. The function takes
/// nothing and returns a [`Result`]; an error ends the plugin with its
/// code, and its message goes to the report.
#[macro_export]
macro_rules! plugin {
    ($main:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn run() -> i32 {
            match $main() {
                Ok(()) => 0,
                Err(error) => {
                    $crate::log(&error.message);
                    if error.code < 0 { error.code } else { 1 }
                }
            }
        }
    };
}
