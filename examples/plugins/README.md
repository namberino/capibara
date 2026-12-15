# Plugins

Rule packs can ship plugins: WebAssembly modules that Capibara runs on each file, in a sandbox, to add facts that rules can't compute, such as the strings that a program decrypts or the configuration of one malware family. This directory holds the SDK for writing plugins in Rust and an example.

- [sdk](sdk) is the crate `capibara-plugin`, which wraps Capibara's functions for plugins: reading the file's memory, asking queries, running the file's functions in Capibara's interpreter, and adding facts.
- [decoder](decoder) is an example plugin. It runs the calls whose arguments the data flow knows, such as a call that decrypts a string into a buffer on the stack, and adds the fact `decoded_string(Site, Text)` for readable text that a call leaves and the file doesn't contain. [decoder/pack](decoder/pack) is a pack that ships it, with rules that match its facts.

## Building the example

Plugins build for the target `wasm32-unknown-unknown`, which `rustup target add wasm32-unknown-unknown` installs.

```
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/decoder.wasm decoder/pack/plugins/
capibara pack lint decoder/pack
capibara pack test decoder/pack
capibara analyze --pack decoder/pack sample.exe
```

The rule authors' guide, [docs/rule-authors.md](../../docs/rule-authors.md), describes how to write plugins and the interface they use.
