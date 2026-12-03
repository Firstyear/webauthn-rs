This tool allows external applications to consume webauthn-rs via a command line interface by
passing JSON messages.

## Testing

Integration tests can be run with:

```sh
cargo test
```

WASI targets don't (yet) support spawning processes, so you need to run the integration test as a
native binary that spawns a WASI runtime to run `webauthn-rp-proxy`:

```sh
cargo build --target wasm32-wasip2 --release
WEBAUTHN_RP_PROXY="./tests/run_wasmtime.sh" cargo test -- --no-capture
```

You should see messages like this when successful:

```
Running webauthn-rp-proxy via: "./tests/run_wasmtime.sh"
```
