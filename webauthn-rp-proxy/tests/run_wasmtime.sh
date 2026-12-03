#!/bin/sh
wasmtime run ../target/wasm32-wasip2/release/webauthn-rp-proxy.wasm $@
