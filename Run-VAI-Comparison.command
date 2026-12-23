#!/bin/sh
# Launch a local comparison after the one-time Python and escrow setup.
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ] || [ ! -f _sandbox/Escrow.json ]; then
    echo "Finish the quick start in integrations/weilliptic/README.md first." >&2
    exit 1
fi
# Support this workspace's isolated toolchain as well as a normal Cargo install.
if [ -x _sandbox/cargo/bin/cargo ] && [ -d _sandbox/rustup ]; then
    export CARGO_HOME="$PWD/_sandbox/cargo"
    export RUSTUP_HOME="$PWD/_sandbox/rustup"
    export CARGO_TARGET_DIR="$PWD/_sandbox/target"
    export PATH="$CARGO_HOME/bin:$PATH"
fi
cargo build --locked --manifest-path integrations/weilliptic/reader/Cargo.toml
if [ "$#" -eq 0 ]; then
    set -- --port 0 --open
fi
exec .venv/bin/python -m integrations.weilliptic.compare "$@"
