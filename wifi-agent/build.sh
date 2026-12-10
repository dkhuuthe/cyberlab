#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c MANIFEST.sha256
cargo test -j1
cargo build --release -j1
