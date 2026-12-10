#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
sha256sum -c MANIFEST.sha256
source scripts/python-env.sh
(cd ml; PYTHONPATH=../access-broker "$ML_PYTHON" -m unittest discover -v)
if [[ ${1:-} == --python-only ]]; then exit 0; fi
command -v cargo >/dev/null
cargo test --workspace --all-features -j 1
cargo build --workspace --all-features --release -j 1
for a in node packet stream dpi file wifi; do cargo test --manifest-path "$a-agent/Cargo.toml" -j 1; cargo build --release --manifest-path "$a-agent/Cargo.toml" -j 1; done
