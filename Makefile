# phi-hook: Rust binary (product) + Python reference (oracle). CARGO_HOME is overridable; the default keeps cargo's
# registry in ~/.cache so sandboxed sessions (which can't write ~/.cargo) can build.
CARGO_HOME ?= $(HOME)/.cache/cargo
export CARGO_HOME
PY ?= python3

.PHONY: build release test test-rust test-py diff bench lint clean

build:
	cargo build

release:
	cargo build --release

test: test-rust test-py diff

test-rust:
	cargo test -q

test-py:
	$(PY) py/tests/test_scanner.py && $(PY) py/tests/test_hook.py && $(PY) py/tests/test_equivalence.py 1000

# Rust scanner vs Python reference on generated inputs (needs a release build)
diff: release
	$(PY) bench/diff_rust_vs_ref.py target/release/phi-hook

# fmt + clippy (warnings are errors) + no invisible chars typed literally into source
lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	$(PY) scripts/check_invisible_chars.py

bench: release
	$(PY) bench/rust_speed.py target/release/phi-hook --mb 10,50

clean:
	cargo clean
