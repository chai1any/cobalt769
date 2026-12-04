.PHONY: build test

build:
	cargo build --target-dir target --release --locked --offline

test: build
	$(CC) -std=c99 -pedantic -Wall -Wextra -Werror -Iinclude tests/test_ffi.c -Ltarget/release -lcobalt769_ffi -Wl,-rpath,'$$ORIGIN/release' -o target/test_shared
	./target/test_shared
	$(CC) -std=c11 -pedantic -Wall -Wextra -Werror -Iinclude tests/test_ffi.c target/release/libcobalt769_ffi.a -ldl -lpthread -lm -o target/test_static
	./target/test_static
	COBALT769_FFI_LIB="$(CURDIR)/target/release/libcobalt769_ffi.so" python3 tests/test_sdk.py
