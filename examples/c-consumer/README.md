# CipherRep C11 External Consumer (NONCRYPTOGRAPHIC / MOCK / PROVISIONAL)

> **Status:** `PROVISIONAL` / `NONCRYPTOGRAPHIC` / `MOCK` only. **License:** `UNLICENSED` (not for redistribution).

Standalone C11 consumer exercising only the installed public CipherRep C ABI
header (`#include <cipherrep.h>`) and shared library installed by
[`tools/install_native.py`](../../tools/install_native.py), with zero internal
headers or deep imports.

## Build and Run (Linux with `pkg-config`)

Install the native C ABI into a local prefix, then compile and run against that
prefix using `pkg-config`:

```bash
python3 -I tools/install_native.py --prefix /tmp/cipherrep-native
PKG_CONFIG_PATH=/tmp/cipherrep-native/lib/pkgconfig \
  cc -std=c11 -Wall -Wextra -Werror examples/c-consumer/main.c \
  $(PKG_CONFIG_PATH=/tmp/cipherrep-native/lib/pkgconfig pkg-config --cflags --libs cipherrep) \
  -o /tmp/cipherrep-c-consumer
LD_LIBRARY_PATH=/tmp/cipherrep-native/lib /tmp/cipherrep-c-consumer
```

See [`examples/README.md`](../README.md) for the MOD-05 isolated verification
harness (`python3 -I tools/check_external_consumers.py --consumers c`).
