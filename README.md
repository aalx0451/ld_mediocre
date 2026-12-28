# ld_mediocre

ld64 fork with focus on speed, based on `ld64-957.1` and ported to POSIX and C++20.
It does not depend on libdispatch, BlocksRuntime, libuuid, OpenSSL, or zlib — only `-pthread -ldl`.

## Flags

All ld64 flags are supported. When `-arch` is omitted, it defaults to `armv7`.

Additional options and environment variables:
- `--mediocre-stats` / `LD_MEDIOCRE_STATS=1`: print phase timings and peak RSS
- `--mediocre-threads N` / `LD_MEDIOCRE_THREADS=N`: worker pool size
- `--mediocre-no-mmap` / `LD_MEDIOCRE_NO_MMAP=1`: disable mmap output
- `LD_MEDIOCRE_LTO_LIB`: override `libLTO` path
- `LD_MEDIOCRE_LTO_CACHE`: override ThinLTO cache path

## Building

Requires a C++20 compiler, GNU Make, and LLVM headers if building with `LTO=1`.

```sh
make
```

Useful overrides:
- `CXX`, `CC`, `OPT` (default `-O3`)
- `MULTIARCH=1` to enable all architectures instead of armv7/armv7s/armv7k/armv6
- `LTO=0` to disable `libLTO` support
- `LLVM_CONFIG` to select `llvm-config`
- `SANITIZE=address,undefined OPT=-O1` for sanitizer builds
- `PREFIX`, `DESTDIR` for `make install`

Run tests with:
```sh
make test
```

Optionally pass `SDK=/path/to/iPhoneOS.sdk` and `LIBLTO=/path/to/libLTO.so` to include SDK and LTO checks.

## License

Apple Public Source License 2.0. See [LICENSE](LICENSE).
