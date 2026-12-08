# universal-flutter-ssl-pinning

Locates BoringSSL's `ssl_crypto_x509_session_verify_cert_chain` in stripped or unstripped `libflutter.so` (or directly from an `.apk`) and generates **Frida** (`.js`) and **Renef** (`.lua`) SSL pinning bypass scripts.

## Requirements

- **Python 3.9+** (zero third-party dependencies required for native ELF analysis of Android `libflutter.so` / `.apk`)
- **Frida** — `pip install frida-tools` *or* **Renef** — [renef.io](https://renef.io)
- *(Optional, only for `--backend ghidra`)* [Ghidra](https://ghidra-sre.org/) (`brew install ghidra`) + [pyghidra](https://github.com/NationalSecurityAgency/ghidra/tree/master/GhidraBridge) (`pip install pyghidra`)

## Usage

```bash
# Analyse libflutter.so (fast native ELF backend, < 1s) and generate both scripts
python3 flutter_ssl_pinning.py libflutter.so

# Or pass an .apk directly (extracts lib/arm64-v8a/libflutter.so by default)
python3 flutter_ssl_pinning.py app.apk
python3 flutter_ssl_pinning.py app.apk --abi armeabi-v7a

# Print discovered candidate and structural evidence without writing files
python3 flutter_ssl_pinning.py libflutter.so --print-only -v

# Run with Frida
frida -U -f com.example.app -l flutter_ssl_pinning.js

# Run with Renef
renef -s com.example.app -l flutter_ssl_pinning.lua
```

## Options

| Argument | Default | Description |
|---|---|---|
| `binary` | *(required)* | Path to `libflutter.so` or an `.apk` containing `libflutter.so` |
| `output` | `flutter_ssl_pinning` | Output base name (generates `<name>.js` and `<name>.lua`) |
| `--module` | `libflutter.so` | Module name in target process |
| `--backend` | `auto` | Analysis backend: `auto` (native ELF first, PyGhidra fallback), `elf`, or `ghidra` |
| `--abi` | `arm64-v8a` | ABI to extract when input is an `.apk` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) |
| `--print-only` | off | Print candidates and diagnostics without writing `.js`/`.lua` files |
| `--ghidra-install-dir` | auto | Ghidra installation directory (selects PyGhidra backend unless `--backend elf`) |
| `-v`, `--verbose` | off | Show rejected xrefs, PyGhidra/Ghidra output, and Python tracebacks |
| `--debug-report [PATH]` | off | Write environment, binary hash, candidates, rejected xrefs, and timing to JSON |
| `--keep-project` | off | Keep the temporary Ghidra project for manual inspection (`ghidra` backend) |

## Troubleshooting

For a reproducible diagnostic bundle, run:

```bash
python3 flutter_ssl_pinning.py libflutter.so \
  --verbose --debug-report debug.json > debug.log 2>&1
```

Attach `debug.log` and `debug.json` to an issue. The JSON report includes OS/Python versions, SHA-256 and size of the binary, architecture, unwind/relocation counts, verified candidates with evidence, rejected xrefs with rejection reasons, and total duration.

If using `--backend ghidra`, note that Ghidra analysis is CPU-intensive and may take **2-5 minutes** on the first run; a heartbeat is printed every 15 seconds.

## Output files

| File | Tool | Mechanism |
|---|---|---|
| `flutter_ssl_pinning.js` | Frida | `Interceptor.attach` on numeric RVA (+1 for ARM32 Thumb) + `retval.replace(ptr(1))` |
| `flutter_ssl_pinning.lua` | Renef | Architecture-aware `Memory.patch` (`MOV X0, #1 ; RET` on ARM64, `MOVS R0, #1 ; BX LR` on Thumb-2, `MOV EAX, 1 ; RET` on x86_64) |

See the [`example/`](example/) directory for sample generated output.

---

## Tested on

| Target | Status |
|---|---|
| Stripped Google Flutter `libflutter.so` (`arm64-v8a` with LLVM outlining) | ✅ Working |
| Stripped Google Flutter `libflutter.so` (`armeabi-v7a` Thumb-2) | ✅ Working |
| Shorebird-patched Flutter builds | ✅ Working |
| Direct `.apk` input | ✅ Working |
| Frida 17.x and 16.x | ✅ Working |
| Renef (latest) | ✅ Working |
| Ghidra 12.x + pyghidra (`--backend ghidra`) | ✅ Working |

---

## Quick Traffic Capture (no proxy)

Besides bypassing pinning for a proxy-based MITM, you can capture decrypted HTTP
traffic **directly in Frida** with the self-contained `flutter_http_monitor.py`.
It auto-locates BoringSSL `SSL_write`/`SSL_read` in `libflutter.so` (any Flutter
version, arm64) and generates a Frida script that prints plaintext requests and
responses — reassembled, de-chunked, gunzipped, and JSON pretty-printed.

```bash
pip install capstone pyelftools

# scan the binary and generate the monitor (or pass an .apk)
python3 flutter_http_monitor.py path/to/libflutter.so -o monitor.js

# run it against the app
frida -U -f com.target.app -l monitor.js
```

Optional, live in the Frida REPL: `addScope('api.example.com')` to watch only
specific hosts (Burp-style scope). Single file — nothing else to ship.


## Disclaimer

This tool is intended for **authorised security research and penetration testing only**.  
Do not use against apps you do not own or have explicit written permission to test.
