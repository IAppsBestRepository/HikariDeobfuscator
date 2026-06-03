<div align="center">

# HikariDeobfuscator

**Universal static deobfuscator for ARM64 Mach-O binaries protected with Hikari/Hanabi LLVM obfuscation**

[![Go 1.22+](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-7c3aed)](LICENSE)
[![macOS](https://img.shields.io/badge/platform-macOS-lightgrey?logo=apple)](https://developer.apple.com)

</div>

---

## Overview

HikariDeobfuscator reverses the transformations applied by the Hikari and Hanabi LLVM obfuscation suites to ARM64 Mach-O binaries (iOS dylibs, frameworks, and executables). It operates entirely statically -- no process execution, no jailbreak, no runtime hooking required -- and writes a clean, patched output binary in a single pass.

The tool was built by reverse-engineering the Hikari LLVM IR passes and implementing matching recovery logic: a custom ARM64 abstract interpreter for symbolic XOR tracking, direct byte-pattern scanning for branch table extraction, and Unicorn-backed full CPU emulation for complex decryptor functions.

<!-- screenshot -->

---

## Features

- **String Decryption** -- recovers per-element XOR-encrypted string blobs using three complementary engines: static linear scan, 256-byte lookup-table abstract interpreter, and Unicorn full emulation
- **Constant Recovery** -- resolves XOR-split integer constants from `__data` / `__const` / `__bss` global pairs and inline `EOR`-chain patterns
- **Indirect Branch Resolution** -- extracts displacement keys from `EOR`+`NEG`+`ADD`+`BR` sequences, resolves 2000+ encrypted jump table entries per binary
- **Bogus Control Flow Removal** -- detects structural opaque predicates and neutralizes conditional gates to unconditional branches
- **Control Flow Flattening Detection** -- identifies dispatcher hub blocks, recovers state-variable-to-block mappings
- **Function Call Deobfuscation** -- resolves obfuscated `dlsym`, `objc_getClass`, `sel_registerName` calls back to literal symbol names
- **Anti-Debug Neutralization** -- detects `ptrace` / `sysctl` SVC-based anti-debugging and patches with NOPs
- **Anti-Hook Removal** -- identifies `AHCallBack` and `AntiRebindSymbol` sentinels and neutralizes them
- **Chained Fixup Support** -- handles modern iOS binaries with `LC_DYLD_CHAINED_FIXUPS` rebase pointers
- **Stripped Binary Support** -- function discovery via prologue scanning (STP/PACIBSP patterns) when symbols are unavailable

---

## Quick Start

```bash
git clone https://github.com/IAppsBestRepository/HikariDeobfuscator
cd HikariDeobfuscator
make build
./hikari_deobfuscator input.dylib
```

---

## Usage

```bash
# Deobfuscate and write patched binary
./hikari_deobfuscator input.dylib

# Specify output path
./hikari_deobfuscator -output patched.dylib input.dylib

# Dump decrypted strings to a text file
./hikari_deobfuscator -dump strings.txt input.dylib

# Analyze only (no binary patching)
./hikari_deobfuscator -no-patch input.dylib

# Skip Unicorn emulation (pure Go, faster)
./hikari_deobfuscator -no-unicorn input.dylib

# Run specific passes only
./hikari_deobfuscator -passes str,indir,bcf input.dylib
```

### Flags

| Flag | Description |
|---|---|
| `-output <path>` | Output file path (default: `input_deobf.ext`) |
| `-dump <path>` | Write decrypted strings to text file |
| `-no-patch` | Analyze only, do not write patched binary |
| `-no-unicorn` | Skip Unicorn emulation (pure Go mode) |
| `-passes <list>` | Comma-separated pass selection: `str`, `stub`, `const`, `indir`, `cff`, `bcf`, `fco`, `antidebug`, `antihook` |
| `-verify <path>` | Compare output against known strings file and report accuracy |

---

## Output Example

```
HikariDeobfuscator — Hikari/Hanabi universal deobfuscation tool

  Input             YTLite.dylib
  Architecture      arm64

  Passes
  ──────────────────────────────────────────────────
    ✓ Static XOR Extraction   3304 items      9.8s
    ✓ String Decryption       36124 strings   2.5s
    ✓ Constant Decryption     3 pairs         2.2s
    ✓ Indirect Branch         2012 resolved   0.1s
    ✓ Bogus Control Flow      28 gates        0.5s
    ✓ Anti-Debug Detection    56 sites        0.0s

  Decrypted Strings (3431)
  ──────────────────────────────────────────────────
    0x1150780  "YTMainAppControlsOverlayView"
    0x11507C0  "YTWatchPlaybackController"
    0x115094B  "discordRPC"
    ...

  Patches Applied   6806
  Output            YTLite_deobf.dylib
```

---

## Architecture

```
.
├── main.go              Entry point, CLI flag parsing, pass orchestration
├── types.go             Core data structures (Instruction, RegValue, Patch, CFGRecovery)
├── macho.go             Mach-O parser, section discovery, CFString extraction, chained fixup decoding
├── arm64.go             ARM64 instruction decoder, basic block analysis, branch target resolution
├── emulator.go          Abstract interpreter with 256-byte lookup table symbolic execution
├── static_xor.go        Fast linear scan for LDRB+EOR+STRB byte-transform patterns
├── decrypt.go           String decryption orchestrator, CFString/code-region discovery, plaintext assembly
├── constants.go         Constant encryption recovery, inline EOR decryption, indirect branch resolution
├── controlflow.go       CFF hub detection, BCF opaque predicate detection, state recovery
├── stub_finder.go       Decryption stub discovery (guard pattern, dispatch_once detection)
├── unicorn.go           Unicorn engine wrapper for full ARM64 emulation
├── unicorn_fullemu.go   LDAR-guarded function emulation, targeted correction pass
├── objc.go              FCO resolution, anti-debug/anti-hook detection and patching
├── patcher.go           Binary patching engine, NOP/branch encoding, output generation
├── display.go           Terminal output formatting, pass result display
├── styles.go            Lipgloss terminal styling definitions
├── Makefile             Build, clean, install, run targets
├── go.mod               Module definition and dependencies
└── LICENSE              MIT License
```

---

## How It Works

The tool runs three layered decryption engines in sequence, each feeding results into a shared plaintext map:

1. **Static XOR Extraction** scans `__text` linearly for `LDRB` / `EOR` / `STRB` byte-transform patterns, tracking source addresses and XOR keys through register assignments across basic block boundaries

2. **Table Emulator** models each register as a 256-entry byte permutation table. Loading an encrypted byte creates an identity table; each subsequent `EOR`, `AND`, `ORR`, `MVN`, `NEG`, `LSL`, `LSR` composes the table. On `STRB`, the composed table maps the encrypted byte to its plaintext value

3. **Unicorn Engine** runs full ARM64 CPU emulation for functions too complex for symbolic execution -- CFF-protected decryptors, multi-function call chains, and LDAR-guarded initialization stubs

Indirect branch resolution operates independently: it scans for the `EOR`+`NEG`+`ADD`+`BR` opcode sequence, extracts the MOVZ/MOVK XOR key and the ADRP+LDR displacement global, and computes the original branch target.

---

## Requirements

| Requirement | Notes |
|---|---|
| **Go 1.22+** | For building from source |
| **macOS (Apple Silicon)** | ARM64 host required for Unicorn emulation |
| **Unicorn Engine** | `brew install unicorn` -- optional, skip with `-no-unicorn` |

---

## License

MIT
