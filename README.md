# IDA Fast Xref Scanner (No Auto-Analysis)

An IDA Pro 9.3+ plugin for finding cross-references (xrefs) on large binaries or memory dumps **without waiting for auto-analysis**.

## Features

- **Zero Auto-Analysis Required**: Scans raw segment bytes directly via `ida_bytes` and `ida_segment`, and validates instructions using `ida_ua.decode_insn`.
- **Incremental scanning** uses 64 KiB blocks and an IDA timer so you can follow progress or cancel the scan. The plugin runs with the Python environment bundled with IDA.
- **Rebase & Original ImageBase Aware**:
  - Reads the original PE `OptionalHeader.ImageBase` from the PE header (or input file).
  - Accepts **Current EA**, **Original PE VA**, or **RVA** as input.
  - Scans for both rebased pointers (`DATA (PTR64)`) and un-relocated original ImageBase pointers (`DATA (PTR64 OG)`).
- **Scans**:
  - `CODE (...)`: RIP-relative / `rel32` instructions (`call`, `jmp`, `jcc`, `lea`, `mov`, `cmp`, `test`, etc.) in executable segments.
  - `DATA (PTR64 / PTR32)`: Direct pointer references across all segments.
  - `DATA (RVA32)`: 32-bit RVA references in non-executable segments.
- **Native IDA UI**: Results open in an interactive IDA Chooser window (double-click to jump, `Ctrl+F` to filter, column sorting).

## Installation

Copy `fast_xrefs.py` into your IDA `plugins` directory:

- Windows: `<IDA_DIR>\plugins\fast_xrefs.py`
- Linux / macOS: `~/.idapro/plugins/fast_xrefs.py`

## Usage

1. Open a binary or dump in IDA (auto-analysis can be disabled or paused).
2. Trigger the plugin using any of:
   - Hotkey: **`Ctrl+Alt+X`**
   - Context menu: **Right-click → `Fast Xref Scan...`** (in Disassembly, Hex View, Pseudocode, Names, or Functions)
   - Menu: **`Edit → Plugins → Fast Xref Scanner`**
3. Enter a target **EA**, **Original PE VA**, or **RVA** (defaults to the current cursor address).
4. Double-click any result in the **Fast Xrefs** window to jump to it.

**Func size (B)** shows the size in hexadecimal bytes of the function containing the reference, including all its chunks. A dash means IDA has no function defined at that address. Sizes are calculated on demand and cached for the lifetime of the results window. Run a new scan after changing function boundaries.

The scanner stops at 50,000 unique matches. If it reaches this limit, IDA shows a warning and marks the results as `[partial]`.
