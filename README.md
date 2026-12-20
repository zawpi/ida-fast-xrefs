# IDA Fast Xref Scanner (No Auto-Analysis)

An IDA Pro 9.3+ plugin for finding cross-references (xrefs) on large binaries or memory dumps **without waiting for auto-analysis**.

## Features

- **Zero Auto-Analysis Required**: Scans raw segment bytes directly via `ida_bytes` and `ida_segment`, and validates instructions using `ida_ua.decode_insn`.
- **No Mandatory External Dependencies**: Works out of the box with IDA's built-in Python. Automatically uses `numpy` if installed for vectorized RIP-relative scanning, with a pure-Python fallback.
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

*(Optional)* For faster RIP-relative scanning on very large binaries (100+ MB), install `numpy` in IDA's Python environment:

```bash
<IDA_PYTHON> -m pip install numpy
```

## Usage

1. Open a binary or dump in IDA (auto-analysis can be disabled or paused).
2. Trigger the plugin using any of:
   - Hotkey: **`Ctrl+Alt+X`**
   - Context menu: **Right-click → `Fast Xref Scan...`** (in Disassembly, Hex View, Pseudocode, Names, or Functions)
   - Menu: **`Edit → Plugins → Fast Xref Scanner`**
3. Enter a target **EA**, **Original PE VA**, or **RVA** (defaults to the current cursor address).
4. Double-click any result in the **Fast Xrefs** window to jump to it.
