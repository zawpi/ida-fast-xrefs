import struct
import time
from array import array

import ida_bytes
import ida_ida
import ida_idaapi
import ida_kernwin
import ida_lines
import ida_nalt
import ida_segment
import ida_ua

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False


PLUGIN_NAME = "Fast Xref Scanner"
PLUGIN_HOTKEY = "Ctrl-Alt-X"
ACTION_NAME = "fast_xrefs:scan"
ACTION_LABEL = "Fast Xref Scan..."


def is_64bit():
    return ida_ida.inf_is_64bit()


def fmt_ea(ea):
    return f"0x{ea:016X}" if is_64bit() else f"0x{ea:08X}"


def parse_pe_imagebase(data):
    if not data or len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 0x38 > len(data):
        return None
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    opt = e_lfanew + 0x18
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B and opt + 0x20 <= len(data):
        return struct.unpack_from("<Q", data, opt + 0x18)[0]
    if magic == 0x10B and opt + 0x20 <= len(data):
        return struct.unpack_from("<I", data, opt + 0x1C)[0]
    return None


def get_og_imagebase(current_base):
    hdr = ida_bytes.get_bytes(current_base, 0x1000)
    og = parse_pe_imagebase(hdr)
    if og is not None:
        return og

    try:
        path = ida_nalt.get_input_file_path()
        if path:
            with open(path, "rb") as f:
                og = parse_pe_imagebase(f.read(0x1000))
                if og is not None:
                    return og
    except Exception:
        pass
    return current_base


def get_disasm_line(ea, insn):
    try:
        line = ida_lines.generate_disasm_line(ea, ida_lines.GENDSM_FORCE_CODE)
        if line:
            clean = ida_lines.tag_remove(line).strip()
            if clean:
                return " ".join(clean.split())
    except Exception:
        pass
    return insn.get_canon_mnem() or "???"


def insn_hits_target(insn, target_ea):
    for i in range(8):
        op = insn.ops[i]
        if op.type == ida_ua.o_void:
            break
        if op.type in (ida_ua.o_near, ida_ua.o_far, ida_ua.o_mem) and op.addr == target_ea:
            return True
    return False


def find_rip_numpy(seg_bytes, seg_start, target_ea, k):
    c_val = ((target_ea & 0xFFFFFFFF) - 4 - k) & 0xFFFFFFFF
    buf = np.frombuffer(seg_bytes, dtype=np.uint8)
    n = len(buf)
    hits = []

    for s in range(4):
        count = (n - s) // 4
        if count <= 0:
            continue
        v32 = buf[s : s + count * 4].view(np.uint32)
        idx = (np.arange(count, dtype=np.uint64) * 4).astype(np.uint32)
        rhs = (c_val - ((seg_start + s) & 0xFFFFFFFF)) & 0xFFFFFFFF
        for m in np.where(((v32 + idx) & 0xFFFFFFFF) == rhs)[0]:
            hits.append(s + int(m) * 4)

    return hits


def find_rip_pure(seg_bytes, seg_start, target_ea, k):
    c_val = ((target_ea & 0xFFFFFFFF) - 4 - k) & 0xFFFFFFFF
    n = len(seg_bytes)
    mv = memoryview(seg_bytes)
    hits = []

    for s in range(4):
        end = s + ((n - s) // 4) * 4
        if end <= s:
            continue
        arr = array("I")
        arr.frombytes(mv[s:end])
        rhs = (c_val - ((seg_start + s) & 0xFFFFFFFF)) & 0xFFFFFFFF
        cur = 0
        for val in arr:
            if ((val + cur) & 0xFFFFFFFF) == rhs:
                hits.append(s + cur)
            cur += 4

    return hits


def scan_xrefs(target_ea):
    t0 = time.time()
    base = ida_nalt.get_imagebase()
    og_base = get_og_imagebase(base)
    target_rva = target_ea - base
    x64 = is_64bit()

    xrefs = []
    va_count = 0
    rva32_count = 0
    code_count = 0

    seg_qty = ida_segment.get_segm_qty()
    if seg_qty == 0:
        return [], {"elapsed": 0.0, "code": 0, "ptr": 0, "rva32": 0}

    ptr_fmt = "<Q" if x64 else "<I"
    ptr_size = 8 if x64 else 4
    needle_va = struct.pack(ptr_fmt, target_ea)

    og_va = None
    needle_og = None
    if og_base != base:
        og_va = og_base + target_rva
        if og_va >= 0:
            needle_og = struct.pack(ptr_fmt, og_va)

    needle_rva = struct.pack("<I", target_rva & 0xFFFFFFFF) if 0 <= target_rva <= 0xFFFFFFFF else None
    rip_finder = find_rip_numpy if HAS_NUMPY else find_rip_pure

    for i in range(seg_qty):
        seg = ida_segment.getnseg(i)
        if not seg or seg.size() <= 0:
            continue

        data = ida_bytes.get_bytes(seg.start_ea, seg.size())
        if not data:
            continue

        seg_name = ida_segment.get_segm_name(seg) or "???"
        is_exec = (seg.perm & ida_segment.SEGPERM_EXEC) != 0

        for needle, label, va_val in (
            (needle_va, f"DATA (PTR{ptr_size * 8})", target_ea),
            (needle_og, f"DATA (PTR{ptr_size * 8} OG)", og_va),
        ):
            if needle is None:
                continue
            pos = 0
            while True:
                pos = data.find(needle, pos)
                if pos == -1:
                    break
                ea = seg.start_ea + pos
                xrefs.append({
                    "ea": ea,
                    "rva": ea - base,
                    "type": label,
                    "section": seg_name,
                    "detail": f"Pointer -> {fmt_ea(va_val)}",
                })
                va_count += 1
                pos += ptr_size

        if x64 and needle_rva is not None and not is_exec:
            pos = 0
            while True:
                pos = data.find(needle_rva, pos)
                if pos == -1:
                    break
                ea = seg.start_ea + pos
                xrefs.append({
                    "ea": ea,
                    "rva": ea - base,
                    "type": "DATA (RVA32)",
                    "section": seg_name,
                    "detail": f"RVA -> 0x{target_rva:08X}",
                })
                rva32_count += 1
                pos += 4

        if is_exec and len(data) >= 16:
            insn = ida_ua.insn_t()
            for k in (0, 1, 4):
                for disp_off in rip_finder(data, seg.start_ea, target_ea, k):
                    if disp_off < 1 or disp_off + 4 + k > len(data):
                        continue
                    disp_ea = seg.start_ea + disp_off
                    disp = struct.unpack_from("<i", data, disp_off)[0]
                    if disp_ea + 4 + k + disp != target_ea:
                        continue

                    matches = []
                    for back in range(min(15, disp_off), 0, -1):
                        cand_ea = disp_ea - back
                        size = ida_ua.decode_insn(insn, cand_ea)
                        if size > 0 and cand_ea + size == disp_ea + 4 + k:
                            if insn_hits_target(insn, target_ea):
                                matches.append((size, cand_ea, insn.get_canon_mnem()))

                    if matches:
                        _, best_ea, mnem = max(matches, key=lambda x: x[0])
                        ida_ua.decode_insn(insn, best_ea)
                        xrefs.append({
                            "ea": best_ea,
                            "rva": best_ea - base,
                            "type": f"CODE ({(mnem or 'INSN').upper()})",
                            "section": seg_name,
                            "detail": get_disasm_line(best_ea, insn),
                        })
                        code_count += 1

    seen = set()
    unique = []
    for x in xrefs:
        key = (x["ea"], x["type"])
        if key not in seen:
            seen.add(key)
            unique.append(x)

    unique.sort(key=lambda x: x["ea"])
    return unique, {
        "elapsed": time.time() - t0,
        "code": code_count,
        "ptr": va_count,
        "rva32": rva32_count,
    }


class XrefChooser(ida_kernwin.Choose):
    def __init__(self, title, items):
        super().__init__(
            title,
            [
                ["Address", 18 | ida_kernwin.Choose.CHCOL_HEX],
                ["RVA", 12 | ida_kernwin.Choose.CHCOL_HEX],
                ["Type", 16 | ida_kernwin.Choose.CHCOL_PLAIN],
                ["Segment", 10 | ida_kernwin.Choose.CHCOL_PLAIN],
                ["Instruction / Details", 45 | ida_kernwin.Choose.CHCOL_PLAIN],
            ],
            flags=ida_kernwin.Choose.CH_RESTORE,
        )
        self.items = items

    def OnGetSize(self):
        return len(self.items)

    def OnGetLine(self, n):
        x = self.items[n]
        rva_str = f"0x{x['rva']:08X}" if x["rva"] >= 0 else f"-0x{-x['rva']:08X}"
        return [fmt_ea(x["ea"]), rva_str, x["type"], x["section"], x["detail"]]

    def OnSelectLine(self, n):
        if 0 <= n < len(self.items):
            ida_kernwin.jumpto(self.items[n]["ea"])
        return (ida_kernwin.Choose.NOTHING_CHANGED,)


def parse_target(raw, base, og_base):
    s = raw.strip()
    if not s:
        return None
    if s.lower().startswith("0x"):
        val = int(s, 16)
    else:
        try:
            val = int(s, 16)
        except ValueError:
            val = int(s, 10)

    min_ea = ida_ida.inf_get_min_ea()
    max_ea = ida_ida.inf_get_max_ea()
    if min_ea <= val < max_ea:
        return val

    if og_base != base:
        span = max_ea - base
        if og_base <= val < og_base + span:
            return base + (val - og_base)

    if base > 0x10000 and val < base:
        return base + val
    return val


def run_scan(default_ea=None):
    base = ida_nalt.get_imagebase()
    og_base = get_og_imagebase(base)
    if default_ea is None or default_ea == ida_idaapi.BADADDR:
        default_ea = ida_kernwin.get_screen_ea()

    default_str = fmt_ea(default_ea) if default_ea != ida_idaapi.BADADDR else ""
    info = f"Base = {fmt_ea(base)}"
    if og_base != base:
        info += f" | OG Base = {fmt_ea(og_base)}"

    user_in = ida_kernwin.ask_str(default_str, 0, f"Target EA, OG VA, or RVA ({info}):")
    if not user_in:
        return

    try:
        target_ea = parse_target(user_in, base, og_base)
    except ValueError:
        ida_kernwin.warning(f"Invalid address: {user_in}")
        return

    if target_ea is None:
        return

    rva = target_ea - base
    backend = "NumPy" if HAS_NUMPY else "Pure Python"
    ida_kernwin.msg(f"\n[FastXrefs] Scanning {fmt_ea(target_ea)} (RVA 0x{rva:08X}) [{backend}]...\n")
    ida_kernwin.show_wait_box(f"Scanning xrefs to {fmt_ea(target_ea)}...")

    try:
        results, stats = scan_xrefs(target_ea)
    finally:
        ida_kernwin.hide_wait_box()

    ida_kernwin.msg(
        f"[FastXrefs] {stats['elapsed']:.2f}s | Total: {len(results)} "
        f"(Code: {stats['code']}, Ptr: {stats['ptr']}, RVA32: {stats['rva32']})\n"
    )

    if not results:
        ida_kernwin.info(f"No xrefs found for {fmt_ea(target_ea)} (RVA 0x{rva:08X}).")
        return

    XrefChooser(f"Fast Xrefs -> {fmt_ea(target_ea)} (RVA 0x{rva:08X})", results).Show()


class ScanAction(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        run_scan(ida_kernwin.get_screen_ea())
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class PopupHooks(ida_kernwin.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup_handle, ctx=None):
        if ida_kernwin.get_widget_type(widget) in (
            ida_kernwin.BWN_DISASM,
            ida_kernwin.BWN_DUMP,
            ida_kernwin.BWN_PSEUDOCODE,
            ida_kernwin.BWN_NAMES,
            ida_kernwin.BWN_FUNCS,
        ):
            ida_kernwin.attach_action_to_popup(widget, popup_handle, ACTION_NAME, None)


class FastXrefsPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP
    comment = "Fast Xref Scanner without auto-analysis"
    help = "Ctrl-Alt-X"
    wanted_name = PLUGIN_NAME
    wanted_hotkey = PLUGIN_HOTKEY

    def __init__(self):
        self._hooks = None

    def init(self):
        ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                ACTION_NAME,
                ACTION_LABEL,
                ScanAction(),
                PLUGIN_HOTKEY,
                "Scan raw xrefs without auto-analysis",
                -1,
            )
        )
        self._hooks = PopupHooks()
        self._hooks.hook()
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        run_scan()

    def term(self):
        if self._hooks:
            self._hooks.unhook()
            self._hooks = None
        ida_kernwin.unregister_action(ACTION_NAME)


def PLUGIN_ENTRY():
    return FastXrefsPlugin()
