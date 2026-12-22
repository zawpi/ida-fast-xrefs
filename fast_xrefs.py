import struct
import time
import traceback

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_kernwin
import ida_lines
import ida_nalt
import ida_segment
import ida_ua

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


BLOCK = 65536
MAX_RESULTS = 50000
_active = None


def rip_candidates(data, start, target, length):
    # Within 64 KiB the upper half of the signed displacement can
    # take at most three values, including all trailing immediate sizes.
    low = max(-0x80000000, target - (start + length - 1) - 8)
    high = min(0x7fffffff, target - start - 4)
    if low > high:
        return
    for upper in range(low >> 16, (high >> 16) + 1):
        suffix = struct.pack("<h", upper)
        pos = 2
        checked = 0
        while True:
            pos = data.find(suffix, pos, length + 3)
            if pos < 0:
                break
            off = pos - 2
            disp = struct.unpack_from("<i", data, off)[0]
            k = target - (start + off + 4 + disp)
            if k in (0, 1, 4) and off + 4 + k <= len(data):
                yield off, k
            pos += 1
            checked += 1
            if checked % 1024 == 0:
                yield None


class Scan:
    def __init__(self, target, base, original):
        self.target = target
        self.base = base
        self.original = original
        self.items = []
        self.seen = set()
        self.started = time.perf_counter()
        self.updated = self.started
        self.steps = self.scan()
        self.timer = None
        self.busy = False
        self.progress = ""

    def add(self, ea, label, name, detail):
        key = ea, label
        if key not in self.seen:
            self.seen.add(key)
            self.items.append(dict(ea=ea, rva=ea-self.base, type=label,
                                   section=name, detail=detail))

    def scan(self):
        target = self.target
        rva = target - self.base
        width = 8 if is_64bit() else 4
        patterns = []
        for value, suffix in ((target, ""), (self.original + rva, " OG")):
            if suffix and (self.original == self.base or not 0 <= value < 1 << (8 * width)):
                continue
            patterns.append((value.to_bytes(width, "little"), f"DATA (PTR{width*8}{suffix})",
                             f"Pointer -> {fmt_ea(value)}"))
        insn = ida_ua.insn_t()
        count = ida_segment.get_segm_qty()
        for i in range(count):
            seg = ida_segment.getnseg(i)
            if not seg or seg.size() <= 0:
                continue
            first, end = seg.start_ea, seg.start_ea + seg.size()
            name = ida_segment.get_segm_name(seg) or "???"
            executable = bool(seg.perm & ida_segment.SEGPERM_EXEC)
            needles = patterns.copy()
            if width == 8 and not executable and 0 <= rva <= 0xffffffff:
                needles.append((struct.pack("<I", rva), "DATA (RVA32)", f"RVA -> 0x{rva:08X}"))
            next_pos = [first] * len(needles)
            for start in range(first, end, BLOCK):
                self.progress = f"Segment {i+1}/{count} {name}  {(start-first)*100//(end-first)}%"
                yield
                length = min(BLOCK, end-start)
                # Own starts in this block only. Read ahead for 8-byte fields.
                data = ida_bytes.get_bytes(start, min(length + 7, end-start))
                if not data:
                    continue
                for j, (needle, label, detail) in enumerate(needles):
                    pos = max(0, next_pos[j] - start)
                    while True:
                        pos = data.find(needle, pos)
                        if pos < 0 or pos >= length:
                            break
                        self.add(start + pos, label, name, detail)
                        pos += len(needle)
                        next_pos[j] = start + pos
                        yield
                if not executable or end-first < 16:
                    continue
                for candidate in rip_candidates(data, start, target, length):
                    yield
                    if candidate is None:
                        continue
                    off, k = candidate
                    disp_ea = start + off
                    # Longest matching instruction wins, even across a block boundary.
                    for back in range(min(15, disp_ea-first), 0, -1):
                        ea = disp_ea - back
                        if ida_ua.decode_insn(insn, ea) == back + 4 + k and insn_hits_target(insn, target):
                            mnem = insn.get_canon_mnem() or "INSN"
                            self.add(ea, f"CODE ({mnem.upper()})", name, get_disasm_line(ea, insn))
                            break

    def close(self):
        global _active
        _active = None
        self.steps.close()
        ida_kernwin.hide_wait_box()

    def tick(self):
        if self.busy:
            return 1
        self.busy = True
        try:
            if ida_kernwin.user_cancelled() or ida_nalt.get_imagebase() != self.base:
                self.close()
                ida_kernwin.msg("[FastXrefs] Scan cancelled.\n")
                return -1
            deadline = time.perf_counter() + 0.012
            while time.perf_counter() < deadline:
                limited = len(self.items) >= MAX_RESULTS
                if limited or next(self.steps, False) is False:
                    self.close()
                    self.finish(limited)
                    return -1
            now = time.perf_counter()
            if now - self.updated >= 0.15:
                self.updated = now
                ida_kernwin.replace_wait_box(f"Scanning {fmt_ea(self.target)}...\n{self.progress} | {len(self.items)} matches")
            return 1
        except Exception:
            if _active is self:
                self.close()
            ida_kernwin.msg(traceback.format_exc())
            return -1
        finally:
            self.busy = False

    def finish(self, limited):
        self.items.sort(key=lambda x: x["ea"])
        title = f"Fast Xrefs -> {fmt_ea(self.target)} (RVA 0x{self.target-self.base:08X})"
        if limited:
            title += " [partial]"
            ida_kernwin.warning(f"Scan stopped at {MAX_RESULTS:,} matches. Results may be incomplete.")
        code = sum(x["type"].startswith("CODE") for x in self.items)
        rvas = sum(x["type"] == "DATA (RVA32)" for x in self.items)
        total = len(self.items)
        ida_kernwin.msg(f"[FastXrefs] {time.perf_counter()-self.started:.2f}s | Total: {total} "
                        f"(Code: {code}, Ptr: {total-code-rvas}, RVA32: {rvas})\n")
        if self.items:
            XrefChooser(title, self.items).Show()
        else:
            ida_kernwin.info(f"No xrefs found for {fmt_ea(self.target)}.")


class XrefChooser(ida_kernwin.Choose):
    def __init__(self, title, items):
        super().__init__(
            title,
            [
                ["Address", 18 | ida_kernwin.Choose.CHCOL_HEX],
                ["RVA", 12 | ida_kernwin.Choose.CHCOL_HEX],
                ["Type", 16 | ida_kernwin.Choose.CHCOL_PLAIN],
                ["Segment", 10 | ida_kernwin.Choose.CHCOL_PLAIN],
                ["Func size (B)", 14 | ida_kernwin.Choose.CHCOL_HEX],
                ["Instruction / Details", 45 | ida_kernwin.Choose.CHCOL_PLAIN],
            ],
            flags=ida_kernwin.Choose.CH_RESTORE,
        )
        self.items = items
        self._size_by_ea = {}
        self._size_by_func = {}

    def _function_size(self, ea):
        # Resolve only rows requested by IDA. Never retain database pointers.
        if ea not in self._size_by_ea:
            func = ida_funcs.get_func(ea)
            size = "-"
            if func is not None:
                start = func.start_ea
                if start not in self._size_by_func:
                    self._size_by_func[start] = f"0x{ida_funcs.calc_func_size(func):X}"
                size = self._size_by_func[start]
            self._size_by_ea[ea] = size
        return self._size_by_ea[ea]

    def OnGetSize(self):
        return len(self.items)

    def OnGetLine(self, n):
        x = self.items[n]
        rva_str = f"0x{x['rva']:08X}" if x["rva"] >= 0 else f"-0x{-x['rva']:08X}"
        return [fmt_ea(x["ea"]), rva_str, x["type"], x["section"],
                self._function_size(x["ea"]), x["detail"]]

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
    global _active
    if _active is not None:
        return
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

    if not 0 <= target_ea < 1 << (64 if is_64bit() else 32):
        ida_kernwin.warning("Address out of range.")
        return
    _active = Scan(target_ea, base, og_base)
    ida_kernwin.show_wait_box(f"Scanning xrefs to {fmt_ea(target_ea)}...")
    try:
        _active.timer = ida_kernwin.register_timer(1, _active.tick)
        if _active.timer is None:
            raise RuntimeError("Could not register scan timer")
    except Exception:
        _active.close()
        raise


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
        if _active is not None:
            ida_kernwin.unregister_timer(_active.timer)
            _active.close()
        if self._hooks:
            self._hooks.unhook()
            self._hooks = None
        ida_kernwin.unregister_action(ACTION_NAME)


def PLUGIN_ENTRY():
    return FastXrefsPlugin()
