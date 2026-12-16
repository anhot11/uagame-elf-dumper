#!/usr/bin/env python3
"""Independent verifier for uedump output (dump.cs + dump/).

Usage: python tools/verify_dump.py <elf-file> <outdir>
It re-parses the ELF independently (stdlib struct only) and checks every
address/offset/string/xref line in dump.cs and the generated CSV/class files.
"""
import csv
import hashlib
import json
import os
import re
import struct
import sys
from collections import Counter, defaultdict

SHT_NOBITS = 8
SHT_SYMTAB = 2
SHT_RELA = 4
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_DYNSYM = 11
SHT_ANDROID_RELA = 0x60000002

FUNC_PREFIXES = [
    "Get","Set","Is","Has","Can","Should","On","Add","Remove","Find","Create","Update","Init","Calc",
    "Apply","Execute","Handle","Tick","Begin","End","Play","Stop","Start","Open","Close","Load","Save",
    "Spawn","Destroy","Show","Hide","Enable","Disable","Register","Unregister","Bind","Unbind","Call",
    "Check","Build","Make","Parse","Serialize","Deserialize","Reset","Clear","Sort","Compare","Contains",
    "Count","Push","Pop","Draw","Render","Post","Pre","Receive","Client","Server","Multicast","K2_","BP_",
    "exec","Try","Use","Fire","Attack","Move","Rotate","Look","Jump","Sprint","Crouch","Reload","Equip",
    "Unequip","Pickup","Drop","Consume","Enter","Exit","Leave","Join","Quit","Login","Logout","Connect",
    "Disconnect","Send","Request","Response","Notify","Broadcast","Dispatch","Trigger","Activate","Deactivate",
    "Toggle","Switch","Select","Choose","Confirm","Cancel","Accept","Reject","Finish","Complete","Fail",
    "Succeed","Win","Lose","Die","Kill","Damage","Heal","Revive","Respawn","Teleport","Attach","Detach",
    "Mount","Dismount","Drive","Ride","Throw","Shoot","Aim","Zoom","Inspect","Interact","Lock","Unlock",
    "Buy","Sell","Trade","Craft","Repair","Upgrade","Claim","Reward","Give","Take","Modify","Change",
    "Will","Was","Did","Do","Process","Refresh","Rebuild","Recompute","Calculate","Compute","Evaluate",
    "Validate","Verify","Test","Search","Query","Lookup","Resolve","Map","Convert","Transform","Format",
    "Read","Write","Import","Export","Copy","Clone","Duplicate","Merge","Split","Filter","Collect","Gather",
    "Extract","Insert","Erase","Enqueue","Dequeue","Alloc","Free","Generate","Construct","Release","Cleanup",
    "Flush","Commit","Run","Shutdown","Paint","Pause","Resume","Mute","Unmute","Fade","Animate","Blend",
    "Mix","Sample","Emit","Subscribe","Unsubscribe","Publish","Invoke","Launch","Sync","Rollback","Abort",
    "Retry","Wait","Sleep","Wake","Acquire","Peek","Size","Empty","Full","Reverse","Shuffle","Swap","Fill",
    "Zero","Resize","Reserve","Shrink","Append","Prepend","Concat","Trim","Replace","Substring","StartsWith",
    "EndsWith","IndexOf","LastIndexOf","Equals","Hash","ToString","TryParse","Print","Log","Dump","Debug",
    "Trace","Assert","Measure","Benchmark","Profile","Record","Replay","Capture","Snapshot","Restore",
    "Backup","Recover","Regenerate","Reload","Reopen","Reconnect","Reinitialize","Restart","Revisit",
    "Reenter","Rejoin","Relogin","Resend","Resubmit","Reapply","Reattach","Rebind","Reregister","Recalculate",
    "Reevaluate","Revalidate","Recheck","Retest","Refind","Requery","Relookup","Remap","Reconvert",
    "Retransform","Reparse","Reformat","Reserialize","Reread","Rewrite","Resave","Reimport","Reexport",
    "Recopy","Reclone","Reduplicate","Remerge","Resplit","Resort","Refilter","Recollect","Regather",
    "Reextract","Reinsert","Reerase","Repush","Repop","Reenqueue","Redequeue","Realloc","Refree","Remake",
    "Reconstruct","Redestroy","Rerelease","Rereset","Reclear","Recleanup","Reflush","Recommit","Reexecute",
    "Rerun","Restop","Rebegin","Reend","Reinit","Reshutdown","Reclose","Reshow","Rehide","Redraw",
    "Rerender","Repaint","Repause","Reresume","Remute","Reunmute","Refade","Reanimate","Reblend","Remix",
    "Resample","Reemit","Respawn","Redetach","Reunbind","Reunregister","Reunsubscribe","Republish",
]

def fnv1a64(s: str) -> int:
    h = 1469598103934665603
    for b in s.encode("latin1"):
        h ^= b
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h

def is_ident(s: str) -> bool:
    return 4 <= len(s) <= 128 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s) is not None

def classify(s: str) -> str:
    if s.endswith("__DelegateSignature"):
        return "Delegate"
    if len(s) >= 3 and s[0] in "UAFE" and s[1].isupper():
        return "Type"
    if any(s.startswith(p) for p in FUNC_PREFIXES):
        return "Function"
    if len(s) >= 2 and s[0] == "b" and s[1].isupper():
        return "Property"
    return "Identifier"

def sign_extend(v: int, bits: int) -> int:
    m = 1 << (bits - 1)
    return (v ^ m) - m

def decode_xref(i1: int, i2: int, pc: int):
    if (i1 & 0x9F000000) == 0x90000000:
        rd = i1 & 0x1F
        if (i2 & 0xFF800000) == 0x91000000 and ((i2 >> 5) & 0x1F) == rd:
            immlo = (i1 >> 29) & 3
            immhi = (i1 >> 5) & 0x7FFFF
            imm = sign_extend((immhi << 2) | immlo, 21) << 12
            imm12 = (i2 >> 10) & 0xFFF
            if (i2 >> 22) & 3:
                imm12 <<= 12
            target = ((pc & ~0xFFF) + imm + imm12) & 0xFFFFFFFFFFFFFFFF
            return target, 1
    elif (i1 & 0x9F000000) == 0x10000000:
        immlo = (i1 >> 29) & 3
        immhi = (i1 >> 5) & 0x7FFFF
        imm = sign_extend((immhi << 2) | immlo, 21)
        return (pc + imm) & 0xFFFFFFFFFFFFFFFF, 2
    return None

def sleb128(data: bytes, p: int, end: int):
    result = 0
    shift = 0
    while True:
        if p >= end:
            raise ValueError("truncated SLEB128")
        b = data[p]
        p += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            break
    if shift < 64 and (b & 0x40):
        result |= -(1 << shift)
    return result, p

class Elf:
    def __init__(self, path):
        self.path = path
        self.data = open(path, "rb").read()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        d = self.data
        if len(d) < 64 or d[:4] != b"\x7fELF":
            raise ValueError("not ELF")
        if d[4] != 2 or d[5] != 1:
            raise ValueError("expected ELF64 little-endian")
        (self.e_type, self.e_machine, self.e_version, self.e_entry, self.e_phoff, self.e_shoff,
         self.e_flags, self.e_ehsize, self.e_phentsize, self.e_phnum, self.e_shentsize,
         self.e_shnum, self.e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", d, 16)
        self.segments = []
        for i in range(self.e_phnum):
            o = self.e_phoff + i * self.e_phentsize
            if o + 56 > len(d):
                break
            vals = struct.unpack_from("<IIQQQQQQ", d, o)
            self.segments.append(dict(index=i, type=vals[0], flags=vals[1], offset=vals[2], vaddr=vals[3],
                                      paddr=vals[4], filesz=vals[5], memsz=vals[6], align=vals[7]))
        self.sections = []
        shnum = self.e_shnum
        shstrndx = self.e_shstrndx
        if self.e_shoff and self.e_shentsize >= 64:
            if shnum == 0:
                shnum = struct.unpack_from("<Q", d, self.e_shoff + 32)[0]
            if shstrndx == 0xFFFF:
                shstrndx = struct.unpack_from("<I", d, self.e_shoff + 40)[0]
            for i in range(shnum):
                o = self.e_shoff + i * self.e_shentsize
                if o + 64 > len(d):
                    break
                vals = struct.unpack_from("<IIQQQQIIQQ", d, o)
                self.sections.append(dict(index=i, name="", type=vals[1], flags=vals[2], addr=vals[3],
                                          offset=vals[4], size=vals[5], link=vals[6], info=vals[7],
                                          addralign=vals[8], entsize=vals[9]))
            if shstrndx < len(self.sections):
                st = self.sections[shstrndx]
                for s in self.sections:
                    no = st["offset"] + struct.unpack_from("<I", d, self.e_shoff + s["index"] * self.e_shentsize)[0]
                    end = st["offset"] + st["size"]
                    self.sections[s["index"]]["name"] = self.cstr(no, end)
        self.symbols = []
        for sec in self.sections:
            if sec["type"] not in (SHT_DYNSYM, SHT_SYMTAB):
                continue
            strtab = self.sections[sec["link"]] if sec["link"] < len(self.sections) else None
            ent = sec["entsize"] or 24
            n = sec["size"] // ent if ent else 0
            for i in range(n):
                o = sec["offset"] + i * ent
                if o + 24 > len(d):
                    break
                nameoff, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", d, o)
                name = self.cstr(strtab["offset"] + nameoff, strtab["offset"] + strtab["size"]) if strtab else ""
                bind = ["LOCAL","GLOBAL","WEAK","?3","?4","?5","?6","?7","?8","?9","GNU_UNIQUE"]
                typ = ["NOTYPE","OBJECT","FUNC","SECTION","FILE","COMMON","TLS","?7","?8","?9","GNU_IFUNC"]
                b, t = info >> 4, info & 0xF
                self.symbols.append(dict(index=i, name=name, value=value, size=size, info=info, other=other,
                                         shndx=shndx, bind=bind[b] if b < len(bind) else "?",
                                         type=typ[t] if t < len(typ) else "?", defined=(shndx != 0)))
        self.dynamics = []
        for sec in self.sections:
            if sec["type"] != SHT_DYNAMIC:
                continue
            ent = sec["entsize"] or 16
            for o in range(sec["offset"], sec["offset"] + sec["size"] - 15, ent):
                tag, val = struct.unpack_from("<qQ", d, o)
                self.dynamics.append((tag, val))
        self.rela_plt = []
        self.rela_dyn = []
        self.android_rela = None
        for sec in self.sections:
            if sec["type"] == SHT_RELA:
                ent = sec["entsize"] or 24
                arr = self.rela_plt if sec["name"] == ".rela.plt" else self.rela_dyn
                for o in range(sec["offset"], sec["offset"] + sec["size"] - 23, ent):
                    off, info, addend = struct.unpack_from("<QQq", d, o)
                    arr.append((off, info, addend))
            elif sec["type"] == SHT_ANDROID_RELA:
                self.android_rela = self.decode_aps2(sec)

    def decode_aps2(self, sec):
        d = self.data
        p = sec["offset"]
        end = p + sec["size"]
        if d[p:p+4] != b"APS2":
            return dict(count=0, by_type={}, error="not APS2")
        p += 4
        try:
            num, p = sleb128(d, p, end)
            reloc_offset, p = sleb128(d, p, end)
            reloc_addend = 0
            idx = 0
            by_type = Counter()
            while idx < num:
                gsize, p = sleb128(d, p, end)
                gflags, p = sleb128(d, p, end)
                grouped_info = bool(gflags & 1)
                grouped_offset = bool(gflags & 2)
                grouped_addend = bool(gflags & 4)
                has_addend = bool(gflags & 8)
                group_delta = 0
                group_info = 0
                if grouped_offset:
                    group_delta, p = sleb128(d, p, end)
                if grouped_info:
                    group_info, p = sleb128(d, p, end)
                addend_mode = 0
                if has_addend and grouped_addend:
                    v, p = sleb128(d, p, end)
                    reloc_addend = (reloc_addend + v) & 0xFFFFFFFFFFFFFFFF
                    addend_mode = 2
                elif has_addend:
                    addend_mode = 1
                else:
                    reloc_addend = 0
                for _ in range(gsize):
                    if grouped_offset:
                        delta = group_delta
                    else:
                        delta, p = sleb128(d, p, end)
                    reloc_offset = (reloc_offset + delta) & 0xFFFFFFFFFFFFFFFF
                    if grouped_info:
                        info = group_info
                    else:
                        info, p = sleb128(d, p, end)
                    if addend_mode == 1:
                        v, p = sleb128(d, p, end)
                        reloc_addend = (reloc_addend + v) & 0xFFFFFFFFFFFFFFFF
                    by_type[info & 0xFFFFFFFF] += 1
                idx += gsize
            return dict(count=idx, by_type=dict(by_type), error=None)
        except Exception as e:
            return dict(count=0, by_type={}, error=str(e))

    def cstr(self, off, limit):
        d = self.data
        out = bytearray()
        while off < limit and off < len(d) and d[off] != 0:
            out.append(d[off])
            off += 1
        return out.decode("latin1")

    def section(self, name):
        for s in self.sections:
            if s["name"] == name:
                return s
        return None

    def va_to_off(self, va):
        for s in self.sections:
            if s["type"] == SHT_NOBITS:
                continue
            if s["addr"] <= va < s["addr"] + s["size"]:
                return s["offset"] + (va - s["addr"]), s
        return None, None

    def extract_strings(self):
        ro = self.section(".rodata")
        if not ro:
            return []
        d = self.data
        out = []
        i = 0
        size = ro["size"]
        base = ro["offset"]
        while i < size:
            c = d[base + i]
            if 0x20 <= c <= 0x7E:
                j = i
                while j < size and 0x20 <= d[base + j] <= 0x7E:
                    j += 1
                ln = j - i
                nul = j < size and d[base + j] == 0
                start_ok = i == 0 or d[base + i - 1] == 0 or d[base + i - 1] < 0x20 or d[base + i - 1] > 0x7E
                if nul and start_ok and 4 <= ln <= 512:
                    out.append((ro["addr"] + i, base + i, ln, d[base + i:base + j].decode("latin1")))
                i = j + (1 if nul else 0)
            else:
                i += 1
        return out

def main():
    if len(sys.argv) < 3:
        print("usage: verify_dump.py <elf-file> <outdir>", file=sys.stderr)
        return 2
    elf_path = sys.argv[1]
    outdir = sys.argv[2].rstrip("/\\")
    dumpdir = os.path.join(outdir, "dump")
    elf = Elf(elf_path)
    errors = []
    checks = Counter()

    def fail(msg):
        errors.append(msg)

    # --- independent strings ---
    py_strings = elf.extract_strings()
    with open(os.path.join(dumpdir, "strings", "strings.csv"), newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    checks["strings_rows"] = len(rows)
    if len(rows) != len(py_strings):
        fail(f"strings.csv count {len(rows)} != independent {len(py_strings)}")
    for i, (r, (va, off, ln, text)) in enumerate(zip(rows, py_strings)):
        if int(r["va"], 16) != va or int(r["file_off"], 16) != off or int(r["len"]) != ln or r["text"] != text:
            fail(f"strings.csv row {i} mismatch")
            break
        if int(r["fnv1a64"], 16) != fnv1a64(text):
            fail(f"strings.csv row {i} fnv mismatch")
            break
        if elf.data[off + ln] != 0:
            fail(f"strings.csv row {i} not NUL terminated")
            break
        checks["strings_verified"] += 1

    # --- names.csv ---
    with open(os.path.join(dumpdir, "ue4", "names.csv"), newline="", encoding="utf-8") as f:
        name_rows = list(csv.DictReader(f))
    checks["names_rows"] = len(name_rows)
    names_by_text = {}
    ident_counter = Counter(t for _, _, _, t in py_strings if is_ident(t))
    for i, r in enumerate(name_rows):
        name = r["name"]
        if name in names_by_text:
            fail(f"duplicate name in names.csv: {name}")
            break
        names_by_text[name] = r
        va, off, ln = int(r["va"], 16), int(r["file_off"], 16), int(r["len"])
        moff, sec = elf.va_to_off(va)
        if moff != off:
            fail(f"names.csv {name}: VA {va:#x} maps to {moff} not {off}")
            break
        if elf.data[off:off+ln].decode("latin1") != name or elf.data[off+ln] != 0:
            fail(f"names.csv {name}: bytes mismatch")
            break
        if int(r["fnv1a64"], 16) != fnv1a64(name):
            fail(f"names.csv {name}: fnv mismatch")
            break
        if int(r["occurrences"]) != ident_counter[name]:
            fail(f"names.csv {name}: occurrences {r['occurrences']} != {ident_counter[name]}")
            break
        if classify(name) != r["kind"]:
            fail(f"names.csv {name}: kind {r['kind']} != {classify(name)}")
            break
        checks["names_verified"] += 1

    # --- xrefs.csv ---
    xr_by_name = defaultdict(list)
    with open(os.path.join(dumpdir, "ue4", "xrefs.csv"), newline="", encoding="utf-8") as f:
        xrows = list(csv.DictReader(f))
    checks["xref_rows"] = len(xrows)
    for i, r in enumerate(xrows):
        name = r["name"]
        cva, coff = int(r["code_va"], 16), int(r["code_off"], 16)
        tva, toff = int(r["target_va"], 16), int(r["target_off"], 16)
        i1, i2 = int(r["insn1"], 16), int(r["insn2"], 16)
        kind = int(r["kind"])
        moff, sec = elf.va_to_off(cva)
        if moff != coff or sec is None or not (sec["flags"] & 4):
            fail(f"xrefs.csv row {i}: code VA/off not in executable section")
            break
        if struct.unpack_from("<II", elf.data, coff) != (i1, i2):
            fail(f"xrefs.csv row {i}: instruction bytes mismatch")
            break
        dec = decode_xref(i1, i2, cva)
        if dec is None or dec[0] != tva or dec[1] != kind:
            fail(f"xrefs.csv row {i}: decode mismatch")
            break
        mtoff, tsec = elf.va_to_off(tva)
        if mtoff != toff:
            fail(f"xrefs.csv row {i}: target VA/off mismatch")
            break
        if elf.data[toff:toff+len(name)].decode("latin1") != name or elf.data[toff+len(name)] != 0:
            fail(f"xrefs.csv row {i}: target string mismatch")
            break
        xr_by_name[name].append((cva, tva))
        checks["xrefs_verified"] += 1
    for name, r in names_by_text.items():
        xs = xr_by_name.get(name, [])
        if int(r["xref_count"]) != len(xs):
            fail(f"names.csv {name}: xref_count {r['xref_count']} != xrefs.csv {len(xs)}")
            break
        if xs:
            first = min(xs)
            if int(r["first_xref"], 16) != first[0] or int(r["first_xref_target"], 16) != first[1]:
                fail(f"names.csv {name}: first_xref mismatch")
                break
        else:
            if int(r["first_xref"], 16) != 0 or int(r["first_xref_target"], 16) != 0:
                fail(f"names.csv {name}: expected zero first_xref")
                break
        checks["names_xref_aggregate_verified"] += 1

    # --- sections.csv / symbols.csv ---
    with open(os.path.join(dumpdir, "elf", "sections.csv"), newline="", encoding="utf-8") as f:
        srows = list(csv.DictReader(f))
    if len(srows) != len(elf.sections):
        fail(f"sections.csv count {len(srows)} != {len(elf.sections)}")
    for r, s in zip(srows, elf.sections):
        if (int(r["index"]) != s["index"] or r["name"] != s["name"] or int(r["type"]) != s["type"] or
            int(r["addr"], 16) != s["addr"] or int(r["offset"], 16) != s["offset"] or int(r["size"], 16) != s["size"]):
            fail(f"sections.csv row {s['index']} mismatch")
            break
        checks["sections_verified"] += 1
    with open(os.path.join(dumpdir, "elf", "symbols.csv"), newline="", encoding="utf-8") as f:
        yrows = list(csv.DictReader(f))
    if len(yrows) != len(elf.symbols):
        fail(f"symbols.csv count {len(yrows)} != {len(elf.symbols)}")
    for r, s in zip(yrows, elf.symbols):
        if (int(r["index"]) != s["index"] or r["name"] != s["name"] or int(r["value"], 16) != s["value"] or
            int(r["size"]) != s["size"] or r["type"] != s["type"] or r["bind"] != s["bind"] or
            int(r["shndx"]) != s["shndx"] or int(r["defined"]) != int(s["defined"])):
            fail(f"symbols.csv row {s['index']} mismatch")
            break
        checks["symbols_verified"] += 1

    # --- relocation summary ---
    with open(os.path.join(dumpdir, "elf", "relocations_by_type.csv"), newline="", encoding="utf-8") as f:
        relrows = list(csv.DictReader(f))
    relmap = {(r["section"], int(r["type"], 16)): int(r["count"]) for r in relrows}
    if elf.android_rela and elf.android_rela["error"] is None:
        for t, c in elf.android_rela["by_type"].items():
            if relmap.get((".rela.dyn(ANDROID_RELA/APS2)", t)) != c:
                fail(f"relocations_by_type mismatch for APS2 type {t:#x}")
                break
        checks["android_rela_verified"] = elf.android_rela["count"]
    plt_by_type = Counter(info & 0xFFFFFFFF for _, info, _ in elf.rela_plt)
    for t, c in plt_by_type.items():
        if relmap.get((".rela.plt", t)) != c:
            fail(f"relocations_by_type mismatch for .rela.plt type {t:#x}")
            break

    # --- class files ---
    class_dir = os.path.join(dumpdir, "ue4", "classes")
    class_files = sorted(os.listdir(class_dir))
    expected_classes = [r for r in name_rows if r["kind"] in ("Type", "Delegate")]
    checks["class_files"] = len(class_files)
    if len(class_files) != len(expected_classes):
        fail(f"class files {len(class_files)} != expected {len(expected_classes)}")
    seen_class_va = set()
    for fn in class_files:
        txt = open(os.path.join(class_dir, fn), encoding="utf-8").read()
        m = re.search(r"^// name_va: (0x[0-9a-f]+)$", txt, re.M)
        mo = re.search(r"^// file_off: (0x[0-9a-f]+)$", txt, re.M)
        ml = re.search(r"^// length: (\d+)$", txt, re.M)
        mn = re.search(r"^// name: (.*)$", txt, re.M)
        if not (m and mo and ml and mn):
            fail(f"class file {fn}: missing header fields")
            break
        va, off, ln, name = int(m.group(1), 16), int(mo.group(1), 16), int(ml.group(1)), mn.group(1)
        moff, _ = elf.va_to_off(va)
        if moff != off or elf.data[off:off+ln].decode("latin1") != name or elf.data[off+ln] != 0:
            fail(f"class file {fn}: name bytes mismatch")
            break
        if name not in names_by_text or int(names_by_text[name]["va"], 16) != va:
            fail(f"class file {fn}: name not in names.csv")
            break
        seen_class_va.add(name)
        checks["class_files_verified"] += 1
    if len(seen_class_va) != len(expected_classes):
        fail("class files do not cover all Type/Delegate names")

    # --- dump.cs ---
    dump_cs = os.path.join(outdir, "dump.cs")
    lines = open(dump_cs, encoding="utf-8").read().splitlines()
    data_re = re.compile(r"^\s*public const ulong (\S+) = 0x([0-9a-f]+); // @kind=(\w+) (.*)$")
    tok_re = re.compile(r"@(\w+)=([^ ]*)")
    data_lines = 0
    kind_counts = Counter()
    for ln, line in enumerate(lines, 1):
        m = data_re.match(line)
        if not m:
            continue
        data_lines += 1
        ident, val, kind, rest = m.group(1), int(m.group(2), 16), m.group(3), m.group(4)
        toks = dict(tok_re.findall(rest))
        kind_counts[kind] += 1
        if kind == "Section":
            idx = int(toks["idx"])
            s = elf.sections[idx]
            if (val != s["addr"] or toks["name"] != s["name"] or int(toks["va"], 16) != s["addr"] or
                int(toks["off"], 16) != s["offset"] or int(toks["size"], 16) != s["size"] or int(toks["type"]) != s["type"]):
                fail(f"dump.cs line {ln}: Section mismatch {toks.get('name')}")
                break
        elif kind == "Symbol":
            idx = int(toks["idx"])
            s = elf.symbols[idx]
            moff = None
            if s["defined"]:
                moff, _ = elf.va_to_off(s["value"])
            exp_off = moff if moff is not None else 0
            if (val != s["value"] or toks["name"] != s["name"] or int(toks["va"], 16) != s["value"] or
                int(toks["off"], 16) != exp_off or int(toks["size"]) != s["size"] or toks["type"] != s["type"] or
                toks["bind"] != s["bind"] or int(toks["shndx"]) != s["shndx"] or int(toks["defined"]) != int(s["defined"])):
                fail(f"dump.cs line {ln}: Symbol mismatch {toks.get('name')}")
                break
        else:
            name = toks["name"]
            va, off, ln2 = int(toks["va"], 16), int(toks["off"], 16), int(toks["len"])
            moff, _ = elf.va_to_off(va)
            if val != va or moff != off or elf.data[off:off+ln2].decode("latin1") != name or elf.data[off+ln2] != 0:
                fail(f"dump.cs line {ln}: name bytes mismatch {name}")
                break
            if name not in names_by_text:
                fail(f"dump.cs line {ln}: name {name} missing from names.csv")
                break
            r = names_by_text[name]
            if r["kind"] != kind or int(r["xref_count"]) != int(toks["xrefs"]) or int(r["first_xref"], 16) != int(toks["first_xref"], 16) or int(r["first_xref_target"], 16) != int(toks["target"], 16):
                fail(f"dump.cs line {ln}: name metadata mismatch {name}")
                break
            if int(toks["xrefs"]) > 0:
                xoff, xsec = elf.va_to_off(int(toks["first_xref"], 16))
                if xoff is None or xoff + 8 > len(elf.data):
                    fail(f"dump.cs line {ln}: first_xref not mapped {name}")
                    break
                i1, i2 = struct.unpack_from("<II", elf.data, xoff)
                dec = decode_xref(i1, i2, int(toks["first_xref"], 16))
                if dec is None or dec[0] != int(toks["target"], 16):
                    fail(f"dump.cs line {ln}: first_xref decode mismatch {name}")
                    break
                toff, _ = elf.va_to_off(dec[0])
                if toff is None or elf.data[toff:toff+ln2].decode("latin1") != name:
                    fail(f"dump.cs line {ln}: first_xref target string mismatch {name}")
                    break
        checks["dump_cs_data_lines_verified"] += 1

    # --- ElfLayout constants ---
    dump_text = "\n".join(lines)
    for cname, expected in [
        ("SectionCount", len(elf.sections)), ("SegmentCount", len(elf.segments)),
        ("SymbolCount", len(elf.symbols)), ("StringCount", len(py_strings)),
        ("NameCount", len(name_rows)), ("NameXrefCount", sum(int(r["xref_count"]) for r in name_rows)),
    ]:
        m = re.search(r"public const int " + cname + r" = (\d+);", dump_text)
        if not m or int(m.group(1)) != expected:
            fail(f"ElfLayout.{cname} mismatch: {m.group(1) if m else None} != {expected}")
        else:
            checks["layout_constants_verified"] += 1

    # --- offset_audit.csv ---
    with open(os.path.join(dumpdir, "verify", "offset_audit.csv"), newline="", encoding="utf-8") as f:
        arows = list(csv.DictReader(f))
    bad_audit = [r for r in arows if r["status"] != "OK"]
    checks["offset_audit_rows"] = len(arows)
    if bad_audit:
        fail(f"offset_audit.csv has {len(bad_audit)} non-OK rows")
    if len(arows) != data_lines:
        fail(f"offset_audit.csv rows {len(arows)} != dump.cs data lines {data_lines}")

    dump_cs_hash = hashlib.sha256(open(dump_cs, "rb").read()).hexdigest()
    report = dict(
        verifier="tools/verify_dump.py",
        target=elf_path,
        target_size=len(elf.data),
        target_sha256=elf.sha256,
        dump_cs_sha256=dump_cs_hash,
        dump_cs_lines=len(lines),
        dump_cs_data_lines=data_lines,
        kind_counts=dict(kind_counts),
        checks=dict(checks),
        errors=errors,
        ok=(len(errors) == 0),
    )
    report_path = os.path.join(dumpdir, "verify", "independent_report.json")
    with open(report_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(report, f, indent=2, sort_keys=True)
        f.write("\n")

    # --- checksums (computed after the report is final, so the report hash is current) ---
    checksum_path = os.path.join(dumpdir, "verify", "checksums.sha256")
    entries = []
    for root, dirs, files in os.walk(dumpdir):
        dirs.sort()
        for fn in sorted(files):
            p = os.path.join(root, fn)
            if os.path.abspath(p) == os.path.abspath(checksum_path):
                continue
            rel = os.path.relpath(p, outdir).replace("\\", "/")
            h = hashlib.sha256(open(p, "rb").read()).hexdigest()
            entries.append((h, rel))
    entries.append((dump_cs_hash, "dump.cs"))
    entries.sort(key=lambda x: x[1])
    with open(checksum_path, "w", encoding="utf-8", newline="\n") as f:
        for entry_hash, rel in entries:
            f.write(f"{entry_hash}  {rel}\n")

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main())
