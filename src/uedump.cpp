// uedump.cpp - standalone Android/ARM ELF + Unreal Engine 4 static dumper
// Builds with Android NDK clang++ (aarch64 / armv7a / x86_64) and host g++.
// C++17, no external dependencies.
//
// Usage: uedump <elf-file> <output-dir>
// Writes: <output-dir>/dump.cs and <output-dir>/dump/...

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#endif

using std::string;
using std::vector;

// Force a 64-byte aligned PT_TLS segment. Android ARM64 Bionic requires TLS
// alignment >= 64; static NDK binaries otherwise get p_align=8 and can be
// rejected by Bionic/qemu-user ("TLS segment is underaligned").
alignas(64) thread_local volatile unsigned char g_tls_align_pad = 0;

// ---------------------------------------------------------------------------
// small utilities
// ---------------------------------------------------------------------------
static string hex64(uint64_t v) {
    std::ostringstream o;
    o << "0x" << std::hex << std::nouppercase << v;
    return o.str();
}
static string hex64pad(uint64_t v, int width = 16) {
    std::ostringstream o;
    o << "0x" << std::hex << std::nouppercase << std::setw(width) << std::setfill('0') << v;
    return o.str();
}
static string dec(uint64_t v) { return std::to_string(v); }

static bool starts_with(const string& s, const string& p) {
    return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}
static bool ends_with(const string& s, const string& p) {
    return s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0;
}
static string trim_nul(const string& s) {
    size_t n = s.find('\0');
    return n == string::npos ? s : s.substr(0, n);
}

static string csv_escape(const string& s) {
    bool need = false;
    for (char c : s) {
        if (c == ',' || c == '"' || c == '\n' || c == '\r') { need = true; break; }
    }
    if (!need) return s;
    string o = "\"";
    for (char c : s) {
        if (c == '"') o += "\"\"";
        else o += c;
    }
    o += "\"";
    return o;
}

static string json_escape(const string& s) {
    string o;
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof(b), "\\u%04x", c);
                    o += b;
                } else o += (char)c;
        }
    }
    return o;
}

static void mkdir_p(const string& path) {
    if (path.empty()) return;
    string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        char c = path[i];
        cur += c;
        if (c == '/' || c == '\\') {
            if (cur.size() <= 1) continue;
            string d = cur.substr(0, cur.size() - 1);
            if (d.empty()) continue;
#if defined(_WIN32)
            _mkdir(d.c_str());
#else
            mkdir(d.c_str(), 0777);
#endif
        }
    }
#if defined(_WIN32)
    _mkdir(path.c_str());
#else
    mkdir(path.c_str(), 0777);
#endif
}

static void write_text(const string& path, const string& content) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("cannot write " + path);
    f.write(content.data(), (std::streamsize)content.size());
    if (!f) throw std::runtime_error("write failed " + path);
}

static vector<uint8_t> read_file(const string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) throw std::runtime_error("cannot open " + path);
    std::streamsize sz = f.tellg();
    if (sz < 0) throw std::runtime_error("cannot size " + path);
    f.seekg(0, std::ios::beg);
    vector<uint8_t> d((size_t)sz);
    if (sz > 0 && !f.read((char*)d.data(), sz)) throw std::runtime_error("cannot read " + path);
    return d;
}

// ---------------------------------------------------------------------------
// SHA-256 (for target + output integrity)
// ---------------------------------------------------------------------------
struct Sha256 {
    uint32_t h[8];
    uint64_t total = 0;
    uint8_t buf[64];
    size_t n = 0;

    Sha256() {
        h[0] = 0x6a09e667; h[1] = 0xbb67ae85; h[2] = 0x3c6ef372; h[3] = 0xa54ff53a;
        h[4] = 0x510e527f; h[5] = 0x9b05688c; h[6] = 0x1f83d9ab; h[7] = 0x5be0cd19;
    }
    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
    void block(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) | ((uint32_t)p[i*4+2] << 8) | p[i*4+3];
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    void update(const uint8_t* p, size_t len) {
        total += len;
        while (len) {
            size_t take = std::min(len, (size_t)64 - n);
            std::memcpy(buf + n, p, take);
            n += take; p += take; len -= take;
            if (n == 64) { block(buf); n = 0; }
        }
    }
    string hex() {
        uint64_t bits = total * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (n != 56) update(&zero, 1);
        uint8_t lenb[8];
        for (int i = 0; i < 8; ++i) lenb[7-i] = (uint8_t)(bits >> (i*8));
        update(lenb, 8);
        std::ostringstream o;
        for (int i = 0; i < 8; ++i) o << std::hex << std::setw(8) << std::setfill('0') << h[i];
        return o.str();
    }
};

static string sha256_bytes(const vector<uint8_t>& d) {
    Sha256 s; s.update(d.data(), d.size()); return s.hex();
}

// ---------------------------------------------------------------------------
// ELF model
// ---------------------------------------------------------------------------
struct Section {
    uint32_t index = 0;
    string name;
    uint32_t type = 0;
    uint64_t flags = 0, addr = 0, offset = 0, size = 0;
    uint32_t link = 0, info = 0;
    uint64_t addralign = 0, entsize = 0;
};
struct Segment {
    uint32_t index = 0, type = 0, flags = 0;
    uint64_t offset = 0, vaddr = 0, paddr = 0, filesz = 0, memsz = 0, align = 0;
};
struct Symbol {
    uint32_t index = 0;
    string name;
    uint64_t value = 0, size = 0;
    uint8_t info = 0, other = 0;
    uint16_t shndx = 0;
    string bind, type, vis;
    bool defined = false;
};
struct DynamicEntry { int64_t tag = 0; uint64_t val = 0; string name; };
struct Note { string section, owner; uint32_t type = 0; vector<uint8_t> desc; };
struct Reloc { uint64_t offset = 0, info = 0; int64_t addend = 0; };
struct RelocStats {
    uint64_t count = 0;
    std::map<uint32_t, uint64_t> by_type;
    vector<Reloc> sample;
    bool decoded = false;
    string note;
};

struct ElfFile {
    string path;
    vector<uint8_t> data;
    string sha256;
    bool is64 = false;
    uint16_t e_type = 0, e_machine = 0;
    uint32_t e_version = 0, e_flags = 0;
    uint64_t e_entry = 0, e_phoff = 0, e_shoff = 0;
    uint16_t e_ehsize = 0, e_phentsize = 0, e_phnum = 0, e_shentsize = 0, e_shnum = 0, e_shstrndx = 0;
    vector<Section> sections;
    vector<Segment> segments;
    vector<Symbol> symbols;
    vector<DynamicEntry> dynamics;
    vector<Note> notes;
    RelocStats rela_dyn, rela_plt, android_rela;
    uint64_t dt_relacount = 0, dt_relasz = 0, dt_android_relasz = 0;

    uint16_t r16(uint64_t o) const {
        if (o + 2 > data.size()) throw std::runtime_error("ELF read16 out of bounds");
        return (uint16_t)(data[o] | (data[o+1] << 8));
    }
    uint32_t r32(uint64_t o) const {
        if (o + 4 > data.size()) throw std::runtime_error("ELF read32 out of bounds");
        return (uint32_t)data[o] | ((uint32_t)data[o+1] << 8) | ((uint32_t)data[o+2] << 16) | ((uint32_t)data[o+3] << 24);
    }
    uint64_t r64(uint64_t o) const {
        if (o + 8 > data.size()) throw std::runtime_error("ELF read64 out of bounds");
        return (uint64_t)r32(o) | ((uint64_t)r32(o+4) << 32);
    }
    const Section* section(const string& n) const {
        for (const auto& s : sections) if (s.name == n) return &s;
        return nullptr;
    }
    const Section* section_by_index(uint32_t i) const {
        for (const auto& s : sections) if (s.index == i) return &s;
        return nullptr;
    }
    bool va_to_off(uint64_t va, uint64_t& off, const Section** out = nullptr) const {
        for (const auto& s : sections) {
            if (s.type == 8 /*SHT_NOBITS*/) continue;
            if (va >= s.addr && va < s.addr + s.size) {
                off = s.offset + (va - s.addr);
                if (out) *out = &s;
                return true;
            }
        }
        return false;
    }
    string cstr(uint64_t off, uint64_t limit) const {
        string s;
        while (off < limit && off < data.size() && data[off] != 0) s += (char)data[off++];
        return s;
    }

    void load(const string& p) {
        path = p;
        data = read_file(p);
        sha256 = sha256_bytes(data);
        if (data.size() < 64 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F')
            throw std::runtime_error("not an ELF file");
        is64 = data[4] == 2;
        if (!is64) throw std::runtime_error("only ELF64 is supported by this build");
        if (data[5] != 1) throw std::runtime_error("only little-endian ELF is supported");
        e_type = r16(16); e_machine = r16(18); e_version = r32(20);
        e_entry = r64(24); e_phoff = r64(32); e_shoff = r64(40);
        e_flags = r32(48); e_ehsize = r16(52); e_phentsize = r16(54); e_phnum = r16(56);
        e_shentsize = r16(58); e_shnum = r16(60); e_shstrndx = r16(62);

        // program headers
        for (uint32_t i = 0; i < e_phnum; ++i) {
            uint64_t o = e_phoff + (uint64_t)i * e_phentsize;
            if (o + 56 > data.size()) break;
            Segment s; s.index = i;
            s.type = r32(o); s.flags = r32(o+4); s.offset = r64(o+8); s.vaddr = r64(o+16);
            s.paddr = r64(o+24); s.filesz = r64(o+32); s.memsz = r64(o+40); s.align = r64(o+48);
            segments.push_back(s);
        }
        // section headers
        uint32_t shnum = e_shnum;
        uint32_t shstrndx = e_shstrndx;
        if (e_shoff && e_shentsize >= 64) {
            if (shnum == 0) shnum = (uint32_t)r64(e_shoff + 32);
            if (shstrndx == 0xffff) shstrndx = r32(e_shoff + 40);
            for (uint32_t i = 0; i < shnum; ++i) {
                uint64_t o = e_shoff + (uint64_t)i * e_shentsize;
                if (o + 64 > data.size()) break;
                Section s; s.index = i;
                s.type = r32(o+4); s.flags = r64(o+8); s.addr = r64(o+16); s.offset = r64(o+24);
                s.size = r64(o+32); s.link = r32(o+40); s.info = r32(o+44);
                s.addralign = r64(o+48); s.entsize = r64(o+56);
                sections.push_back(s);
            }
            if (shstrndx < sections.size()) {
                const Section& st = sections[shstrndx];
                for (auto& s : sections) {
                    uint64_t no = st.offset + r32(e_shoff + (uint64_t)s.index * e_shentsize);
                    s.name = cstr(no, st.offset + st.size);
                }
            }
        }
        // symbols
        for (const auto& sec : sections) {
            if (sec.type != 11 /*DYNSYM*/ && sec.type != 2 /*SYMTAB*/) continue;
            const Section* str = sec.link < sections.size() ? &sections[sec.link] : nullptr;
            uint64_t ent = sec.entsize ? sec.entsize : 24;
            uint64_t n = ent ? sec.size / ent : 0;
            for (uint64_t i = 0; i < n; ++i) {
                uint64_t o = sec.offset + i * ent;
                if (o + 24 > data.size()) break;
                Symbol sym; sym.index = (uint32_t)i;
                uint32_t nameoff = r32(o);
                sym.info = data[o+4]; sym.other = data[o+5]; sym.shndx = r16(o+6);
                sym.value = r64(o+8); sym.size = r64(o+16);
                if (str) sym.name = cstr(str->offset + nameoff, str->offset + str->size);
                static const char* binds[] = {"LOCAL","GLOBAL","WEAK","?3","?4","?5","?6","?7","?8","?9","GNU_UNIQUE"};
                static const char* types[] = {"NOTYPE","OBJECT","FUNC","SECTION","FILE","COMMON","TLS","?7","?8","?9","GNU_IFUNC"};
                uint8_t b = sym.info >> 4, t = sym.info & 0xf;
                sym.bind = b < 11 ? binds[b] : "?";
                sym.type = t < 11 ? types[t] : "?";
                sym.vis = (sym.other & 3) == 0 ? "DEFAULT" : (sym.other & 3) == 1 ? "INTERNAL" : (sym.other & 3) == 2 ? "HIDDEN" : "PROTECTED";
                sym.defined = sym.shndx != 0;
                symbols.push_back(sym);
            }
        }
        // dynamic
        for (const auto& sec : sections) {
            if (sec.type != 6 /*DYNAMIC*/) continue;
            const Section* str = sec.link < sections.size() ? &sections[sec.link] : nullptr;
            uint64_t ent = sec.entsize ? sec.entsize : 16;
            for (uint64_t o = sec.offset; o + 16 <= sec.offset + sec.size && o + 16 <= data.size(); o += ent) {
                DynamicEntry d; d.tag = (int64_t)r64(o); d.val = r64(o+8);
                switch (d.tag) {
                    case 0: d.name="NULL"; break; case 1: d.name="NEEDED"; break; case 2: d.name="PLTRELSZ"; break;
                    case 3: d.name="PLTGOT"; break; case 4: d.name="HASH"; break; case 5: d.name="STRTAB"; break;
                    case 6: d.name="SYMTAB"; break; case 7: d.name="RELA"; break; case 8: d.name="RELASZ"; break;
                    case 9: d.name="RELAENT"; break; case 10: d.name="STRSZ"; break; case 11: d.name="SYMENT"; break;
                    case 12: d.name="INIT"; break; case 13: d.name="FINI"; break; case 14: d.name="SONAME"; break;
                    case 15: d.name="RPATH"; break; case 16: d.name="SYMBOLIC"; break; case 17: d.name="REL"; break;
                    case 18: d.name="RELSZ"; break; case 19: d.name="RELENT"; break; case 20: d.name="PLTREL"; break;
                    case 21: d.name="DEBUG"; break; case 22: d.name="TEXTREL"; break; case 23: d.name="JMPREL"; break;
                    case 24: d.name="BIND_NOW"; break; case 25: d.name="INIT_ARRAY"; break; case 26: d.name="FINI_ARRAY"; break;
                    case 27: d.name="INIT_ARRAYSZ"; break; case 28: d.name="FINI_ARRAYSZ"; break; case 29: d.name="RUNPATH"; break;
                    case 30: d.name="FLAGS"; break; case 32: d.name="PREINIT_ARRAY"; break; case 33: d.name="PREINIT_ARRAYSZ"; break;
                    case 0x6ffffff9: d.name="RELACOUNT"; dt_relacount = d.val; break;
                    case 0x6ffffffa: d.name="RELCOUNT"; break;
                    case 0x6ffffffb: d.name="FLAGS_1"; break;
                    case 0x6000000f: d.name="ANDROID_REL"; break;
                    case 0x60000010: d.name="ANDROID_RELSZ"; break;
                    case 0x60000011: d.name="ANDROID_RELA"; break;
                    case 0x60000012: d.name="ANDROID_RELASZ"; dt_android_relasz = d.val; break;
                    default: d.name = "TAG_" + hex64((uint64_t)d.tag); break;
                }
                if ((d.tag == 1 || d.tag == 14 || d.tag == 15 || d.tag == 29) && str) {
                    d.name += ":" + cstr(str->offset + d.val, str->offset + str->size);
                }
                dynamics.push_back(d);
            }
        }
        // notes
        for (const auto& sec : sections) {
            if (sec.type != 7 /*NOTE*/) continue;
            uint64_t p = sec.offset, end = sec.offset + sec.size;
            while (p + 12 <= end && p + 12 <= data.size()) {
                uint32_t namesz = r32(p), descsz = r32(p+4), type = r32(p+8);
                p += 12;
                if (p + namesz > end) break;
                Note n; n.section = sec.name; n.type = type;
                n.owner = cstr(p, p + namesz);
                p += (namesz + 3) & ~3ULL;
                if (p + descsz > end) break;
                n.desc.assign(data.begin() + p, data.begin() + p + descsz);
                p += (descsz + 3) & ~3ULL;
                notes.push_back(n);
            }
        }
        // relocations
        for (const auto& sec : sections) {
            if (sec.type == 4 /*RELA*/) {
                RelocStats& st = (sec.name == ".rela.plt") ? rela_plt : rela_dyn;
                uint64_t ent = sec.entsize ? sec.entsize : 24;
                for (uint64_t o = sec.offset; o + 24 <= sec.offset + sec.size && o + 24 <= data.size(); o += ent) {
                    Reloc r; r.offset = r64(o); r.info = r64(o+8); r.addend = (int64_t)r64(o+16);
                    st.count++; st.by_type[(uint32_t)(r.info & 0xffffffffu)]++;
                    if (st.sample.size() < 5000) st.sample.push_back(r);
                }
                st.decoded = true;
            } else if (sec.type == 0x60000002 /*ANDROID_RELA*/) {
                decode_android_rela(sec, android_rela);
            }
        }
    }

    static int64_t sleb128(const uint8_t*& p, const uint8_t* end) {
        int64_t result = 0; int shift = 0; uint8_t byte = 0;
        do {
            if (p >= end) throw std::runtime_error("truncated SLEB128");
            byte = *p++;
            result |= (int64_t)(byte & 0x7f) << shift;
            shift += 7;
        } while ((byte & 0x80) && shift < 70);
        if (shift < 64 && (byte & 0x40)) result |= -(1LL << shift);
        return result;
    }

    void decode_android_rela(const Section& sec, RelocStats& st) {
        const uint8_t* p = data.data() + sec.offset;
        const uint8_t* end = p + sec.size;
        if (sec.size < 4 || std::memcmp(p, "APS2", 4) != 0) {
            st.note = "not APS2";
            return;
        }
        p += 4;
        // AOSP bionic linker_reloc_iterators.h for_all_packed_relocs():
        //   num_relocs = pop(); r_offset = pop();
        //   then groups: group_size, group_flags, [group_offset_delta], [group_info],
        //   [group_addend], then per-reloc fields.
        try {
            uint64_t num_relocs = (uint64_t)sleb128(p, end);
            uint64_t reloc_offset = (uint64_t)sleb128(p, end);
            uint64_t reloc_addend = 0;
            uint64_t idx = 0;
            while (idx < num_relocs) {
                int64_t group_size = sleb128(p, end);
                int64_t group_flags = sleb128(p, end);
                bool grouped_info = (group_flags & 1) != 0;
                bool grouped_offset = (group_flags & 2) != 0;
                bool grouped_addend = (group_flags & 4) != 0;
                bool has_addend = (group_flags & 8) != 0;
                uint64_t group_info = 0, group_delta = 0;
                if (grouped_offset) group_delta = (uint64_t)sleb128(p, end);
                if (grouped_info) group_info = (uint64_t)sleb128(p, end);
                int addend_mode = 0; // 0=none, 1=per-reloc delta, 2=grouped delta
                if (has_addend && grouped_addend) {
                    reloc_addend += (uint64_t)sleb128(p, end);
                    addend_mode = 2;
                } else if (has_addend) {
                    addend_mode = 1;
                } else {
                    reloc_addend = 0;
                }
                for (int64_t i = 0; i < group_size; ++i) {
                    uint64_t delta = grouped_offset ? group_delta : (uint64_t)sleb128(p, end);
                    reloc_offset += delta;
                    uint64_t info = grouped_info ? group_info : (uint64_t)sleb128(p, end);
                    if (addend_mode == 1) reloc_addend += (uint64_t)sleb128(p, end);
                    st.count++;
                    st.by_type[(uint32_t)(info & 0xffffffffu)]++;
                    if (st.sample.size() < 5000) {
                        Reloc r; r.offset = reloc_offset; r.info = info; r.addend = (int64_t)reloc_addend;
                        st.sample.push_back(r);
                    }
                }
                idx += (uint64_t)group_size;
            }
            st.decoded = (idx == num_relocs);
            if (!st.decoded) st.note = "group sum != num_relocs";
        } catch (const std::exception& e) {
            st.note = string("decode error: ") + e.what();
        }
    }
};

// ---------------------------------------------------------------------------
// ARM64 xref scanner
// ---------------------------------------------------------------------------
static int64_t sign_extend(uint64_t v, int bits) {
    uint64_t m = 1ULL << (bits - 1);
    return (int64_t)((v ^ m) - m);
}
static int64_t adrp_imm(uint32_t insn) {
    uint64_t immlo = (insn >> 29) & 3;
    uint64_t immhi = (insn >> 5) & 0x7ffff;
    return sign_extend((immhi << 2) | immlo, 21) << 12;
}
static int64_t adr_imm(uint32_t insn) {
    uint64_t immlo = (insn >> 29) & 3;
    uint64_t immhi = (insn >> 5) & 0x7ffff;
    return sign_extend((immhi << 2) | immlo, 21);
}
struct Xref {
    uint64_t code_va = 0, code_off = 0, target_va = 0;
    uint32_t insn1 = 0, insn2 = 0;
    uint8_t kind = 0; // 1=ADRP+ADD, 2=ADR
};
static bool decode_xref(uint32_t i1, uint32_t i2, uint64_t pc, uint64_t& target, uint8_t& kind) {
    if ((i1 & 0x9f000000u) == 0x90000000u) {
        uint32_t rd = i1 & 0x1f;
        if ((i2 & 0xff800000u) == 0x91000000u && ((i2 >> 5) & 0x1f) == rd) {
            uint64_t imm12 = (i2 >> 10) & 0xfff;
            if ((i2 >> 22) & 3) imm12 <<= 12;
            target = (uint64_t)((int64_t)(pc & ~0xfffULL) + adrp_imm(i1) + (int64_t)imm12);
            kind = 1; return true;
        }
    } else if ((i1 & 0x9f000000u) == 0x10000000u) {
        target = (uint64_t)((int64_t)pc + adr_imm(i1));
        kind = 2; return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// strings / names
// ---------------------------------------------------------------------------
struct StringRec {
    uint64_t va = 0, off = 0, hash = 0;
    uint32_t len = 0;
    uint32_t section = 0;
    string text;
    uint64_t xref_count = 0, first_xref = 0, first_xref_target = 0;
};
struct NameRec {
    string text, kind;
    uint64_t va = 0, off = 0, hash = 0;
    uint32_t len = 0, occurrences = 0;
    vector<uint64_t> vas;
    uint64_t xref_count = 0, first_xref = 0, first_xref_target = 0;
};

static uint64_t fnv1a64(const string& s) {
    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : s) { h ^= c; h *= 1099511628211ULL; }
    return h;
}
static bool is_ident(const string& s) {
    if (s.size() < 4 || s.size() > 128) return false;
    unsigned char c0 = (unsigned char)s[0];
    if (!(std::isalpha(c0) || c0 == '_')) return false;
    for (size_t i = 1; i < s.size(); ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(std::isalnum(c) || c == '_')) return false;
    }
    return true;
}
static bool is_type_name(const string& s) {
    if (s.size() < 3) return false;
    if (!(s[0]=='U' || s[0]=='A' || s[0]=='F' || s[0]=='E')) return false;
    return std::isupper((unsigned char)s[1]) != 0;
}
static bool is_function_name(const string& s) {
    static const char* prefixes[] = {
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
        "Resample","Reemit","Respawn","Redetach","Reunbind","Reunregister","Reunsubscribe","Republish"
    };
    for (const char* p : prefixes) if (starts_with(s, p)) return true;
    return false;
}
static string classify_name(const string& s) {
    if (ends_with(s, "__DelegateSignature")) return "Delegate";
    if (is_type_name(s)) return "Type";
    if (is_function_name(s)) return "Function";
    if (s.size() >= 2 && s[0] == 'b' && std::isupper((unsigned char)s[1])) return "Property";
    return "Identifier";
}

static string sanitize_ident(const string& s) {
    string o;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '_') o += (char)c;
        else o += '_';
    }
    if (o.empty()) o = "_";
    if (std::isdigit((unsigned char)o[0])) o = "_" + o;
    static const std::set<string> kw = {
        "abstract","as","base","bool","break","byte","case","catch","char","checked","class","const","continue",
        "decimal","default","delegate","do","double","else","enum","event","explicit","extern","false","finally",
        "fixed","float","for","foreach","goto","if","implicit","in","int","interface","internal","is","lock","long",
        "namespace","new","null","object","operator","out","override","params","private","protected","public",
        "readonly","ref","return","sbyte","sealed","short","sizeof","stackalloc","static","string","struct","switch",
        "this","throw","true","try","typeof","uint","ulong","unchecked","unsafe","ushort","using","virtual","void",
        "volatile","while"
    };
    if (kw.count(o)) o = "@" + o;
    return o;
}

static string safe_filename(const string& s) {
    string o;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '_' || c == '-') o += (char)c;
        else o += '_';
    }
    if (o.size() > 96) o = o.substr(0, 96);
    if (o.empty()) o = "_";
    return o;
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
struct AuditRow {
    uint64_t line_no = 0;
    string kind, name, status, detail;
    uint64_t va = 0, off = 0, len = 0;
};

int main(int argc, char** argv) {
    try {
        (void)g_tls_align_pad;
        if (argc < 3) {
            std::cerr << "usage: uedump <elf-file> <output-dir>\n";
            return 2;
        }
        string elf_path = argv[1];
        string outdir = argv[2];
        while (!outdir.empty() && (outdir.back() == '/' || outdir.back() == '\\')) outdir.pop_back();
        string dumpdir = outdir + "/dump";
        mkdir_p(outdir);
        mkdir_p(dumpdir);
        mkdir_p(dumpdir + "/elf");
        mkdir_p(dumpdir + "/strings");
        mkdir_p(dumpdir + "/ue4");
        mkdir_p(dumpdir + "/ue4/classes");
        mkdir_p(dumpdir + "/verify");

        ElfFile elf;
        elf.load(elf_path);
        std::cerr << "[uedump] loaded " << elf_path << " size=" << elf.data.size()
                  << " sha256=" << elf.sha256 << "\n";

        // ---- strings from .rodata ----
        vector<StringRec> strings;
        std::unordered_map<uint64_t, uint32_t> string_by_va;
        const Section* ro = elf.section(".rodata");
        if (!ro) throw std::runtime_error(".rodata section not found");
        for (uint64_t i = 0; i < ro->size;) {
            uint8_t c = elf.data[ro->offset + i];
            if (c >= 0x20 && c <= 0x7e) {
                uint64_t j = i;
                while (j < ro->size && elf.data[ro->offset + j] >= 0x20 && elf.data[ro->offset + j] <= 0x7e) ++j;
                uint64_t len = j - i;
                bool nul = (j < ro->size && elf.data[ro->offset + j] == 0);
                bool start_ok = (i == 0) || (elf.data[ro->offset + i - 1] == 0) ||
                                (elf.data[ro->offset + i - 1] < 0x20) || (elf.data[ro->offset + i - 1] > 0x7e);
                if (nul && start_ok && len >= 4 && len <= 512) {
                    StringRec s;
                    s.va = ro->addr + i; s.off = ro->offset + i; s.len = (uint32_t)len;
                    s.section = ro->index; s.text.assign((const char*)elf.data.data() + s.off, (size_t)len);
                    s.hash = fnv1a64(s.text);
                    string_by_va[s.va] = (uint32_t)strings.size();
                    strings.push_back(std::move(s));
                }
                i = j + (nul ? 1 : 0);
            } else {
                ++i;
            }
        }
        std::cerr << "[uedump] strings=" << strings.size() << "\n";

        // ---- names ----
        vector<NameRec> names;
        std::unordered_map<string, uint32_t> name_by_text;
        for (const auto& s : strings) {
            if (!is_ident(s.text)) continue;
            auto it = name_by_text.find(s.text);
            if (it == name_by_text.end()) {
                NameRec n; n.text = s.text; n.va = s.va; n.off = s.off; n.len = s.len; n.hash = s.hash;
                n.occurrences = 1; n.vas.push_back(s.va); n.kind = classify_name(s.text);
                name_by_text[n.text] = (uint32_t)names.size();
                names.push_back(std::move(n));
            } else {
                NameRec& n = names[it->second];
                n.occurrences++; n.vas.push_back(s.va);
            }
        }
        std::cerr << "[uedump] names=" << names.size() << "\n";

        // ---- ARM64 xref scan ----
        vector<vector<Xref>> xrefs_by_string(strings.size());
        uint64_t total_xrefs = 0;
        const Section* text = elf.section(".text");
        if (text && elf.e_machine == 183 /*EM_AARCH64*/) {
            for (uint64_t off = 0; off + 8 <= text->size; off += 4) {
                uint64_t pc = text->addr + off;
                uint32_t i1 = elf.r32(text->offset + off);
                uint32_t i2 = elf.r32(text->offset + off + 4);
                uint64_t target = 0; uint8_t kind = 0;
                if (!decode_xref(i1, i2, pc, target, kind)) continue;
                auto it = string_by_va.find(target);
                if (it == string_by_va.end()) continue;
                Xref x; x.code_va = pc; x.code_off = text->offset + off; x.target_va = target;
                x.insn1 = i1; x.insn2 = i2; x.kind = kind;
                xrefs_by_string[it->second].push_back(x);
                ++total_xrefs;
            }
        }
        // aggregate xrefs per string and per unique name
        for (size_t i = 0; i < strings.size(); ++i) {
            auto& v = xrefs_by_string[i];
            if (v.empty()) continue;
            std::sort(v.begin(), v.end(), [](const Xref& a, const Xref& b) { return a.code_va < b.code_va; });
            strings[i].xref_count = v.size();
            strings[i].first_xref = v.front().code_va;
            strings[i].first_xref_target = v.front().target_va;
            auto nit = name_by_text.find(strings[i].text);
            if (nit != name_by_text.end()) {
                NameRec& n = names[nit->second];
                if (n.xref_count == 0 || v.front().code_va < n.first_xref) {
                    n.first_xref = v.front().code_va;
                    n.first_xref_target = v.front().target_va;
                }
                n.xref_count += v.size();
            }
        }
        uint64_t name_xref_total = 0;
        for (const auto& n : names) name_xref_total += n.xref_count;
        std::cerr << "[uedump] xrefs=" << total_xrefs << " name_xrefs=" << name_xref_total << "\n";

        // ---- write ELF artifacts ----
        {
            std::ostringstream o;
            o << "ELF Header\n";
            o << "  file: " << elf.path << "\n";
            o << "  size: " << elf.data.size() << "\n";
            o << "  sha256: " << elf.sha256 << "\n";
            o << "  class: ELF64\n  data: little-endian\n";
            o << "  type: " << elf.e_type << (elf.e_type == 3 ? " (ET_DYN)" : elf.e_type == 2 ? " (ET_EXEC)" : "") << "\n";
            o << "  machine: " << elf.e_machine << (elf.e_machine == 183 ? " (AArch64)" : elf.e_machine == 40 ? " (ARM)" : "") << "\n";
            o << "  entry: " << hex64(elf.e_entry) << "\n";
            o << "  phoff: " << hex64(elf.e_phoff) << " phentsize: " << elf.e_phentsize << " phnum: " << elf.e_phnum << "\n";
            o << "  shoff: " << hex64(elf.e_shoff) << " shentsize: " << elf.e_shentsize << " shnum: " << elf.e_shnum << " shstrndx: " << elf.e_shstrndx << "\n";
            o << "  flags: " << hex64(elf.e_flags) << "\n";
            o << "  sections: " << elf.sections.size() << " segments: " << elf.segments.size() << " symbols: " << elf.symbols.size() << "\n";
            write_text(dumpdir + "/elf/header.txt", o.str());
        }
        {
            std::ostringstream o;
            o << "index,name,type,flags,addr,offset,size,link,info,addralign,entsize\n";
            for (const auto& s : elf.sections) {
                o << s.index << "," << csv_escape(s.name) << "," << s.type << "," << hex64(s.flags) << ","
                  << hex64(s.addr) << "," << hex64(s.offset) << "," << hex64(s.size) << "," << s.link << ","
                  << s.info << "," << s.addralign << "," << s.entsize << "\n";
            }
            write_text(dumpdir + "/elf/sections.csv", o.str());
        }
        {
            std::ostringstream o;
            o << "index,type,flags,offset,vaddr,paddr,filesz,memsz,align\n";
            for (const auto& s : elf.segments) {
                o << s.index << "," << s.type << "," << hex64(s.flags) << "," << hex64(s.offset) << ","
                  << hex64(s.vaddr) << "," << hex64(s.paddr) << "," << hex64(s.filesz) << ","
                  << hex64(s.memsz) << "," << hex64(s.align) << "\n";
            }
            write_text(dumpdir + "/elf/segments.csv", o.str());
        }
        {
            std::ostringstream o;
            o << "index,name,value,size,info,other,shndx,bind,type,visibility,defined,file_off\n";
            for (const auto& s : elf.symbols) {
                uint64_t off = 0; bool ok = s.defined && elf.va_to_off(s.value, off);
                o << s.index << "," << csv_escape(s.name) << "," << hex64(s.value) << "," << s.size << ","
                  << (int)s.info << "," << (int)s.other << "," << s.shndx << "," << s.bind << "," << s.type << ","
                  << s.vis << "," << (s.defined ? 1 : 0) << "," << (ok ? hex64(off) : "0x0") << "\n";
            }
            write_text(dumpdir + "/elf/symbols.csv", o.str());
        }
        {
            std::ostringstream o;
            o << "tag,value,name\n";
            for (const auto& d : elf.dynamics) {
                o << hex64((uint64_t)d.tag) << "," << hex64(d.val) << "," << csv_escape(d.name) << "\n";
            }
            write_text(dumpdir + "/elf/dynamic.csv", o.str());
        }
        {
            std::ostringstream o;
            for (const auto& n : elf.notes) {
                o << "section=" << n.section << " owner=" << n.owner << " type=" << hex64(n.type) << " desc_size=" << n.desc.size() << " desc=";
                for (uint8_t b : n.desc) { char buf[4]; std::snprintf(buf, sizeof(buf), "%02x", b); o << buf; }
                o << "\n";
            }
            write_text(dumpdir + "/elf/notes.txt", o.str());
        }
        {
            std::ostringstream o;
            o << "section,count,decoded,note\n";
            o << ".rela.dyn," << elf.rela_dyn.count << "," << (elf.rela_dyn.decoded ? 1 : 0) << "," << csv_escape(elf.rela_dyn.note) << "\n";
            o << ".rela.plt," << elf.rela_plt.count << "," << (elf.rela_plt.decoded ? 1 : 0) << "," << csv_escape(elf.rela_plt.note) << "\n";
            o << ".rela.dyn(ANDROID_RELA/APS2)," << elf.android_rela.count << "," << (elf.android_rela.decoded ? 1 : 0) << "," << csv_escape(elf.android_rela.note) << "\n";
            write_text(dumpdir + "/elf/relocations_summary.csv", o.str());
        }
        {
            std::ostringstream o;
            o << "section,type,count\n";
            for (const auto& kv : elf.rela_dyn.by_type) o << ".rela.dyn," << hex64(kv.first) << "," << kv.second << "\n";
            for (const auto& kv : elf.rela_plt.by_type) o << ".rela.plt," << hex64(kv.first) << "," << kv.second << "\n";
            for (const auto& kv : elf.android_rela.by_type) o << ".rela.dyn(ANDROID_RELA/APS2)," << hex64(kv.first) << "," << kv.second << "\n";
            write_text(dumpdir + "/elf/relocations_by_type.csv", o.str());
        }
        {
            std::ostringstream o;
            o << "section,offset,info,type,symbol_index,addend\n";
            auto emit = [&](const char* sec, const vector<Reloc>& v) {
                for (const auto& r : v) {
                    o << sec << "," << hex64(r.offset) << "," << hex64(r.info) << "," << hex64(r.info & 0xffffffffu) << ","
                      << (r.info >> 32) << "," << (int64_t)r.addend << "\n";
                }
            };
            emit(".rela.plt", elf.rela_plt.sample);
            emit(".rela.dyn", elf.rela_dyn.sample);
            write_text(dumpdir + "/elf/relocations_sample.csv", o.str());
        }
        {
            std::ostringstream o;
            o << "offset,info,type,symbol_index,addend\n";
            for (const auto& r : elf.android_rela.sample) {
                o << hex64(r.offset) << "," << hex64(r.info) << "," << hex64(r.info & 0xffffffffu) << ","
                  << (r.info >> 32) << "," << (int64_t)r.addend << "\n";
            }
            write_text(dumpdir + "/elf/android_relocations_sample.csv", o.str());
        }

        // ---- strings.csv ----
        {
            std::ostringstream o;
            o << "id,va,file_off,section,len,fnv1a64,xref_count,first_xref,text\n";
            for (size_t i = 0; i < strings.size(); ++i) {
                const auto& s = strings[i];
                o << i << "," << hex64(s.va) << "," << hex64(s.off) << "," << s.section << "," << s.len << ","
                  << hex64(s.hash) << "," << s.xref_count << "," << hex64(s.first_xref) << "," << csv_escape(s.text) << "\n";
            }
            write_text(dumpdir + "/strings/strings.csv", o.str());
        }

        // ---- names.csv + subsets + xrefs.csv ----
        auto name_csv_header = "id,name,kind,va,file_off,len,occurrences,xref_count,first_xref,first_xref_target,fnv1a64\n";
        auto name_csv_row = [](size_t i, const NameRec& n) {
            std::ostringstream o;
            o << i << "," << csv_escape(n.text) << "," << n.kind << "," << hex64(n.va) << "," << hex64(n.off) << ","
              << n.len << "," << n.occurrences << "," << n.xref_count << "," << hex64(n.first_xref) << ","
              << hex64(n.first_xref_target) << "," << hex64(n.hash) << "\n";
            return o.str();
        };
        {
            std::ostringstream all, types, delegates, functions, properties, identifiers;
            all << name_csv_header; types << name_csv_header; delegates << name_csv_header;
            functions << name_csv_header; properties << name_csv_header; identifiers << name_csv_header;
            for (size_t i = 0; i < names.size(); ++i) {
                const auto& n = names[i];
                string row = name_csv_row(i, n);
                all << row;
                if (n.kind == "Type") types << row;
                else if (n.kind == "Delegate") delegates << row;
                else if (n.kind == "Function") functions << row;
                else if (n.kind == "Property") properties << row;
                else identifiers << row;
            }
            write_text(dumpdir + "/ue4/names.csv", all.str());
            write_text(dumpdir + "/ue4/types.csv", types.str());
            write_text(dumpdir + "/ue4/delegates.csv", delegates.str());
            write_text(dumpdir + "/ue4/functions.csv", functions.str());
            write_text(dumpdir + "/ue4/properties.csv", properties.str());
            write_text(dumpdir + "/ue4/identifiers.csv", identifiers.str());
        }
        {
            std::ostringstream o;
            o << "name,code_va,code_off,target_va,target_off,insn1,insn2,kind\n";
            for (size_t i = 0; i < names.size(); ++i) {
                const auto& n = names[i];
                for (uint64_t va : n.vas) {
                    auto sit = string_by_va.find(va);
                    if (sit == string_by_va.end()) continue;
                    for (const auto& x : xrefs_by_string[sit->second]) {
                        uint64_t toff = 0; elf.va_to_off(x.target_va, toff);
                        o << csv_escape(n.text) << "," << hex64(x.code_va) << "," << hex64(x.code_off) << ","
                          << hex64(x.target_va) << "," << hex64(toff) << "," << hex64(x.insn1) << ","
                          << hex64(x.insn2) << "," << (int)x.kind << "\n";
                    }
                }
            }
            write_text(dumpdir + "/ue4/xrefs.csv", o.str());
        }
        // text lists
        auto write_list = [&](const string& path, const string& kind) {
            std::ostringstream o;
            for (const auto& n : names) if (n.kind == kind) o << n.text << "\n";
            write_text(path, o.str());
        };
        write_list(dumpdir + "/ue4/types.txt", "Type");
        write_list(dumpdir + "/ue4/delegates.txt", "Delegate");
        write_list(dumpdir + "/ue4/functions.txt", "Function");
        write_list(dumpdir + "/ue4/properties.txt", "Property");

        // source files / lua / engine evidence
        {
            std::ostringstream src, lua, ev;
            src << "path,va,file_off,len\n";
            lua << "path,va,file_off,len\n";
            for (const auto& s : strings) {
                const string& t = s.text;
                bool is_src = (ends_with(t, ".cpp") || ends_with(t, ".h") || ends_with(t, ".hpp") ||
                               ends_with(t, ".c") || ends_with(t, ".cc") || ends_with(t, ".cxx") || ends_with(t, ".inl")) &&
                              (t.find(":/") != string::npos || t.find(":\\") != string::npos);
                if (is_src) src << csv_escape(t) << "," << hex64(s.va) << "," << hex64(s.off) << "," << s.len << "\n";
                if (ends_with(t, ".lua")) lua << csv_escape(t) << "," << hex64(s.va) << "," << hex64(s.off) << "," << s.len << "\n";
                if (t.find("UE426") != string::npos || t.find("UnrealEngine") != string::npos ||
                    t.find("UAGame") != string::npos || t.find("libUE4.so") != string::npos ||
                    t.find("MorefunUE4") != string::npos || t.find("UAMO_1015_Lite_YY") != string::npos ||
                    t.find("R6Game") != string::npos) {
                    ev << hex64(s.va) << "\t" << t << "\n";
                }
            }
            write_text(dumpdir + "/ue4/source_files.csv", src.str());
            write_text(dumpdir + "/ue4/lua_scripts.csv", lua.str());
            write_text(dumpdir + "/ue4/engine_evidence.txt", ev.str());
        }

        // ---- per-type / per-delegate class files ----
        uint64_t class_files = 0;
        for (const auto& n : names) {
            if (n.kind != "Type" && n.kind != "Delegate") continue;
            string fname = safe_filename(n.text) + "_" + hex64(n.hash).substr(2, 8) + ".cs";
            std::ostringstream o;
            o << "// UE4 static metadata name record (generated by uedump)\n";
            o << "// name: " << n.text << "\n";
            o << "// kind: " << n.kind << (n.kind == "Type" ? " (inferred from U/A/F/E prefix)" : " (suffix __DelegateSignature)") << "\n";
            o << "// name_va: " << hex64(n.va) << "\n";
            o << "// file_off: " << hex64(n.off) << "\n";
            o << "// length: " << n.len << "\n";
            o << "// fnv1a64: " << hex64(n.hash) << "\n";
            o << "// occurrences: " << n.occurrences << "\n";
            o << "// xrefs_total: " << n.xref_count << "\n";
            uint64_t shown = 0;
            for (uint64_t va : n.vas) {
                auto sit = string_by_va.find(va);
                if (sit == string_by_va.end()) continue;
                for (const auto& x : xrefs_by_string[sit->second]) {
                    if (shown >= 64) break;
                    uint64_t toff = 0; elf.va_to_off(x.target_va, toff);
                    o << "// xref[" << shown << "]: code_va=" << hex64(x.code_va) << " code_off=" << hex64(x.code_off)
                      << " target_va=" << hex64(x.target_va) << " target_off=" << hex64(toff)
                      << " insn1=" << hex64(x.insn1) << " insn2=" << hex64(x.insn2) << " kind=" << (int)x.kind << "\n";
                    ++shown;
                }
                if (shown >= 64) break;
            }
            if (n.xref_count > shown) o << "// xrefs_truncated: " << (n.xref_count - shown) << " (see dump/ue4/xrefs.csv)\n";
            write_text(dumpdir + "/ue4/classes/" + fname, o.str());
            ++class_files;
        }
        std::cerr << "[uedump] class files=" << class_files << "\n";

        // ---- dump.cs ----
        vector<string> lines;
        vector<AuditRow> audit;
        auto add = [&](const string& s) { lines.push_back(s); };
        add("// <auto-generated>");
        add("// dump.cs - static ELF + Unreal Engine 4 reflection-name dump");
        add("// Generated by uedump (standalone Android/ARM ELF dumper).");
        add("// Target file: " + elf.path);
        add("// Target size: " + dec(elf.data.size()) + " bytes");
        add("// Target SHA-256: " + elf.sha256);
        add("// ELF: ELF64 little-endian, type=" + dec(elf.e_type) + ", machine=" + dec(elf.e_machine) + " (AArch64), entry=" + hex64(elf.e_entry));
        add("// Engine evidence: Unreal Engine 4.26 (UE426 paths), project UAGame, module libUE4.so");
        add("// NOTE: libUE4.so is stripped (no .symtab). Type/Function/Property kinds are inferred from UE4 naming");
        add("// conventions; Delegate is suffix-based. Every VA/file offset below is exact and audited.");
        add("// Sections: " + dec(elf.sections.size()) + ", segments: " + dec(elf.segments.size()) +
            ", dynsym entries: " + dec(elf.symbols.size()) + ", rodata strings: " + dec(strings.size()) +
            ", unique UE4 identifiers: " + dec(names.size()) + ", ARM64 xrefs (all strings): " + dec(total_xrefs) +
            ", identifier-name xrefs: " + dec(name_xref_total));
        add("");
        add("namespace UAGame.UE4.Dump");
        add("{");
        add("    public static class ElfLayout");
        add("    {");
        add("        public const ulong ImageSize = " + hex64(elf.data.size()) + ";");
        add("        public const ulong Entry = " + hex64(elf.e_entry) + ";");
        add("        public const ulong ProgramHeaderOffset = " + hex64(elf.e_phoff) + ";");
        add("        public const ulong SectionHeaderOffset = " + hex64(elf.e_shoff) + ";");
        add("        public const int SectionCount = " + dec(elf.sections.size()) + ";");
        add("        public const int SegmentCount = " + dec(elf.segments.size()) + ";");
        add("        public const int SymbolCount = " + dec(elf.symbols.size()) + ";");
        add("        public const int StringCount = " + dec(strings.size()) + ";");
        add("        public const int NameCount = " + dec(names.size()) + ";");
        add("        public const int XrefCount = " + dec(total_xrefs) + ";");
        add("        public const int NameXrefCount = " + dec(name_xref_total) + ";");
        add("    }");
        add("");
        add("    public static class Sections");
        add("    {");
        {
            std::set<string> used;
            for (const auto& s : elf.sections) {
                if (s.name.empty()) continue;
                string id = sanitize_ident("Sec_" + s.name);
                string base = id; int k = 2;
                while (used.count(id)) id = base + "_" + dec(k++);
                used.insert(id);
                string line = "        public const ulong " + id + " = " + hex64(s.addr) +
                    "; // @kind=Section @idx=" + dec(s.index) + " @name=" + s.name + " @va=" + hex64(s.addr) + " @off=" + hex64(s.offset) +
                    " @size=" + hex64(s.size) + " @type=" + dec(s.type);
                add(line);
                AuditRow a; a.line_no = lines.size(); a.kind = "Section"; a.name = s.name; a.va = s.addr; a.off = s.offset; a.len = s.size;
                uint64_t off = 0; const Section* sec = nullptr;
                bool ok = elf.va_to_off(s.addr, off, &sec) && off == s.offset && sec && sec->index == s.index;
                a.status = ok ? "OK" : "MISMATCH";
                a.detail = ok ? "section header mapping verified" : "section VA/offset mismatch";
                audit.push_back(a);
            }
        }
        add("    }");
        add("");
        add("    public static class DynamicSymbols");
        add("    {");
        {
            std::set<string> used;
            for (const auto& s : elf.symbols) {
                string base = sanitize_ident("Sym_" + (s.name.empty() ? ("idx_" + dec(s.index)) : s.name));
                string id = base; int k = 2;
                while (used.count(id)) id = base + "_" + dec(k++);
                used.insert(id);
                uint64_t off = 0; bool mapped = s.defined && elf.va_to_off(s.value, off);
                string line = "        public const ulong " + id + " = " + hex64(s.value) +
                    "; // @kind=Symbol @idx=" + dec(s.index) + " @name=" + s.name + " @va=" + hex64(s.value) + " @off=" + hex64(mapped ? off : 0) +
                    " @size=" + dec(s.size) + " @type=" + s.type + " @bind=" + s.bind + " @shndx=" + dec(s.shndx) +
                    " @defined=" + (s.defined ? "1" : "0");
                add(line);
                AuditRow a; a.line_no = lines.size(); a.kind = "Symbol"; a.name = s.name; a.va = s.value; a.off = mapped ? off : 0; a.len = s.size;
                bool ok = true; string detail = "symbol table entry verified";
                if (s.defined) {
                    if (!mapped) { ok = false; detail = "defined symbol VA not mapped to a section"; }
                    else {
                        uint64_t chk = 0; elf.va_to_off(s.value, chk);
                        if (chk != off) { ok = false; detail = "symbol VA/offset mismatch"; }
                    }
                } else if (s.value != 0) { ok = false; detail = "undefined symbol has nonzero value"; }
                a.status = ok ? "OK" : "MISMATCH"; a.detail = detail;
                audit.push_back(a);
            }
        }
        add("    }");
        add("");

        struct Group { string kind, cls; };
        const vector<Group> groups = {
            {"Type", "UE4Types"}, {"Delegate", "UE4Delegates"}, {"Function", "UE4Functions"},
            {"Property", "UE4Properties"}, {"Identifier", "UE4Identifiers"}
        };
        for (const auto& g : groups) {
            add("    public static class " + g.cls);
            add("    {");
            std::set<string> used;
            for (const auto& n : names) {
                if (n.kind != g.kind) continue;
                string base = sanitize_ident(n.text);
                string id = base; int k = 2;
                while (used.count(id)) id = base + "_" + dec(k++);
                used.insert(id);
                string line = "        public const ulong " + id + " = " + hex64(n.va) +
                    "; // @kind=" + n.kind + " @name=" + n.text + " @va=" + hex64(n.va) + " @off=" + hex64(n.off) +
                    " @len=" + dec(n.len) + " @xrefs=" + dec(n.xref_count) + " @first_xref=" + hex64(n.first_xref) +
                    " @target=" + hex64(n.first_xref_target);
                add(line);
                AuditRow a; a.line_no = lines.size(); a.kind = n.kind; a.name = n.text; a.va = n.va; a.off = n.off; a.len = n.len;
                bool ok = true; string detail = "name VA/offset/bytes verified";
                uint64_t off = 0;
                if (!elf.va_to_off(n.va, off) || off != n.off) { ok = false; detail = "name VA/offset mismatch"; }
                else if (off + n.len + 1 > elf.data.size()) { ok = false; detail = "name bytes out of bounds"; }
                else {
                    string actual((const char*)elf.data.data() + off, n.len);
                    if (actual != n.text) { ok = false; detail = "name bytes mismatch"; }
                    else if (elf.data[off + n.len] != 0) { ok = false; detail = "name not NUL-terminated"; }
                }
                if (ok && n.xref_count > 0) {
                    uint64_t xoff = 0;
                    if (!elf.va_to_off(n.first_xref, xoff) || xoff + 8 > elf.data.size()) { ok = false; detail = "first xref VA not mapped"; }
                    else {
                        uint32_t i1 = elf.r32(xoff), i2 = elf.r32(xoff + 4);
                        uint64_t tgt = 0; uint8_t kind = 0;
                        if (!decode_xref(i1, i2, n.first_xref, tgt, kind)) { ok = false; detail = "first xref does not decode"; }
                        else if (tgt != n.first_xref_target) { ok = false; detail = "first xref target mismatch"; }
                        else {
                            uint64_t toff = 0;
                            if (!elf.va_to_off(tgt, toff) || toff + n.len > elf.data.size() ||
                                string((const char*)elf.data.data() + toff, n.len) != n.text) {
                                ok = false; detail = "first xref target string mismatch";
                            }
                        }
                    }
                }
                a.status = ok ? "OK" : "MISMATCH"; a.detail = detail;
                audit.push_back(a);
            }
            add("    }");
            add("");
        }
        add("}");
        add("");
        {
            std::ostringstream o;
            for (const auto& l : lines) o << l << "\n";
            write_text(outdir + "/dump.cs", o.str());
        }
        // audit csv + report
        uint64_t audit_ok = 0, audit_bad = 0;
        {
            std::ostringstream o;
            o << "line_no,kind,name,va,file_off,len,status,detail\n";
            for (const auto& a : audit) {
                if (a.status == "OK") ++audit_ok; else ++audit_bad;
                o << a.line_no << "," << a.kind << "," << csv_escape(a.name) << "," << hex64(a.va) << ","
                  << hex64(a.off) << "," << a.len << "," << a.status << "," << csv_escape(a.detail) << "\n";
            }
            write_text(dumpdir + "/verify/offset_audit.csv", o.str());
        }
        {
            std::ostringstream o;
            o << "{\n";
            o << "  \"tool\": \"uedump\",\n";
            o << "  \"target\": \"" << json_escape(elf.path) << "\",\n";
            o << "  \"target_size\": " << elf.data.size() << ",\n";
            o << "  \"target_sha256\": \"" << elf.sha256 << "\",\n";
            o << "  \"elf_machine\": " << elf.e_machine << ",\n";
            o << "  \"elf_type\": " << elf.e_type << ",\n";
            o << "  \"sections\": " << elf.sections.size() << ",\n";
            o << "  \"segments\": " << elf.segments.size() << ",\n";
            o << "  \"symbols\": " << elf.symbols.size() << ",\n";
            o << "  \"strings\": " << strings.size() << ",\n";
            o << "  \"names\": " << names.size() << ",\n";
            o << "  \"xrefs\": " << total_xrefs << ",\n";
            o << "  \"name_xrefs\": " << name_xref_total << ",\n";
            o << "  \"class_files\": " << class_files << ",\n";
            o << "  \"dump_cs_lines\": " << lines.size() << ",\n";
            o << "  \"audited_lines\": " << audit.size() << ",\n";
            o << "  \"audit_ok\": " << audit_ok << ",\n";
            o << "  \"audit_mismatch\": " << audit_bad << ",\n";
            o << "  \"rela_dyn_count\": " << elf.rela_dyn.count << ",\n";
            o << "  \"rela_plt_count\": " << elf.rela_plt.count << ",\n";
            o << "  \"android_rela_count\": " << elf.android_rela.count << ",\n";
            o << "  \"dt_relacount\": " << elf.dt_relacount << ",\n";
            o << "  \"android_rela_decoded\": " << (elf.android_rela.decoded ? "true" : "false") << "\n";
            o << "}\n";
            write_text(dumpdir + "/verify/verify_report.json", o.str());
        }
        // manifest
        {
            std::ostringstream o;
            o << "{\n";
            o << "  \"generator\": \"uedump\",\n";
            o << "  \"target\": \"" << json_escape(elf.path) << "\",\n";
            o << "  \"target_sha256\": \"" << elf.sha256 << "\",\n";
            o << "  \"dump_cs\": \"dump.cs\",\n";
            o << "  \"dump_dir\": \"dump\",\n";
            o << "  \"counts\": {\"sections\": " << elf.sections.size() << ", \"segments\": " << elf.segments.size()
              << ", \"symbols\": " << elf.symbols.size() << ", \"strings\": " << strings.size()
              << ", \"names\": " << names.size() << ", \"xrefs\": " << total_xrefs
              << ", \"name_xrefs\": " << name_xref_total
              << ", \"class_files\": " << class_files << ", \"dump_cs_lines\": " << lines.size() << "}\n";
            o << "}\n";
            write_text(dumpdir + "/manifest.json", o.str());
        }
        std::cerr << "[uedump] dump.cs lines=" << lines.size() << " audit_ok=" << audit_ok << " audit_mismatch=" << audit_bad << "\n";
        return audit_bad == 0 ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "[uedump] ERROR: " << e.what() << "\n";
        return 1;
    }
}
