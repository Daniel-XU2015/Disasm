#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <queue>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "Zydis.h"

// ===========================================================================
// 小工具
// ===========================================================================
static std::string toHex(uint64_t v, int width = 0) {
    std::ostringstream os;
    os << "0x" << std::hex << std::uppercase << std::setw(width)
       << std::setfill('0') << v;
    return os.str();
}
static std::string hexN(uint64_t v) {
    std::ostringstream os;
    os << std::uppercase << std::hex << v;
    return os.str();
}

static std::string trimStr(std::string s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static bool startsWith(const std::string& s, const std::string& p) {
    return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

// ===========================================================================
// 表达式 IR
// ===========================================================================
enum class EK { Const, Var, Str, Unary, Binary, Call, Unknown };
enum class BO { Add, Sub, Mul, Div, Mod, And, Or, Xor, Shl, Shr, Sar, Eq, Ne, Lt, Le, Gt, Ge };

struct Expr;
using EP = std::shared_ptr<Expr>;
struct Expr {
    EK kind = EK::Unknown;
    uint64_t c = 0;
    std::string s;
    BO op = BO::Add;
    EP a, b;
    std::vector<EP> args;
};

static EP mk() { return std::make_shared<Expr>(); }
static EP cnst(uint64_t v) { auto e = mk(); e->kind = EK::Const; e->c = v; return e; }
static EP var(const std::string& n) { auto e = mk(); e->kind = EK::Var; e->s = n; return e; }
static EP strLit(const std::string& n) { auto e = mk(); e->kind = EK::Str; e->s = n; return e; }
static EP unk(const std::string& n) { auto e = mk(); e->kind = EK::Unknown; e->s = n; return e; }
static EP unary(const std::string& op, EP x) {
    auto e = mk(); e->kind = EK::Unary; e->s = op; e->a = x; return e;
}
static EP callE(const std::string& n, std::vector<EP> a) {
    auto e = mk(); e->kind = EK::Call; e->s = n; e->args = std::move(a); return e;
}
static bool isC(const EP& e, uint64_t v) {
    return e && e->kind == EK::Const && e->c == v;
}

static int precOf(BO o) {
    switch (o) {
        case BO::Or: return 1; case BO::Xor: return 2; case BO::And: return 3;
        case BO::Eq: case BO::Ne: return 4;
        case BO::Lt: case BO::Le: case BO::Gt: case BO::Ge: return 5;
        case BO::Shl: case BO::Shr: case BO::Sar: return 6;
        case BO::Add: case BO::Sub: return 7;
        default: return 8;
    }
}
static const char* opStr(BO o) {
    switch (o) {
        case BO::Add: return "+"; case BO::Sub: return "-"; case BO::Mul: return "*";
        case BO::Div: return "/"; case BO::Mod: return "%"; case BO::And: return "&";
        case BO::Or: return "|"; case BO::Xor: return "^"; case BO::Shl: return "<<";
        case BO::Shr: case BO::Sar: return ">>"; case BO::Eq: return "==";
        case BO::Ne: return "!="; case BO::Lt: return "<"; case BO::Le: return "<=";
        case BO::Gt: return ">"; case BO::Ge: return ">=";
    }
    return "?";
}

static std::string exprStr(const EP& e, int parentPrec = 0);

static bool foldConst(BO o, uint64_t x, uint64_t y, uint64_t& r) {
    switch (o) {
        case BO::Add: r = x + y; return true;
        case BO::Sub: r = x - y; return true;
        case BO::Mul: r = x * y; return true;
        case BO::Div: if (!y) return false; r = x / y; return true;
        case BO::Mod: if (!y) return false; r = x % y; return true;
        case BO::And: r = x & y; return true;
        case BO::Or:  r = x | y; return true;
        case BO::Xor: r = x ^ y; return true;
        case BO::Shl: r = x << (y & 63); return true;
        case BO::Shr: r = x >> (y & 63); return true;
        case BO::Sar: r = x >> (y & 63); return true;
        case BO::Eq:  r = x == y; return true;
        case BO::Ne:  r = x != y; return true;
        case BO::Lt:  r = x < y; return true;
        case BO::Le:  r = x <= y; return true;
        case BO::Gt:  r = x > y; return true;
        case BO::Ge:  r = x >= y; return true;
    }
    return false;
}

static EP bin(BO o, EP a, EP b) {
    if (!a) a = unk("?");
    if (!b) b = unk("?");
    uint64_t r = 0;
    if (a->kind == EK::Const && b->kind == EK::Const && foldConst(o, a->c, b->c, r))
        return cnst(r);
    switch (o) {
        case BO::Add:
            if (isC(b, 0)) return a;
            if (isC(a, 0)) return b;
            break;
        case BO::Sub:
            if (isC(b, 0)) return a;
            if (exprStr(a) == exprStr(b)) return cnst(0);
            break;
        case BO::Mul:
            if (isC(b, 1)) return a;
            if (isC(a, 1)) return b;
            if (isC(b, 0) || isC(a, 0)) return cnst(0);
            break;
        case BO::And:
            if (isC(b, 0) || isC(a, 0)) return cnst(0);
            if (isC(b, ~0ULL)) return a;
            if (isC(a, ~0ULL)) return b;
            break;
        case BO::Or:
            if (isC(b, 0)) return a;
            if (isC(a, 0)) return b;
            break;
        case BO::Xor:
            if (isC(b, 0)) return a;
            if (isC(a, 0)) return b;
            if (exprStr(a) == exprStr(b)) return cnst(0);
            break;
        case BO::Shl: case BO::Shr: case BO::Sar:
            if (isC(b, 0)) return a;
            break;
        default: break;
    }
    auto e = mk();
    e->kind = EK::Binary; e->op = o; e->a = a; e->b = b;
    return e;
}

static std::string exprStr(const EP& e, int parentPrec) {
    if (!e) return "?";
    switch (e->kind) {
        case EK::Const:
            if (e->c == 0) return "0";
            if (e->c <= 9) return std::to_string(e->c);
            return toHex(e->c);
        case EK::Var: return e->s;
        case EK::Str: return e->s;
        case EK::Unknown: return "0 /*?*/";
        case EK::Unary: return e->s + exprStr(e->a, 9);
        case EK::Call: {
            std::string r = e->s + "(";
            for (size_t i = 0; i < e->args.size(); ++i) {
                if (i) r += ", ";
                r += exprStr(e->args[i]);
            }
            return r + ")";
        }
        case EK::Binary: {
            int p = precOf(e->op);
            std::string r = exprStr(e->a, p) + " " + opStr(e->op) + " " + exprStr(e->b, p + 1);
            if (p < parentPrec) r = "(" + r + ")";
            return r;
        }
    }
    return "?";
}
static bool sameExpr(const EP& a, const EP& b) { return exprStr(a) == exprStr(b); }

// ===========================================================================
// 寄存器 / 抽象状态
// ===========================================================================
static int canonReg(ZydisRegister r) {
    switch (r) {
        case ZYDIS_REGISTER_AL: case ZYDIS_REGISTER_AH: case ZYDIS_REGISTER_AX:
        case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_RAX: return 0;
        case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_CH: case ZYDIS_REGISTER_CX:
        case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_RCX: return 1;
        case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_DH: case ZYDIS_REGISTER_DX:
        case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_RDX: return 2;
        case ZYDIS_REGISTER_BL: case ZYDIS_REGISTER_BH: case ZYDIS_REGISTER_BX:
        case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_RBX: return 3;
        case ZYDIS_REGISTER_SPL: case ZYDIS_REGISTER_SP: case ZYDIS_REGISTER_ESP:
        case ZYDIS_REGISTER_RSP: return 4;
        case ZYDIS_REGISTER_BPL: case ZYDIS_REGISTER_BP: case ZYDIS_REGISTER_EBP:
        case ZYDIS_REGISTER_RBP: return 5;
        case ZYDIS_REGISTER_SIL: case ZYDIS_REGISTER_SI: case ZYDIS_REGISTER_ESI:
        case ZYDIS_REGISTER_RSI: return 6;
        case ZYDIS_REGISTER_DIL: case ZYDIS_REGISTER_DI: case ZYDIS_REGISTER_EDI:
        case ZYDIS_REGISTER_RDI: return 7;
        case ZYDIS_REGISTER_R8B: case ZYDIS_REGISTER_R8W: case ZYDIS_REGISTER_R8D: case ZYDIS_REGISTER_R8: return 8;
        case ZYDIS_REGISTER_R9B: case ZYDIS_REGISTER_R9W: case ZYDIS_REGISTER_R9D: case ZYDIS_REGISTER_R9: return 9;
        case ZYDIS_REGISTER_R10B: case ZYDIS_REGISTER_R10W: case ZYDIS_REGISTER_R10D: case ZYDIS_REGISTER_R10: return 10;
        case ZYDIS_REGISTER_R11B: case ZYDIS_REGISTER_R11W: case ZYDIS_REGISTER_R11D: case ZYDIS_REGISTER_R11: return 11;
        case ZYDIS_REGISTER_R12B: case ZYDIS_REGISTER_R12W: case ZYDIS_REGISTER_R12D: case ZYDIS_REGISTER_R12: return 12;
        case ZYDIS_REGISTER_R13B: case ZYDIS_REGISTER_R13W: case ZYDIS_REGISTER_R13D: case ZYDIS_REGISTER_R13: return 13;
        case ZYDIS_REGISTER_R14B: case ZYDIS_REGISTER_R14W: case ZYDIS_REGISTER_R14D: case ZYDIS_REGISTER_R14: return 14;
        case ZYDIS_REGISTER_R15B: case ZYDIS_REGISTER_R15W: case ZYDIS_REGISTER_R15D: case ZYDIS_REGISTER_R15: return 15;
        case ZYDIS_REGISTER_EIP: case ZYDIS_REGISTER_RIP: return 16;
        default: return -1;
    }
}

static std::string regName(int i, bool is64) {
    static const char* n64[17] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8","r9","r10","r11","r12","r13","r14","r15","rip"};
    static const char* n32[17] = {
        "eax","ecx","edx","ebx","esp","ebp","esi","edi",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d","eip"};
    if (i < 0 || i > 16) return "?";
    return is64 ? n64[i] : n32[i];
}

struct State {
    std::array<EP, 17> reg{};
    std::array<int64_t, 17> regOff{};
    std::array<bool, 17> regOffValid{};
    std::map<int64_t, EP> slot;
    std::map<int64_t, std::string> argAlias;
    int64_t rsp = 0;
    EP cmpA, cmpB;
    bool valid = false;
};

static State initialState(bool is64) {
    State s;
    for (int i = 0; i < 17; ++i) {
        s.reg[i] = var(regName(i, is64));
        s.regOff[i] = 0;
        s.regOffValid[i] = false;
    }
    s.regOffValid[4] = true;
    s.regOff[4] = 0;
    s.valid = true;
    return s;
}

static State mergeState(const State& a, const State& b, bool is64) {
    if (!a.valid) return b;
    if (!b.valid) return a;
    State r = a;
    for (int i = 0; i < 17; ++i) {
        if (!sameExpr(a.reg[i], b.reg[i])) r.reg[i] = var(regName(i, is64));
        if (a.regOffValid[i] != b.regOffValid[i] ||
            (a.regOffValid[i] && a.regOff[i] != b.regOff[i])) r.regOffValid[i] = false;
    }
    if (a.rsp != b.rsp) {
        r.rsp = 0; r.regOffValid[4] = false; r.slot.clear(); r.argAlias.clear();
    }
    for (auto it = r.argAlias.begin(); it != r.argAlias.end(); ) {
        auto jt = b.argAlias.find(it->first);
        if (jt == b.argAlias.end() || jt->second != it->second) it = r.argAlias.erase(it);
        else ++it;
    }
    for (auto it = r.slot.begin(); it != r.slot.end(); ) {
        auto jt = b.slot.find(it->first);
        if (jt == b.slot.end() || !sameExpr(it->second, jt->second)) it = r.slot.erase(it);
        else ++it;
    }
    if (!sameExpr(a.cmpA, b.cmpA) || !sameExpr(a.cmpB, b.cmpB)) {
        r.cmpA = var("flags"); r.cmpB = cnst(0);
    }
    return r;
}

static bool stateChanged(const State& a, const State& b) {
    if (!b.valid || !a.valid) return true;
    if (a.rsp != b.rsp || a.slot.size() != b.slot.size()) return true;
    for (int i = 0; i < 17; ++i) {
        if (!sameExpr(a.reg[i], b.reg[i])) return true;
        if (a.regOffValid[i] != b.regOffValid[i]) return true;
        if (a.regOffValid[i] && a.regOff[i] != b.regOff[i]) return true;
    }
    for (auto& kv : a.slot) {
        auto it = b.slot.find(kv.first);
        if (it == b.slot.end() || !sameExpr(kv.second, it->second)) return true;
    }
    return false;
}

// ===========================================================================
// 指令 / CFG 数据结构
// ===========================================================================
struct Insn {
    uint64_t addr = 0;
    uint16_t len = 0;
    std::string mnem;
    std::string text;
    std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> ops{};
    ZyanU8 opcount = 0;
};

struct Block {
    int first = 0, last = 0;
    std::vector<int> succ;
    std::vector<std::string> stmts;
    std::string cond;
    bool isJcc = false;
};

struct Function {
    uint64_t start = 0;
    std::string name;
    std::vector<Insn> insns;
    std::vector<Block> blocks;
    std::map<int64_t, int> slotSize;
    std::set<std::string> argNames;
    int argCount = 4;
    std::string decl;
    std::string code;
    std::set<std::string> callees;   // 本函数调用的子函数 / API 名
    std::set<std::string> literals;  // 本函数引用的字符串字面量
};

// ===========================================================================
// PE 辅助（不引入第三方库，直接用 windows.h）
// ===========================================================================
static const uint8_t* rvaToPtr(const std::vector<uint8_t>& f, uint32_t rva, uint32_t* outSize = nullptr) {
    if (f.size() < sizeof(IMAGE_DOS_HEADER)) return nullptr;
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(f.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > f.size()) return nullptr;
    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(f.data() + dos->e_lfanew);
    if (rva < nt->OptionalHeader.SizeOfHeaders) {
        if (outSize) *outSize = nt->OptionalHeader.SizeOfHeaders - rva;
        return f.data() + rva;
    }
    auto sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t vs = std::max(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
        if (rva >= va && rva < va + vs) {
            uint64_t off = (uint64_t)sec[i].PointerToRawData + (rva - va);
            if (off >= f.size()) return nullptr;
            if (outSize) *outSize = (uint32_t)(sec[i].SizeOfRawData - (rva - va));
            return f.data() + off;
        }
    }
    return nullptr;
}

// ===========================================================================
// API 签名与导入表
// ===========================================================================
struct ApiParam { std::string type; bool isString = false; };
struct ApiSig { std::string name; std::vector<ApiParam> params; };

class ApiDb {
public:
    ApiDb() {
        add("MessageBoxA", {{"HWND", false}, {"LPCSTR", true}, {"LPCSTR", true}, {"UINT", false}});
        add("MessageBoxW", {{"HWND", false}, {"LPCWSTR", true}, {"LPCWSTR", true}, {"UINT", false}});
        add("ExitProcess", {{"UINT", false}});
        add("GetCommandLineA", {});
        add("GetModuleHandleA", {{"LPCSTR", true}});
        add("LoadLibraryA", {{"LPCSTR", true}});
        add("printf", {{"const char*", true}});
        add("puts", {{"const char*", true}});
        add("strlen", {{"const char*", true}});
    }
    bool get(const std::string& n, ApiSig& out) const {
        auto it = m.find(n);
        if (it == m.end()) return false;
        out = it->second;
        return true;
    }
private:
    std::unordered_map<std::string, ApiSig> m;
    void add(const std::string& n, std::vector<ApiParam> p) { m[n] = ApiSig{n, std::move(p)}; }
};

class ImportResolver {
public:
    void load(const std::vector<uint8_t>& f, uint64_t imageBase, bool is64) {
        auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(f.data());
        auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(f.data() + dos->e_lfanew);
        uint32_t importRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (!importRva) return;
        uint32_t dummy = 0;
        const uint8_t* p = rvaToPtr(f, importRva, &dummy);
        if (!p) return;
        auto desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(p);
        uint64_t ordinalFlag = is64 ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
        for (; desc->Name != 0; ++desc) {
            uint32_t nameSz = 0;
            const uint8_t* np = rvaToPtr(f, desc->Name, &nameSz);
            if (!np) continue;
            std::string dll(reinterpret_cast<const char*>(np));
            uint32_t thunkRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            uint32_t thunkSz = 0;
            const uint8_t* tp = rvaToPtr(f, thunkRva, &thunkSz);
            if (!tp) continue;
            uint64_t iat = imageBase + desc->FirstThunk;
            size_t step = is64 ? 8 : 4;
            size_t count = thunkSz / step;
            for (size_t i = 0; i < count; ++i) {
                uint64_t val = is64
                    ? reinterpret_cast<const IMAGE_THUNK_DATA64*>(tp)[i].u1.Ordinal
                    : reinterpret_cast<const IMAGE_THUNK_DATA32*>(tp)[i].u1.Ordinal;
                if (!val) break;
                if (!(val & ordinalFlag)) {
                    uint32_t npSz = 0;
                    const uint8_t* ip = rvaToPtr(f, (uint32_t)val, &npSz);
                    if (ip && npSz > 2) {
                        std::string api(reinterpret_cast<const char*>(ip + 2));
                        m_iat[iat] = api;
                        m_used.insert(api);
                        m_apiDll[api] = dll;
                    }
                }
                iat += step;
            }
        }
    }
    std::string nameAt(uint64_t va) const {
        auto it = m_iat.find(va);
        return it == m_iat.end() ? std::string() : it->second;
    }
    const std::set<std::string>& used() const { return m_used; }
    std::string dllOf(const std::string& api) const {
        auto it = m_apiDll.find(api);
        return it == m_apiDll.end() ? std::string() : it->second;
    }
private:
    std::unordered_map<uint64_t, std::string> m_iat;
    std::unordered_map<std::string, std::string> m_apiDll;
    std::set<std::string> m_used;
};

// ===========================================================================
// 反编译器
// ===========================================================================
class Decompiler {
public:
    Decompiler(bool is64, uint64_t imageBase, const ImportResolver& imports, const ApiDb& api)
        : m_is64(is64), m_imageBase(imageBase), m_imports(imports), m_api(api) {}

    void setOptions(bool verbose, bool /*full*/, bool /*faithful*/) {
        m_verbose = verbose;
        m_full = true;       // 默认覆盖全部已发现函数（入口、调用目标、异常表/导出表）
        m_faithful = true;   // 桩版本已移除，始终生成真实 API 调用
    }

    void loadStrings(const std::vector<uint8_t>& f) {
        m_peImage = f;
        auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(f.data());
        auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(f.data() + dos->e_lfanew);
        auto sec = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            std::string nm(reinterpret_cast<const char*>(sec[i].Name), 8);
            nm = nm.substr(0, nm.find('\0'));
            if (nm != ".rdata" && nm != ".data" && nm != ".rodata") continue;
            if (sec[i].PointerToRawData >= f.size()) continue;
            size_t off = sec[i].PointerToRawData;
            size_t end = std::min(f.size(), off + sec[i].SizeOfRawData);
            uint64_t va = m_imageBase + sec[i].VirtualAddress;
            std::string cur;
            uint64_t start = 0;
            for (size_t j = off; j < end; ++j) {
                unsigned char ch = f[j];
                if (ch >= 32 && ch <= 126) {
                    if (cur.empty()) start = va + (j - off);
                    cur.push_back((char)ch);
                } else if (ch == 0) {
                    if (cur.size() >= 2) m_strings[start] = cur;
                    cur.clear();
                } else cur.clear();
            }
        }
    }

    std::vector<Insn> decode(const std::vector<uint8_t>& code, uint64_t va) {
        std::vector<Insn> out;
        auto mode = m_is64 ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
        size_t off = 0;
        while (off < code.size()) {
            ZydisDisassembledInstruction di{};
            if (!ZYAN_SUCCESS(ZydisDisassembleIntel(mode, va + off,
                    code.data() + off, code.size() - off, &di))) {
                ++off;
                continue;
            }
            Insn in;
            in.addr = va + off;
            in.len = di.info.length;
            const char* m = ZydisMnemonicGetString(di.info.mnemonic);
            in.mnem = m ? m : "";
            in.text = trimStr(di.text);
            in.opcount = di.info.operand_count_visible;
            for (int i = 0; i < ZYDIS_MAX_OPERAND_COUNT; ++i) in.ops[i] = di.operands[i];
            out.push_back(in);
            off += di.info.length;
        }
        return out;
    }

    void analyze(const std::vector<Insn>& all, uint64_t entry) {
        m_all = all;
        m_addrToIdx.clear();
        for (size_t i = 0; i < all.size(); ++i) m_addrToIdx[all[i].addr] = (int)i;

        std::set<uint64_t> starts;
        uint64_t entryStart = entry;
        if (!all.empty()) {
            if (!m_addrToIdx.count(entry)) entryStart = all.front().addr;
            starts.insert(entryStart);
        }
        std::vector<std::pair<uint64_t, uint64_t>> pdataRanges;
        if (m_is64 && !m_peImage.empty()) {
            auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(m_peImage.data());
            auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(m_peImage.data() + dos->e_lfanew);
            const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            uint32_t pbytes = 0;
            const uint8_t* pp = dir.VirtualAddress ? rvaToPtr(m_peImage, dir.VirtualAddress, &pbytes) : nullptr;
            if (pp) {
                size_t total = std::min<uint32_t>(dir.Size ? dir.Size : pbytes, pbytes);
                size_t count = total / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
                auto rf = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(pp);
                for (size_t i = 0; i < count; ++i) {
                    uint64_t b = m_imageBase + rf[i].BeginAddress;
                    uint64_t e = m_imageBase + rf[i].EndAddress;
                    if (!rf[i].BeginAddress || e <= b || !m_addrToIdx.count(b)) continue;
                    starts.insert(b);
                    pdataRanges.emplace_back(b, e);
                }
            }
        }
        // 导出表：DLL / 带导出的 EXE 的导出函数起点，同时用作函数命名
        std::map<uint64_t, std::string> exportNames;
        if (!m_peImage.empty()) {
            auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(m_peImage.data());
            auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(m_peImage.data() + dos->e_lfanew);
            const auto& edir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            uint32_t ebytes = 0;
            const uint8_t* ep = edir.VirtualAddress
                ? rvaToPtr(m_peImage, edir.VirtualAddress, &ebytes) : nullptr;
            if (ep && ebytes >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
                auto exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(ep);
                uint32_t fbytes = 0;
                const uint8_t* fp = exp->AddressOfFunctions
                    ? rvaToPtr(m_peImage, exp->AddressOfFunctions, &fbytes) : nullptr;
                uint32_t totalF = fp ? std::min<uint32_t>(exp->NumberOfFunctions, fbytes / 4) : 0;
                auto exportTarget = [&](uint32_t rva, uint64_t& t) {
                    if (!rva) return false;
                    // 落在导出目录范围内的是转发字符串（forwarder），不是代码地址
                    if (rva >= edir.VirtualAddress && rva < edir.VirtualAddress + edir.Size) return false;
                    t = m_imageBase + rva;
                    return m_addrToIdx.count(t) != 0;
                };
                for (uint32_t i = 0; i < totalF; ++i) {
                    uint64_t t = 0;
                    if (exportTarget(reinterpret_cast<const uint32_t*>(fp)[i], t)) starts.insert(t);
                }
                uint32_t nbytes = 0, obytes = 0;
                const uint8_t* np = exp->AddressOfNames
                    ? rvaToPtr(m_peImage, exp->AddressOfNames, &nbytes) : nullptr;
                const uint8_t* op = exp->AddressOfNameOrdinals
                    ? rvaToPtr(m_peImage, exp->AddressOfNameOrdinals, &obytes) : nullptr;
                uint32_t totalN = (np && op)
                    ? std::min<uint32_t>(exp->NumberOfNames, std::min(nbytes / 4, obytes / 2)) : 0;
                for (uint32_t i = 0; i < totalN; ++i) {
                    uint16_t ord = reinterpret_cast<const uint16_t*>(op)[i];
                    if (ord >= totalF) continue;
                    const char* nm = reinterpret_cast<const char*>(
                        rvaToPtr(m_peImage, reinterpret_cast<const uint32_t*>(np)[i]));
                    if (!nm) continue;
                    uint64_t t = 0;
                    if (!exportTarget(reinterpret_cast<const uint32_t*>(fp)[ord], t)) continue;
                    std::string n(nm);
                    if (!validCIdent(n) || reservedName(n) || exportNames.count(t)) continue;
                    exportNames[t] = n;
                }
            }
        }

        auto insidePdata = [&](uint64_t t) {
            for (const auto& r : pdataRanges)
                if (t > r.first && t < r.second) return true;
            return false;
        };
        for (const auto& in : all) {
            if (in.mnem == "call" || in.mnem == "lcall") {
                uint64_t t = directTarget(in);
                if (t && m_addrToIdx.count(t) && !insidePdata(t)) starts.insert(t);
            }
        }

        // 先收集每个候选函数的指令，建立调用图
        std::map<uint64_t, std::vector<Insn>> codeOf;
        std::map<uint64_t, std::set<uint64_t>> callGraph;
        std::vector<uint64_t> ordered(starts.begin(), starts.end());
        for (uint64_t s : ordered) {
            Function tmp;
            std::set<uint64_t> dummy;
            tmp.start = s;
            collectFunction(s, dummy, tmp);
            if (tmp.insns.empty()) continue;
            codeOf[s] = tmp.insns;
            for (const auto& in : tmp.insns) {
                if (in.mnem != "call" && in.mnem != "lcall") continue;
                uint64_t t = directTarget(in);
                if (t && starts.count(t)) callGraph[s].insert(t);
            }
        }

        // 默认只保留从入口可达的函数，避免把整个 CRT 都倒出来
        std::set<uint64_t> wanted;
        if (m_full) {
            for (const auto& kv : codeOf) wanted.insert(kv.first);
        } else {
            std::set<uint64_t> seeds;
            if (codeOf.count(entryStart)) seeds.insert(entryStart);
            // 间接调用会切断调用图，因此把“调用了导入 API 或引用了字符串”的函数也作为种子
            for (const auto& kv : codeOf) {
                bool interesting = false;
                for (const auto& in : kv.second) {
                    if (in.opcount && in.ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                        canonReg(in.ops[0].mem.base) == 16) {
                        uint64_t t = (uint64_t)((int64_t)in.addr + (int64_t)in.len +
                                                 (int64_t)in.ops[0].mem.disp.value);
                        if (!m_imports.nameAt(t).empty() || m_strings.count(t)) interesting = true;
                    }
                }
                if (interesting) seeds.insert(kv.first);
            }
            std::queue<uint64_t> q;
            for (uint64_t s : seeds) if (codeOf.count(s) && !wanted.count(s)) {
                wanted.insert(s); q.push(s);
            }
            while (!q.empty()) {
                uint64_t s = q.front(); q.pop();
                for (uint64_t t : callGraph[s]) {
                    if (!wanted.count(t) && codeOf.count(t)) { wanted.insert(t); q.push(t); }
                }
            }
        }
        m_called.clear();
        for (uint64_t s : wanted)
            for (uint64_t t : callGraph[s]) m_called.insert(t);

        // 第一遍: 得到各函数实际使用的参数个数，并确定函数名（入口 / 导出名 / sub_<VA>）
        std::vector<Function> funcs;
        std::set<std::string> usedNames;
        for (uint64_t s : wanted) {
            Function f;
            f.start = s;
            std::string n;
            if (s == entryStart) n = "entry_point";
            auto en = exportNames.find(s);
            if (n.empty() && en != exportNames.end() && !usedNames.count(en->second)) n = en->second;
            if (n.empty()) n = "sub_" + hexN(s);
            usedNames.insert(n);
            f.name = n;
            m_funcName[s] = n;
            f.insns = codeOf[s];
            buildBlocks(f);
            dataflow(f);
            m_funcArgCount[s] = (int)f.argNames.size();
            funcs.push_back(f);
        }
        // 第二遍: 用已知参数个数重新生成更精确的调用与函数签名
        for (auto& f : funcs) {
            f.blocks.clear();
            buildBlocks(f);
            dataflow(f);
            emitBody(f);
            m_funcs.push_back(f);
        }
        std::sort(m_funcs.begin(), m_funcs.end(),
                  [](const Function& a, const Function& b) { return a.start < b.start; });
    }

    void write(const std::string& path) const {
        std::ofstream out(path, std::ios::binary);
        out << "\xEF\xBB\xBF";
        out << "// Generated by MiniDecompiler (Zydis 4.0)\n";
        out << "// Original PE image is embedded and mapped at runtime (original base or relocated).\n";
        out << "// Functions covered: " << m_funcs.size()
            << " (entry + exports + call targets + x64 .pdata)\n";
        out << "// Real Win32 APIs are bound in init_apis(); main() calls the original entry.\n";
        out << "// Notation: loc_XX = local, stk_XX = stack slot, argN = argument,\n";
        out << "//           RDn(a) = n-byte access at virtual address a in the mapped image.\n";
        out << "// Build: cl /TC /Fe:out.exe <this file>\n";
        out << "#include <stdint.h>\n";
        out << "#include <stddef.h>\n";
        out << "#pragma warning(disable:4033 4715 4716 4702 4101 4100 4505 4172)\n";
        out << "#pragma comment(lib, \"Kernel32.lib\")\n\n";
        out << "typedef void* HMODULE;\n";
        out << "typedef void* FARPROC;\n";
        out << "extern __declspec(dllimport) HMODULE __stdcall GetModuleHandleA(const char*);\n";
        out << "extern __declspec(dllimport) HMODULE __stdcall LoadLibraryA(const char*);\n";
        out << "extern __declspec(dllimport) FARPROC __stdcall GetProcAddress(HMODULE, const char*);\n\n";

        out << "uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8, r9, r10, r11, r12, r13, r14, r15;\n";
        out << "uint64_t eax, ecx, edx, ebx, esp, ebp, esi, edi, r8d, r9d, r10d, r11d, r12d, r13d, r14d, r15d;\n";
        out << "uint64_t flags = 0;\n";
        out << "static uint8_t* g_pe_image = 0;\n";
        out << "static uint64_t g_pe_orig = 0, g_pe_base = 0;\n";
        out << "static uint32_t g_pe_size = 0;\n";
        out << "static uint8_t* pe_ptr(uint64_t a) {\n";
        out << "    if (g_pe_image && a >= g_pe_orig && a < g_pe_orig + (uint64_t)g_pe_size)\n";
        out << "        return g_pe_image + (a - g_pe_orig);\n";
        out << "    return (uint8_t*)(uintptr_t)a;\n";
        out << "}\n";
        out << "#define MEM(a) (*pe_ptr((uint64_t)(uintptr_t)(a)))\n";
        out << "#define PE_ADDR(a) ((uint64_t)(uintptr_t)pe_ptr((uint64_t)(a)))\n";
        out << "#define RD1(a) (*(int8_t*)pe_ptr((uint64_t)(uintptr_t)(a)))\n";
        out << "#define RD2(a) (*(int16_t*)pe_ptr((uint64_t)(uintptr_t)(a)))\n";
        out << "#define RD4(a) (*(int32_t*)pe_ptr((uint64_t)(uintptr_t)(a)))\n";
        out << "#define RD8(a) (*(int64_t*)pe_ptr((uint64_t)(uintptr_t)(a)))\n\n";

        out << "// --- Real API bindings ---\n";
        out << "#ifdef _WIN64\n#define FAITHFUL_CC\n#else\n#define FAITHFUL_CC __stdcall\n#endif\n";
        out << "typedef int64_t (FAITHFUL_CC *FaithfulFn)(int64_t, ...);\n";
        out << "static void* resolve_api(const char* dll, const char* name) {\n";
        out << "    HMODULE h = GetModuleHandleA(dll);\n";
        out << "    if (!h) h = LoadLibraryA(dll);\n";
        out << "    return h ? (void*)GetProcAddress(h, name) : 0;\n";
        out << "}\n";
        out << "static int64_t FAITHFUL_CC faithful_noop(int64_t a, ...) { return 0; }\n\n";

        std::set<std::string> defined;
        for (const auto& f : m_funcs) defined.insert(f.name);
        std::map<std::string, std::string> aliasToRaw;
        for (const auto& kv : m_apiAlias) aliasToRaw[kv.second] = kv.first;

        std::set<std::string> needed;
        for (const auto& raw : m_imports.used()) {
            std::string id = apiName(raw);
            if (!directApi(id)) needed.insert(id);
        }
        needed.insert("imp_indirect");
        for (const auto& f : m_funcs)
            for (const auto& b : f.blocks) {
                std::vector<std::string> texts = b.stmts;
                if (!b.cond.empty()) texts.push_back(b.cond);
                for (const auto& s : texts)
                    for (size_t i = 0; i + 1 < s.size(); ++i) {
                        if (!(std::isalpha((unsigned char)s[i]) || s[i] == '_')) continue;
                        size_t q = i;
                        while (q < s.size() && (std::isalnum((unsigned char)s[q]) || s[q] == '_')) ++q;
                        if (q < s.size() && s[q] == '(') {
                            std::string id = s.substr(i, q - i);
                            if (!directApi(id) &&
                                (startsWith(id, "sub_") || startsWith(id, "imp_") ||
                                 startsWith(id, "api_") || aliasToRaw.count(id)))
                                needed.insert(id);
                        }
                        i = q - 1;
                    }
            }

        std::vector<std::string> bound;
        for (const auto& id : needed) {
            if (defined.count(id)) continue;
            if (id == "imp_indirect" || aliasToRaw.count(id)) {
                out << "static FaithfulFn " << id << ";\n";
                bound.push_back(id);
            } else {
                out << "static int64_t " << id << "() { return 0; }\n";
            }
        }
        out << "\nstatic void init_apis(void) {\n";
        for (const auto& id : bound) {
            if (id == "imp_indirect") {
                out << "    " << id << " = faithful_noop;\n";
                continue;
            }
            std::string raw = aliasToRaw[id];
            std::string dll = m_imports.dllOf(raw);
            if (dll.empty()) {
                out << "    " << id << " = faithful_noop;\n";
            } else {
                out << "    " << id << " = (FaithfulFn)resolve_api("
                    << cstr(dll) << ", " << cstr(raw) << ");\n";
                out << "    if (!" << id << ") " << id << " = faithful_noop;\n";
            }
        }
        out << "}\n\n";

        out << "// --- Forward declarations ---\n";
        for (const auto& f : m_funcs)
            if (!f.decl.empty()) out << f.decl << ";  // " << toHex(f.start)
                                     << " (" << f.insns.size() << " insns)\n";
        out << "\n";

        for (const auto& f : m_funcs) {
            if (f.code.empty()) continue;
            out << f.code << "\n";
        }
        bool hasEntry = false;
        for (const auto& f : m_funcs) if (f.name == "entry_point") hasEntry = true;

        out << "\n// --- Original PE image mapping support ---\n";
        out << "static const uint8_t PE_FILE[" << m_peImage.size() << "] = {\n";
        for (size_t i = 0; i < m_peImage.size(); ++i) {
            if (i % 24 == 0) out << "    ";
            char b[8];
            std::snprintf(b, sizeof(b), "0x%02X,", (unsigned)m_peImage[i]);
            out << b;
            if (i % 24 == 23 || i + 1 == m_peImage.size()) out << "\n";
            else out << " ";
        }
        out << "};\n";
        out << R"PEIMG(
#define PE_FILE_SIZE ((uint32_t)sizeof(PE_FILE))
extern __declspec(dllimport) void* __stdcall VirtualAlloc(void*, size_t, uint32_t, uint32_t);

static uint16_t pe_u16(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t pe_u32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t pe_u64(const uint8_t* p) {
    return (uint64_t)pe_u32(p) | ((uint64_t)pe_u32(p + 4) << 32);
}
static void pe_w32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
static void pe_w64(uint8_t* p, uint64_t v) {
    pe_w32(p, (uint32_t)v);
    pe_w32(p + 4, (uint32_t)(v >> 32));
}

static int map_original_pe(void) {
    uint32_t peoff, opts, imageSize, headerSize, dirOff, secOff;
    uint16_t nsec, optsz, magic;
    uint64_t imageBase, delta, actualBase, alt[4];
    int pe64, ai, altCount;
    uint8_t* img;
    uint32_t impRva = 0, relRva = 0, relSize = 0;
    uint32_t i, j, k;

    if (PE_FILE_SIZE < 64u) return 0;
    if (pe_u16(PE_FILE) != 0x5A4Du) return 0;
    peoff = pe_u32(PE_FILE + 0x3C);
    if (peoff > PE_FILE_SIZE - 24u) return 0;
    if (pe_u32(PE_FILE + peoff) != 0x00004550u) return 0;
    nsec = pe_u16(PE_FILE + peoff + 6u);
    optsz = pe_u16(PE_FILE + peoff + 20u);
    opts = peoff + 24u;
    if (optsz < 96u || opts > PE_FILE_SIZE || (uint32_t)optsz > PE_FILE_SIZE - opts) return 0;
    magic = pe_u16(PE_FILE + opts);
    pe64 = (magic == 0x20Bu);
    if (!pe64 && magic != 0x10Bu) return 0;
    imageBase = pe64 ? pe_u64(PE_FILE + opts + 24u) : (uint64_t)pe_u32(PE_FILE + opts + 28u);
    imageSize = pe_u32(PE_FILE + opts + 56u);
    headerSize = pe_u32(PE_FILE + opts + 60u);
    dirOff = pe64 ? 112u : 96u;
    if (imageBase == 0 || imageSize == 0 || imageSize > 0x20000000u) return 0;
    if (headerSize > imageSize) return 0;

    img = (uint8_t*)VirtualAlloc((void*)(uintptr_t)imageBase, (size_t)imageSize,
                                 0x3000u, 0x04u);
    if (!img) {
        if (pe64) {
            alt[0] = 0x180000000ULL;
            alt[1] = 0x1C0000000ULL;
            alt[2] = 0x200000000ULL;
            alt[3] = 0x240000000ULL;
        } else {
            alt[0] = 0x10000000ULL;
            alt[1] = 0x20000000ULL;
            alt[2] = 0x30000000ULL;
            alt[3] = 0x50000000ULL;
        }
        altCount = 4;
        for (ai = 0; ai < altCount && !img; ++ai) {
            img = (uint8_t*)VirtualAlloc((void*)(uintptr_t)alt[ai], (size_t)imageSize,
                                         0x3000u, 0x04u);
        }
    }
    if (!img) return 0;
    actualBase = (uint64_t)(uintptr_t)img;
    g_pe_image = img;
    g_pe_orig = imageBase;
    g_pe_base = actualBase;
    g_pe_size = imageSize;

    if (headerSize) {
        uint32_t hc = headerSize < PE_FILE_SIZE ? headerSize : PE_FILE_SIZE;
        for (i = 0; i < hc; ++i) img[i] = PE_FILE[i];
    }

    secOff = opts + (uint32_t)optsz;
    for (i = 0; i < (uint32_t)nsec; ++i) {
        uint32_t so = secOff + i * 40u;
        uint32_t vsize, vaddr, rsize, roff, sz;
        if (so > PE_FILE_SIZE - 40u) break;
        vsize = pe_u32(PE_FILE + so + 8u);
        vaddr = pe_u32(PE_FILE + so + 12u);
        rsize = pe_u32(PE_FILE + so + 16u);
        roff = pe_u32(PE_FILE + so + 20u);
        if (vaddr >= imageSize) continue;
        sz = rsize;
        if (vsize && sz > vsize) sz = vsize;
        if (sz > imageSize - vaddr) sz = imageSize - vaddr;
        if (roff >= PE_FILE_SIZE) continue;
        if (sz > PE_FILE_SIZE - roff) sz = PE_FILE_SIZE - roff;
        for (j = 0; j < sz; ++j) img[vaddr + j] = PE_FILE[roff + j];
    }

    delta = actualBase - imageBase;
    if (dirOff + 48u <= (uint32_t)optsz) {
        relRva = pe_u32(PE_FILE + opts + dirOff + 40u);
        relSize = pe_u32(PE_FILE + opts + dirOff + 44u);
        impRva = pe_u32(PE_FILE + opts + dirOff + 8u);
    }
    if (delta && relRva && relRva < imageSize) {
        uint32_t off = 0;
        while (relSize >= 8u && off + 8u <= relSize) {
            uint32_t page, bsz;
            if (relRva + off > imageSize - 8u) break;
            page = pe_u32(img + relRva + off);
            bsz = pe_u32(img + relRva + off + 4u);
            if (bsz < 8u || off + bsz > relSize) break;
            for (k = 8u; k + 2u <= bsz; k += 2u) {
                uint16_t e;
                uint16_t typ;
                uint32_t lo;
                uint8_t* loc;
                if (relRva + off + k > imageSize - 2u) break;
                e = pe_u16(img + relRva + off + k);
                typ = (uint16_t)(e >> 12);
                lo = (uint32_t)(e & 0x0FFFu);
                if (page >= imageSize || lo >= imageSize - page) continue;
                loc = img + page + lo;
                if (pe64 && typ == 10u) {
                    pe_w64(loc, pe_u64(loc) + delta);
                } else if (typ == 3u) {
                    pe_w32(loc, pe_u32(loc) + (uint32_t)delta);
                } else if (pe64 && typ == 1u) {
                    uint64_t v = pe_u64(loc);
                    pe_w64(loc, (v & 0xFFFF000000000000ULL) |
                              (((v & 0xFFFFULL) + delta) & 0xFFFFULL));
                } else if (pe64 && typ == 2u) {
                    uint32_t v = pe_u32(loc);
                    pe_w32(loc, (v & 0xFFFF0000u) |
                              (((v & 0xFFFFu) + (uint32_t)delta) & 0xFFFFu));
                }
            }
            off += bsz;
        }
    }

    if (impRva && impRva < imageSize) {
        const uint8_t* desc = img + impRva;
        for (i = 0; i < 4096u; ++i, desc += 20u) {
            uint32_t oft, nameRva, ft, tr, step, ti;
            const char* dll;
            HMODULE h;
            if ((uint32_t)(desc - img) > imageSize - 20u) break;
            oft = pe_u32(desc);
            nameRva = pe_u32(desc + 12u);
            ft = pe_u32(desc + 16u);
            if (!oft && !nameRva && !ft) break;
            if (!nameRva || nameRva >= imageSize || !ft || ft >= imageSize) continue;
            dll = (const char*)(img + nameRva);
            h = GetModuleHandleA(dll);
            if (!h) h = LoadLibraryA(dll);
            if (!h) continue;
            tr = oft ? oft : ft;
            if (tr >= imageSize) continue;
            step = pe64 ? 8u : 4u;
            for (ti = 0; ti < 65536u; ++ti) {
                uint64_t val, slotOff, nameOff;
                uint64_t ordFlag = pe64 ? 0x8000000000000000ULL : 0x80000000ULL;
                FARPROC fn = 0;
                slotOff = (uint64_t)tr + (uint64_t)ti * step;
                if (slotOff + step > imageSize) break;
                val = pe64 ? pe_u64(img + (uint32_t)slotOff)
                           : (uint64_t)pe_u32(img + (uint32_t)slotOff);
                if (!val) break;
                if (val & ordFlag) {
                    fn = GetProcAddress(h, (const char*)(uintptr_t)(val & 0xFFFFu));
                } else {
                    nameOff = val;
                    if (nameOff <= imageSize - 3u) {
                        fn = GetProcAddress(h, (const char*)(img + (uint32_t)nameOff + 2u));
                    }
                }
                if (!fn) continue;
                if ((uint64_t)ft + slotOff + step > imageSize) break;
                if (pe64) pe_w64(img + ft + (uint32_t)slotOff, (uint64_t)(uintptr_t)fn);
                else pe_w32(img + ft + (uint32_t)slotOff, (uint32_t)(uintptr_t)fn);
            }
        }
    }
    return 1;
}
)PEIMG";

        out << "int main() {\n";
        out << "    if (!map_original_pe()) return 1;\n";
        out << "    init_apis();\n";
        if (hasEntry) out << "    return (int)entry_point(0, 0, 0, 0);\n";
        out << "    return 0;\n}\n";
    }

private:
    bool m_is64 = true;
    uint64_t m_imageBase = 0;
    std::vector<uint8_t> m_peImage;
    const ImportResolver& m_imports;
    const ApiDb& m_api;
    std::vector<Insn> m_all;
    std::vector<Function> m_funcs;
    std::map<uint64_t, int> m_addrToIdx;
    std::unordered_map<uint64_t, std::string> m_strings;
    std::set<uint64_t> m_called;
    std::map<uint64_t, int> m_funcArgCount;
    std::map<uint64_t, std::string> m_funcName;  // 函数起始 VA -> 输出使用的函数名
    mutable std::map<std::string, std::string> m_apiAlias;
    mutable int m_apiAliasNext = 0;
    bool m_verbose = false;   // -verbose: 保留每个基本块地址与未识别指令注释
    bool m_full = false;      // -full: 输出所有发现的函数，默认只输出从入口可达的
    bool m_faithful = false;  // -faithful: 真实 API + main 调用入口

    static std::string cstr(const std::string& s) {
        std::string r = "\"";
        char buf[8];
        for (unsigned char c : s) {
            if (c == '\\' || c == '"') { r += '\\'; r += (char)c; }
            else if (c >= 32 && c < 127) r += (char)c;
            else { snprintf(buf, sizeof(buf), "\\x%02X", c); r += buf; }
        }
        return r + "\"";
    }

    static bool validCIdent(const std::string& s) {
        if (s.empty()) return false;
        if (!(std::isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
        for (char c : s)
            if (!(std::isalnum((unsigned char)c) || c == '_')) return false;
        return true;
    }

    // 导出名用作函数名时的保留字/已被生成代码占用的标识符
    static bool reservedName(const std::string& s) {
        static const std::set<std::string> kw = {
            "auto", "break", "case", "char", "const", "continue", "default", "do", "double",
            "else", "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long",
            "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct",
            "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "bool",
            "true", "false", "main", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "eax", "ebx", "ecx", "edx",
            "esi", "edi", "ebp", "esp", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d",
            "r15d", "flags", "MEM", "RD1", "RD2", "RD4", "RD8", "PE_ADDR", "pe_ptr", "g_pe_image",
            "g_pe_orig", "g_pe_base", "g_pe_size", "entry_point", "init_apis", "resolve_api",
            "faithful_noop", "imp_indirect", "imp_unknown", "sub_unknown", "GetModuleHandleA",
            "LoadLibraryA", "GetProcAddress", "FaithfulFn", "HMODULE", "FARPROC"
        };
        return kw.count(s) != 0;
    }

    // These three helpers are declared explicitly in write(); calls to them keep
    // their original spelling and go straight to the real import, not a pointer.
    static bool directApi(const std::string& s) {
        return s == "GetModuleHandleA" || s == "LoadLibraryA" || s == "GetProcAddress";
    }

    static bool nameConflict(const std::string& s) {
        // MSVC intrinsics cannot be redefined (C2169); every real API keeps its
        // original spelling so generated calls read like ordinary C.
        static const std::set<std::string> intr = {
            "memcmp", "memcpy", "memmove", "memset",
            "strcat", "strcmp", "strcpy", "strlen", "strncat", "strncmp", "strncpy",
            "strchr", "strrchr", "strstr", "wcscat", "wcscmp", "wcscpy", "wcslen"
        };
        return intr.count(s) != 0;
    }

    std::string apiName(const std::string& raw) const {
        std::string r = trimStr(raw);
        if (r.empty()) return "imp_unknown";
        if (validCIdent(r)) {
            // 直接沿用原始 API 名，生成代码看起来就是普通 C 调用
            std::string n = nameConflict(r) ? "api_" + r : r;
            m_apiAlias[r] = n;
            return n;
        }
        auto it = m_apiAlias.find(r);
        if (it != m_apiAlias.end()) return it->second;
        std::string n = "imp_" + std::to_string(m_apiAliasNext++);
        m_apiAlias[r] = n;
        return n;
    }

    static uint64_t directTarget(const Insn& in) {
        if (in.opcount && in.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            return (uint64_t)((int64_t)in.addr + (int64_t)in.len + (int64_t)in.ops[0].imm.value.s);
        }
        return 0;
    }

    bool isJump(const Insn& in) const {
        return in.mnem == "jmp" || in.mnem == "ljmp" ||
               (!in.mnem.empty() && in.mnem[0] == 'j' && in.mnem != "jmp");
    }

    void collectFunction(uint64_t start, std::set<uint64_t>& done, Function& f) {
        std::set<int> seen;
        std::queue<int> q;
        auto it = m_addrToIdx.find(start);
        if (it == m_addrToIdx.end()) return;
        q.push(it->second);
        int guard = 0;
        while (!q.empty() && guard++ < 100000) {
            int i = q.front(); q.pop();
            if (seen.count(i)) continue;
            seen.insert(i);
            done.insert(m_all[i].addr);
            const Insn& in = m_all[i];
            f.insns.push_back(in);
            if (in.mnem == "ret" || in.mnem == "retf" || in.mnem == "iret" ||
                in.mnem == "hlt" || in.mnem == "ud2") continue;
            std::vector<uint64_t> nexts;
            if (isJump(in)) {
                uint64_t t = directTarget(in);
                if (t && m_addrToIdx.count(t)) nexts.push_back(t);
                if (in.mnem != "jmp" && in.mnem != "ljmp") {
                    uint64_t fa = in.addr + in.len;
                    if (m_addrToIdx.count(fa)) nexts.push_back(fa);
                }
            } else {
                uint64_t fa = in.addr + in.len;
                if (m_addrToIdx.count(fa)) nexts.push_back(fa);
            }
            for (uint64_t n : nexts) {
                int ni = m_addrToIdx[n];
                if (!seen.count(ni) && n > start) q.push(ni);
            }
        }
        std::sort(f.insns.begin(), f.insns.end(), [](const Insn& a, const Insn& b) {
            return a.addr < b.addr;
        });
    }

    void buildBlocks(Function& f) {
        int n = (int)f.insns.size();
        std::set<int> leaders;
        leaders.insert(0);
        auto idxOfAddr = [&](uint64_t a) -> int {
            for (int i = 0; i < n; ++i) if (f.insns[i].addr == a) return i;
            return -1;
        };
        for (int i = 0; i < n; ++i) {
            const Insn& in = f.insns[i];
            if (i > 0) {
                const Insn& prev = f.insns[i - 1];
                if (isJump(prev) || prev.mnem == "ret" || prev.mnem == "call") leaders.insert(i);
            }
            if (isJump(in)) {
                int t = idxOfAddr(directTarget(in));
                if (t >= 0) leaders.insert(t);
            }
        }
        std::vector<int> ls(leaders.begin(), leaders.end());
        for (size_t k = 0; k + 1 < ls.size(); ++k) {
            Block b;
            b.first = ls[k];
            b.last = ls[k + 1] - 1;
            f.blocks.push_back(b);
        }
        Block last;
        last.first = ls.back();
        last.last = n - 1;
        f.blocks.push_back(last);

        for (size_t k = 0; k < f.blocks.size(); ++k) {
            Block& b = f.blocks[k];
            const Insn& term = f.insns[b.last];
            if (term.mnem == "ret" || term.mnem == "retf" || term.mnem == "ud2" || term.mnem == "hlt") continue;
            if (isJump(term)) {
                uint64_t t = directTarget(term);
                int ti = -1;
                for (int i = 0; i < n; ++i) if (f.insns[i].addr == t) { ti = i; break; }
                b.isJcc = (term.mnem != "jmp" && term.mnem != "ljmp");
                if (ti >= 0) {
                    int bi = -1;
                    for (size_t j = 0; j < f.blocks.size(); ++j)
                        if (f.blocks[j].first <= ti && ti <= f.blocks[j].last) { bi = (int)j; break; }
                    if (bi >= 0) b.succ.push_back(bi);
                }
                if (b.isJcc && k + 1 < f.blocks.size()) b.succ.push_back((int)k + 1);
            } else {
                if (k + 1 < f.blocks.size()) b.succ.push_back((int)k + 1);
            }
        }
    }

    static std::string rdMacro(int bytes) {
        switch (bytes) {
            case 1: return "RD1";
            case 2: return "RD2";
            case 4: return "RD4";
            default: return "RD8";
        }
    }

    std::string slotName(int64_t off) const {
        if (off < 0) return "loc_" + hexN((uint64_t)(-off));
        int step = m_is64 ? 8 : 4;
        return "arg" + std::to_string((int)(off / step) + 1);
    }

    bool stackSlotOf(const ZydisDecodedOperand& op, State& st, int64_t& slot) const {
        int base = canonReg(op.mem.base);
        int idx = canonReg(op.mem.index);
        bool ok = false;
        int64_t s = 0;
        if (base >= 0 && base < 16 && st.regOffValid[base]) { s = st.regOff[base]; ok = true; }
        if (idx >= 0 && idx < 16 && st.regOffValid[idx]) {
            s += st.regOff[idx] * (int64_t)op.mem.scale; ok = true;
        }
        if (!ok) return false;
        slot = s + (int64_t)op.mem.disp.value;
        return true;
    }

    EP memExpr(const Insn& in, const ZydisDecodedOperand& op, State& st, Function& f) {
        int base = canonReg(op.mem.base);
        int idx = canonReg(op.mem.index);
        int64_t disp = (int64_t)op.mem.disp.value;
        int bytes = op.size ? op.size / 8 : (m_is64 ? 8 : 4);

        if (base == 16) {
            uint64_t target = (uint64_t)((int64_t)in.addr + (int64_t)in.len + disp);
            auto sit = m_strings.find(target);
            if (sit != m_strings.end()) { f.literals.insert(sit->second); return strLit("\"" + sit->second + "\""); }
            return var(rdMacro(bytes) + "(" + toHex(target) + ")");
        }

        bool stack = false;
        int64_t slot = 0;
        if (base >= 0 && base < 16 && st.regOffValid[base]) {
            slot = st.regOff[base]; stack = true;
        }
        if (idx >= 0 && idx < 16 && st.regOffValid[idx]) {
            slot += st.regOff[idx] * (int64_t)op.mem.scale;
            stack = true;
        }
        if (stack) {
            slot += disp;
            f.slotSize[slot] = std::max(f.slotSize.count(slot) ? f.slotSize[slot] : 0, bytes);
            auto ai = st.argAlias.find(slot);
            if (ai != st.argAlias.end()) return var(ai->second);
            // x64 下只有 rcx/rdx/r8/r9 的影子空间才算参数，其余正偏移只是栈槽
            if (slot >= 0 && m_is64) return var("stk_" + hexN((uint64_t)slot));
            std::string n = slotName(slot);
            if (slot >= 0) f.argNames.insert(n);
            return var(n);
        }
        std::string inside;
        if (base >= 0 && base < 16) inside = regName(base, m_is64);
        if (idx >= 0 && idx < 16) {
            if (!inside.empty()) inside += " + ";
            inside += regName(idx, m_is64) + "*" + std::to_string(op.mem.scale);
        }
        if (disp) inside += (disp > 0 ? " + " : " - ") + toHex((uint64_t)std::llabs(disp));
        if (startsWith(inside, " + ")) inside = inside.substr(3);
        if (inside.empty()) inside = toHex(0);
        return var(rdMacro(bytes) + "(" + inside + ")");
    }

    EP memAddress(const Insn& in, const ZydisDecodedOperand& op, State& st, Function& f) {
        int base = canonReg(op.mem.base);
        int idx = canonReg(op.mem.index);
        int64_t disp = (int64_t)op.mem.disp.value;
        if (base == 16) {
            uint64_t target = (uint64_t)((int64_t)in.addr + (int64_t)in.len + disp);
            return var("PE_ADDR(" + toHex(target) + ")");
        }
        bool stack = false;
        int64_t slot = 0;
        if (base >= 0 && base < 16 && st.regOffValid[base]) {
            slot = st.regOff[base]; stack = true;
        }
        if (idx >= 0 && idx < 16 && st.regOffValid[idx]) {
            slot += st.regOff[idx] * (int64_t)op.mem.scale;
            stack = true;
        }
        if (stack) {
            slot += disp;
            f.slotSize[slot] = std::max(f.slotSize.count(slot) ? f.slotSize[slot] : 0, 8);
            std::string n = slotName(slot);
            if (slot >= 0 && m_is64) n = "stk_" + hexN((uint64_t)slot);
            else if (slot >= 0) f.argNames.insert(n);
            return var("(uint64_t)(uintptr_t)&" + n);
        }
        std::string inside;
        if (base >= 0 && base < 16) inside = regName(base, m_is64);
        if (idx >= 0 && idx < 16) {
            if (!inside.empty()) inside += " + ";
            inside += regName(idx, m_is64) + "*" + std::to_string(op.mem.scale);
        }
        if (disp) inside += (disp > 0 ? " + " : " - ") + toHex((uint64_t)std::llabs(disp));
        if (startsWith(inside, " + ")) inside = inside.substr(3);
        if (inside.empty()) inside = "0";
        return var("(uint64_t)(uintptr_t)(" + inside + ")");
    }

    EP valueOf(const Insn& in, const ZydisDecodedOperand& op, State& st, Function& f) {
        switch (op.type) {
            case ZYDIS_OPERAND_TYPE_REGISTER: {
                int r = canonReg(op.reg.value);
                return r >= 0 && r < 17 ? st.reg[r] : unk("reg");
            }
            case ZYDIS_OPERAND_TYPE_IMMEDIATE:
                return cnst(op.imm.value.u);
            case ZYDIS_OPERAND_TYPE_MEMORY:
                return memExpr(in, op, st, f);
            default:
                return unk("op");
        }
    }

    static BO arithOp(const std::string& m) {
        if (m == "add") return BO::Add;
        if (m == "sub") return BO::Sub;
        if (m == "imul") return BO::Mul;
        if (m == "and") return BO::And;
        if (m == "or") return BO::Or;
        if (m == "xor") return BO::Xor;
        if (m == "shl" || m == "sal") return BO::Shl;
        if (m == "shr") return BO::Shr;
        if (m == "sar") return BO::Sar;
        return BO::Add;
    }

    static BO condOp(const std::string& m) {
        if (m == "je" || m == "jz" || m == "sete" || m == "setz" || m == "cmove" || m == "cmovz") return BO::Eq;
        if (m == "jne" || m == "jnz" || m == "setne" || m == "setnz" || m == "cmovne" || m == "cmovnz") return BO::Ne;
        if (m == "jl" || m == "jnge" || m == "jb" || m == "jnae" || m == "jc" ||
            m == "setl" || m == "setb" || m == "cmovl" || m == "cmovb") return BO::Lt;
        if (m == "jge" || m == "jnl" || m == "jae" || m == "jnb" || m == "jnc" ||
            m == "setge" || m == "setae" || m == "cmovge" || m == "cmovae") return BO::Ge;
        if (m == "jg" || m == "jnle" || m == "ja" || m == "jnbe" ||
            m == "setg" || m == "seta" || m == "cmovg" || m == "cmova") return BO::Gt;
        if (m == "jle" || m == "jng" || m == "jbe" || m == "jna" ||
            m == "setle" || m == "setbe" || m == "cmovle" || m == "cmovbe") return BO::Le;
        return BO::Ne;
    }

    static EP condition(const std::string& m, State& st) {
        EP a = st.cmpA ? st.cmpA : var("flags");
        EP b = st.cmpB ? st.cmpB : cnst(0);
        if (m == "js" || m == "sets") return bin(BO::Lt, a, cnst(0));
        if (m == "jns" || m == "setns") return bin(BO::Ge, a, cnst(0));
        BO o = condOp(m);
        return bin(o, a, b);
    }

    std::string apiArg(int i, const EP& e, const ApiSig* sig) const {
        if (sig && i < (int)sig->params.size() && sig->params[i].isString) {
            if (e->kind == EK::Str) return e->s;
            if (startsWith(exprStr(e), "&")) return "(const char*)" + exprStr(e);
            return "(const char*)&MEM(" + exprStr(e) + ")";
        }
        if (sig && i < (int)sig->params.size()) return "(" + sig->params[i].type + ")" + exprStr(e);
        return exprStr(e);
    }

    void lift(const Insn& in, State& st, Function& f, Block& b) {
        const std::string& m = in.mnem;
        auto op = [&](int i) -> const ZydisDecodedOperand& { return in.ops[i]; };
        auto setReg = [&](int r, EP v) {
            if (r >= 0 && r < 17) st.reg[r] = v;
        };
        auto store = [&](const ZydisDecodedOperand& dst, EP v) {
            if (dst.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                int r = canonReg(dst.reg.value);
                setReg(r, v);
                if (m == "lea" && op(1).type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    int base = canonReg(op(1).mem.base);
                    if (r >= 0 && base >= 0 && base < 16 && st.regOffValid[base]) {
                        st.regOffValid[r] = true;
                        st.regOff[r] = st.regOff[base] + (int64_t)op(1).mem.disp.value;
                    }
                }
            } else if (dst.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                int64_t homeSlot = 0;
                if (m_is64 && stackSlotOf(dst, st, homeSlot) && homeSlot >= 0) {
                    int argRegs[4] = {1, 2, 8, 9};
                    for (int k = 0; k < 4; ++k) {
                        if (exprStr(v) == regName(argRegs[k], true)) {
                            std::string alias = "arg" + std::to_string(k + 1);
                            st.argAlias[homeSlot] = alias;
                            f.argNames.insert(alias);
                            return;
                        }
                    }
                }
                EP addr = memExpr(in, dst, st, f);
                if (addr->kind == EK::Var && startsWith(addr->s, "loc_")) {
                    st.slot[-(int64_t)parseHexInt(addr->s.substr(4))] = v;
                    b.stmts.push_back("    " + addr->s + " = " + exprStr(v) + ";");
                } else if (addr->kind == EK::Var && startsWith(addr->s, "arg") &&
                           addr->s.size() > 3 && std::isdigit((unsigned char)addr->s[3])) {
                    // x64 shadow space / x86 frame args: suppress plain register homing
                    int ai = std::atoi(addr->s.c_str() + 3);
                    bool homing = false;
                    if (m_is64 && ai >= 1 && ai <= 4) {
                        int argRegs[4] = {1, 2, 8, 9};
                        homing = (exprStr(v) == regName(argRegs[ai - 1], true));
                    }
                    if (!homing) b.stmts.push_back("    " + addr->s + " = " + exprStr(v) + ";");
                } else {
                    b.stmts.push_back("    " + addr->s + " = " + exprStr(v) + ";");
                }
            }
        };

        if (m.empty() || m == "nop" || m == "endbr64" || m == "endbr32" ||
            m == "cld" || m == "std" || m == "wait" || m == "clc" || m == "stc") return;

        if (m == "push" || m == "pushf" || m == "pushfq") {
            int w = m_is64 ? 8 : 4;
            st.rsp -= w;
            st.regOffValid[4] = true;
            st.regOff[4] = st.rsp;
            EP v = in.opcount ? valueOf(in, op(0), st, f) : cnst(0);
            st.slot[st.rsp] = v;
            return;
        }
        if (m == "pop" || m == "popf" || m == "popfq") {
            EP v = cnst(0);
            auto it = st.slot.find(st.rsp);
            if (it != st.slot.end()) v = it->second;
            int w = m_is64 ? 8 : 4;
            st.rsp += w;
            st.regOffValid[4] = true;
            st.regOff[4] = st.rsp;
            if (in.opcount) setReg(canonReg(op(0).reg.value), v);
            return;
        }
        if (m == "leave") {
            int rbp = 5;
            int64_t frame = st.regOffValid[rbp] ? st.regOff[rbp] : 0;
            st.rsp = frame;
            st.regOffValid[4] = true;
            st.regOff[4] = st.rsp;
            auto it = st.slot.find(st.rsp);
            setReg(rbp, it == st.slot.end() ? var(regName(rbp, m_is64)) : it->second);
            st.rsp += m_is64 ? 8 : 4;
            st.regOff[4] = st.rsp;
            return;
        }
        if (m == "mov" || m == "movabs" || m == "movzx" || m == "movsx" ||
            m == "movsxd" || m == "movs" || m == "movzb" || m == "movzw") {
            if (in.opcount < 2) return;
            EP v = valueOf(in, op(1), st, f);
            if ((m == "movzx" || m == "movzb" || m == "movzw") && v->kind == EK::Const) {
                v = cnst(v->c & ((op(1).size >= 16) ? 0xFFFFULL : 0xFFULL));
            }
            store(op(0), v);
            if (op(0).type == ZYDIS_OPERAND_TYPE_REGISTER && in.opcount >= 2 &&
                op(1).type == ZYDIS_OPERAND_TYPE_REGISTER &&
                canonReg(op(1).reg.value) == 4 && st.regOffValid[4]) {
                int d = canonReg(op(0).reg.value);
                if (d >= 0 && d < 16) { st.regOffValid[d] = true; st.regOff[d] = st.rsp; }
            }
            return;
        }
        if (m == "lea") {
            if (in.opcount < 2) return;
            EP v = memAddress(in, op(1), st, f);
            store(op(0), v);
            return;
        }
        if (m == "add" || m == "sub" || m == "and" || m == "or" || m == "xor" ||
            m == "shl" || m == "sal" || m == "shr" || m == "sar" || m == "imul") {
            if (in.opcount < 2) return;
            BO o = arithOp(m);
            EP lhs = valueOf(in, op(0), st, f);
            EP rhs = valueOf(in, op(1), st, f);
            EP res = bin(o, lhs, rhs);
            store(op(0), res);
            int r = op(0).type == ZYDIS_OPERAND_TYPE_REGISTER ? canonReg(op(0).reg.value) : -1;
            if (r >= 0 && r < 16 && st.regOffValid[r]) {
                if (m == "add" && op(1).type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    st.regOff[r] += (int64_t)op(1).imm.value.s;
                else if (m == "sub" && op(1).type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    st.regOff[r] -= (int64_t)op(1).imm.value.s;
                else st.regOffValid[r] = false;
                if (r == 4) { st.rsp = st.regOff[4]; }
            }
            return;
        }
        if (m == "inc" || m == "dec" || m == "neg" || m == "not") {
            if (!in.opcount) return;
            EP v = valueOf(in, op(0), st, f);
            EP r = (m == "inc") ? bin(BO::Add, v, cnst(1))
                 : (m == "dec") ? bin(BO::Sub, v, cnst(1))
                 : (m == "neg") ? unary("-", v) : unary("~", v);
            store(op(0), r);
            return;
        }
        if (m == "cmp" || m == "test") {
            if (in.opcount < 2) return;
            EP a = valueOf(in, op(0), st, f);
            EP c = valueOf(in, op(1), st, f);
            st.cmpA = a;
            st.cmpB = (m == "test") ? cnst(0) : c;
            return;
        }
        if (startsWith(m, "set") && m.size() > 3) {
            if (in.opcount) setReg(canonReg(op(0).reg.value), condition(m, st));
            return;
        }
        if (startsWith(m, "cmov") && in.opcount >= 2) {
            EP c = condition(m, st);
            EP a = valueOf(in, op(0), st, f);
            EP d = valueOf(in, op(1), st, f);
            setReg(canonReg(op(0).reg.value),
                   var("(" + exprStr(c) + " ? " + exprStr(d) + " : " + exprStr(a) + ")"));
            return;
        }
        if (m == "mul" || m == "imul" || m == "div" || m == "idiv") {
            if (in.opcount) {
                EP a = valueOf(in, op(0), st, f);
                int rax = 0;
                BO o = (m == "div" || m == "idiv") ? BO::Div : BO::Mul;
                setReg(rax, bin(o, st.reg[rax], a));
                b.stmts.push_back("    " + std::string(regName(rax, m_is64)) + " = " + exprStr(st.reg[rax]) + ";");
            }
            return;
        }
        if (m == "call" || m == "lcall") {
            std::string name;
            const ApiSig* sig = nullptr;
            ApiSig tmp;
            uint64_t callTarget = 0;
            if (in.opcount) {
                const auto& c = op(0);
                if (c.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    uint64_t t = directTarget(in);
                    callTarget = t;
                    auto fn = m_funcName.find(t);
                    name = (fn != m_funcName.end()) ? fn->second : "sub_" + hexN(t);
                } else if (c.type == ZYDIS_OPERAND_TYPE_MEMORY && canonReg(c.mem.base) == 16) {
                    uint64_t t = (uint64_t)((int64_t)in.addr + (int64_t)in.len + (int64_t)c.mem.disp.value);
                    name = apiName(m_imports.nameAt(t));
                    if (name == "imp_unknown") {
                        auto sit = m_strings.find(t);
                        name = (sit != m_strings.end()) ? apiName(sit->second) : "sub_" + hexN(t);
                    }
                    if (m_api.get(name, tmp)) { sig = &tmp; m_usedApis.insert(name); }
                } else {
                    name = "imp_indirect";  // 间接调用统一用桩函数，保证输出是合法 C
                }
            }
            if (name.empty()) name = "sub_unknown";
            if (name != "imp_indirect" && name != "imp_unknown" && name != "sub_unknown")
                f.callees.insert(name);
            std::vector<EP> args;
            if (m_is64) {
                int regs[4] = {1, 2, 8, 9};
                for (int r : regs) {
                    std::string s = exprStr(st.reg[r]);
                    if (s != regName(r, true)) args.push_back(st.reg[r]);
                }
                int64_t base = st.rsp + 32;
                for (int i = 0; i < 4; ++i) {
                    auto it = st.slot.find(base + 8 * i);
                    if (it != st.slot.end()) args.push_back(it->second);
                }
            } else {
                for (int i = 0; i < 8; ++i) {
                    auto it = st.slot.find(st.rsp + 4 * i);
                    if (it == st.slot.end()) break;
                    args.push_back(it->second);
                }
            }
            // 按已知签名 / 被调函数实际参数个数裁剪，去掉尾部的“原样寄存器”噪音
            size_t want = args.size();
            if (sig && sig->params.size() < want) want = sig->params.size();
            else if (!sig && callTarget && m_funcArgCount.count(callTarget)) {
                int c = m_funcArgCount[callTarget];
                if (c >= 0 && (size_t)c < want) want = (size_t)c;
            }
            if (!sig) {
                auto plainReg = [&](const EP& e) {
                    if (!e || e->kind != EK::Var) return false;
                    for (int r = 0; r < 16; ++r) if (e->s == regName(r, m_is64)) return true;
                    return false;
                };
                while (want > 0 && plainReg(args[want - 1])) --want;
            }
            args.resize(want);
            // faithful 模式下函数指针至少需要一个实参（int64_t a0, ...）
            if (m_faithful && args.empty()) args.push_back(cnst(0));
            std::vector<std::string> as;
            for (size_t i = 0; i < args.size(); ++i) as.push_back(apiArg((int)i, args[i], sig));
            // 调用结果只写一次到 rax/eax，后续统一引用该寄存器，避免重复展开调用表达式
            std::string line = "    " + std::string(regName(0, m_is64)) + " = " + name + "(";
            for (size_t i = 0; i < as.size(); ++i) { if (i) line += ", "; line += as[i]; }
            line += ");";
            b.stmts.push_back(line);
            setReg(0, var(regName(0, m_is64)));
            for (int r : {1, 2, 8, 9}) if (r < 17) setReg(r, var(regName(r, m_is64)));
            return;
        }
        if (m == "ret" || m == "retf") {
            EP v = st.reg[0];
            std::string re = exprStr(v);
            if (re == regName(0, m_is64)) {
                b.stmts.push_back("    return;");
                return;
            }
            // 若前面刚写过 rax = <同一表达式>，用 return 取代它，避免重复调用
            std::string prefix = std::string(regName(0, m_is64)) + " = ";
            for (auto it = b.stmts.begin(); it != b.stmts.end(); ++it) {
                std::string t = trimStr(*it);
                if (startsWith(t, prefix) && t.size() > prefix.size() &&
                    t.substr(prefix.size(), t.size() - prefix.size() - 1) == re) {
                    b.stmts.erase(it);
                    break;
                }
            }
            b.stmts.push_back("    return " + re + ";");
            return;
        }
        if (isJump(in)) return;

        // 未识别指令：默认静默，只在 -verbose 下保留注释
        if (m_verbose) b.stmts.push_back("    // " + in.text);
        if (in.opcount && op(0).type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int r = canonReg(op(0).reg.value);
            if (r >= 0 && r < 17) setReg(r, unk(regName(r, m_is64)));
        }
    }

    static uint64_t parseHexInt(const std::string& s) {
        return strtoull(s.c_str(), nullptr, 16);
    }

    void dataflow(Function& f) {
        int n = (int)f.blocks.size();
        std::vector<State> in(n), out(n);
        std::vector<std::vector<std::string>> stmts(n);
        std::vector<std::string> conds(n);
        State entry = initialState(m_is64);
        if (!f.insns.empty() && m_called.count(f.start)) {
            int ac = 0;
            for (int r : {1, 2, 8, 9}) if (exprStr(entry.reg[r]) != regName(r, true)) ++ac;
            f.argCount = std::max(1, ac);
        }
        std::queue<int> q;
        in[0] = entry;
        q.push(0);
        int guard = 0;
        while (!q.empty() && guard++ < 100000) {
            int bi = q.front(); q.pop();
            Block& b = f.blocks[bi];
            State cur = in[bi];
            std::vector<std::string> ss;
            for (int i = b.first; i <= b.last; ++i) lift(f.insns[i], cur, f, b);
            ss = b.stmts;
            b.stmts.clear();
            out[bi] = cur;
            stmts[bi] = ss;
            if (b.isJcc) conds[bi] = exprStr(condition(f.insns[b.last].mnem, cur));
            for (int s : b.succ) {
                State merged = mergeState(in[s], cur, m_is64);
                if (stateChanged(in[s], merged)) {
                    in[s] = merged;
                    q.push(s);
                }
            }
        }
        for (int i = 0; i < n; ++i) {
            f.blocks[i].stmts = stmts[i];
            f.blocks[i].cond = conds[i];
        }
    }

    std::vector<std::vector<char>> dominators(const Function& f) const {
        int n = (int)f.blocks.size();
        std::vector<std::vector<char>> dom(n, std::vector<char>(n, 1));
        for (int i = 1; i < n; ++i) dom[i][0] = 0;
        bool changed = true;
        while (changed) {
            changed = false;
            for (int i = 1; i < n; ++i) {
                std::vector<char> nd(n, 1);
                bool first = true;
                for (int j = 0; j < n; ++j) {
                    bool all = true;
                    for (int p = 0; p < n; ++p) {
                        if (p == i) continue;
                        bool isPred = false;
                        for (int s : f.blocks[p].succ) if (s == i) isPred = true;
                        if (isPred && !dom[p][j]) { all = false; break; }
                    }
                    bool val = (j == i) || all;
                    if (first) { nd = std::vector<char>(n, 1); first = false; }
                    nd[j] = val;
                }
                nd[i] = 1;
                if (nd != dom[i]) { dom[i] = nd; changed = true; }
            }
        }
        return dom;
    }

    static bool reaches(const Function& f, int from, int to, std::set<int>& seen) {
        if (from == to) return true;
        if (seen.count(from)) return false;
        seen.insert(from);
        for (int s : f.blocks[from].succ) if (reaches(f, s, to, seen)) return true;
        return false;
    }

    int findMerge(const Function& f, int a, int b) const {
        if (a < 0 || b < 0) return -1;
        auto dist = [&](int st) {
            std::vector<int> d(f.blocks.size(), -1);
            std::queue<int> q;
            d[st] = 0; q.push(st);
            while (!q.empty()) {
                int x = q.front(); q.pop();
                for (int s : f.blocks[x].succ) if (d[s] < 0) { d[s] = d[x] + 1; q.push(s); }
            }
            return d;
        };
        auto da = dist(a), db = dist(b);
        int best = -1, bestSum = 1 << 28;
        for (size_t i = 0; i < f.blocks.size(); ++i) {
            if ((int)i == a || (int)i == b) continue;
            if (da[i] < 0 || db[i] < 0) continue;
            int sum = da[i] + db[i];
            if (sum < bestSum) { bestSum = sum; best = (int)i; }
        }
        return best;
    }

    void emitRegion(const Function& f, int b, int stop, std::set<int>& done,
                    std::set<int>& loopDone, int indent, std::string& out) {
        std::string ind(indent * 4, ' ');
        std::set<int> labelTargets;
        for (const auto& blk0 : f.blocks)
            for (int s : blk0.succ) labelTargets.insert(s);
        int guard = 0;
        while (b >= 0 && b != stop && !done.count(b) && guard++ < 10000) {
            done.insert(b);
            const Block& blk = f.blocks[b];
            bool labeled = labelTargets.count(b) != 0;
            if (labeled) {
                out += ind + "L_" + toHex(f.insns[blk.first].addr) + ": ;\n";
            } else if (m_verbose) {
                out += ind + "// " + toHex(f.insns[blk.first].addr) + "\n";
            }
            for (const auto& s : blk.stmts) out += ind + trimStr(s) + "\n";

            // 循环识别：回溯边 header <- latch
            if (!loopDone.count(b) && blk.succ.size() == 2) {
                int body = -1, exit = -1;
                for (int s : blk.succ) {
                    std::set<int> seen;
                    if (reaches(f, s, b, seen)) body = s;
                    else exit = s;
                }
                if (body >= 0 && exit >= 0) {
                    loopDone.insert(b);
                    out += ind + "while (" + (blk.cond.empty() ? "1" : blk.cond) + ") {\n";
                    emitRegion(f, body, b, done, loopDone, indent + 1, out);
                    out += ind + "}\n";
                    b = exit;
                    continue;
                }
            }
            if (blk.succ.empty()) return;
            if (blk.succ.size() == 1) { b = blk.succ[0]; continue; }
            int t = blk.succ[0], fa = blk.succ[1];
            int m = findMerge(f, t, fa);
            if (m >= 0 && m != t && m != fa) {
                out += ind + "if (" + (blk.cond.empty() ? "1" : blk.cond) + ") {\n";
                emitRegion(f, t, m, done, loopDone, indent + 1, out);
                out += ind + "} else {\n";
                emitRegion(f, fa, m, done, loopDone, indent + 1, out);
                out += ind + "}\n";
                b = m;
            } else {
                // 找不到汇合点：保留 goto，但继续输出两个分支，避免函数被截断
                out += ind + "if (" + (blk.cond.empty() ? "1" : blk.cond) + ") {\n";
                out += ind + "    goto L_" + toHex(f.insns[f.blocks[t].first].addr) + ";\n";
                out += ind + "} else {\n";
                out += ind + "    goto L_" + toHex(f.insns[f.blocks[fa].first].addr) + ";\n";
                out += ind + "}\n";
                emitRegion(f, t, -1, done, loopDone, indent, out);
                emitRegion(f, fa, -1, done, loopDone, indent, out);
                return;
            }
        }
    }

    // 生成后做一轮“排版清理”：去掉无用标签、空分支，反转空 then 的 if
    static std::string tidyBody(std::string s) {
        std::set<std::string> usedLabels;
        size_t p = 0;
        while ((p = s.find("goto ", p)) != std::string::npos) {
            size_t q = p + 5;
            while (q < s.size() && (s[q] == ' ' || s[q] == '\t')) ++q;
            if (q < s.size() && s[q] == 'L') {
                size_t r = q;
                while (r < s.size() && s[r] != ';' && s[r] != '\n') ++r;
                usedLabels.insert(s.substr(q, r - q));
            }
            p = q;
        }
        std::istringstream is(s);
        std::string line, out;
        while (std::getline(is, line)) {
            std::string t = trimStr(line);
            if (startsWith(t, "L_") && t.find(':') != std::string::npos) {
                std::string lab = t.substr(0, t.find(':'));
                if (!usedLabels.count(lab)) continue;
            }
            out += line + "\n";
        }
        s = out;

        // goto-only 的 if/else 折叠成单行
        std::istringstream is2(s);
        std::vector<std::string> lines;
        while (std::getline(is2, line)) lines.push_back(line);
        out.clear();
        for (size_t i = 0; i < lines.size(); ++i) {
            std::string t = trimStr(lines[i]);
            if (startsWith(t, "if (") && t.size() > 4 && t.back() == '{' && i + 4 < lines.size()) {
                std::string g1 = trimStr(lines[i + 1]);
                std::string mid = trimStr(lines[i + 2]);
                std::string g2 = trimStr(lines[i + 3]);
                std::string end = trimStr(lines[i + 4]);
                if (startsWith(g1, "goto ") && startsWith(mid, "} else {") &&
                    startsWith(g2, "goto ") && end == "}") {
                    std::string indent = lines[i].substr(0, lines[i].find_first_not_of(" \t"));
                    std::string head = t.substr(0, t.size() - 1);
                    while (!head.empty() && head.back() == ' ') head.pop_back();
                    out += indent + head + " " + g1 + " else " + g2 + "\n";
                    i += 4;
                    continue;
                }
            }
            out += lines[i] + "\n";
        }
        s = out;

        for (int iter = 0; iter < 200; ++iter) {
            size_t pos = s.find(") {\n");
            if (pos == std::string::npos) break;
            size_t stIf = s.rfind("if (", pos);
            size_t stWhile = s.rfind("while (", pos);
            if (stIf == std::string::npos ||
                (stWhile != std::string::npos && stWhile > stIf)) { pos += 4; continue; }
            size_t q = s.find("} else {", pos + 4);
            if (q == std::string::npos) { pos += 4; continue; }
            if (!trimStr(s.substr(pos + 4, q - (pos + 4))).empty()) { pos += 4; continue; }
            std::string cond = s.substr(stIf + 4, pos - (stIf + 4));
            s.replace(stIf, q + 8 - stIf, "if (!(" + cond + ")) {");
        }

        for (int iter = 0; iter < 200; ++iter) {
            size_t q = s.find("} else {\n");
            if (q == std::string::npos) break;
            size_t r = q + 9;
            while (r < s.size() && (s[r] == ' ' || s[r] == '\t' || s[r] == '\n')) ++r;
            if (r >= s.size() || s[r] != '}') break;
            s.replace(q, r - q + 1, "}\n");
        }

        size_t search = 0;
        for (int iter = 0; iter < 500; ++iter) {
            size_t a = s.find("if (", search);
            size_t w = s.find("while (", search);
            size_t st = (a == std::string::npos) ? w
                      : ((w == std::string::npos) ? a : std::min(a, w));
            if (st == std::string::npos) break;
            size_t b = s.find(") {\n", st);
            if (b == std::string::npos) break;
            size_t r = b + 4;
            while (r < s.size() && (s[r] == ' ' || s[r] == '\t' || s[r] == '\n')) ++r;
            if (r < s.size() && s[r] == '}') {
                size_t after = r + 1;
                while (after < s.size() && (s[after] == ' ' || s[after] == '\t' ||
                                            s[after] == '\n' || s[after] == '\r')) ++after;
                if (startsWith(s.substr(after), "else")) { search = b + 4; continue; }
                size_t ls = s.rfind('\n', st);
                ls = (ls == std::string::npos) ? 0 : ls + 1;
                s.erase(ls, r + 1 - ls);
                search = ls;
            } else {
                search = b + 4;
            }
        }
        return s;
    }

    void emitBody(Function& f) {
        std::stringstream ss;
        // 条件表达式也要参与声明收集（例如 if (s_38 == 0)）
        std::vector<std::string> texts;
        for (const auto& b : f.blocks) {
            texts.insert(texts.end(), b.stmts.begin(), b.stmts.end());
            if (!b.cond.empty()) texts.push_back(b.cond);
        }
        std::set<std::string> locals;
        const char* prefixes[2] = {"loc_", "stk_"};
        for (const auto& s : texts)
            for (const char* pfx : prefixes) {
                size_t plen = std::strlen(pfx);
                size_t p = 0;
                while ((p = s.find(pfx, p)) != std::string::npos) {
                    size_t q = p + plen;
                    while (q < s.size() && std::isxdigit((unsigned char)s[q])) ++q;
                    if (q > p + plen) locals.insert(s.substr(p, q - p));
                    p = q;
                }
            }
        std::map<int, std::string> argMap;
        for (const auto& n : f.argNames) {
            if (startsWith(n, "arg") && n.size() > 3 && std::isdigit((unsigned char)n[3]))
                argMap[std::atoi(n.c_str() + 3)] = n;
        }
        for (const auto& s : texts)
            for (size_t i = 0; i + 3 < s.size(); ++i) {
                if (!(s[i] == 'a' && s[i + 1] == 'r' && s[i + 2] == 'g' &&
                      std::isdigit((unsigned char)s[i + 3]))) continue;
                if (i > 0 && (std::isalnum((unsigned char)s[i - 1]) || s[i - 1] == '_')) continue;
                size_t q = i + 3;
                while (q < s.size() && std::isdigit((unsigned char)s[q])) ++q;
                int idx = std::atoi(s.c_str() + i + 3);
                if (idx > 0 && idx < 100) argMap[idx] = "arg" + std::to_string(idx);
                i = q - 1;
            }
        if (argMap.empty() && f.name == "entry_point") {
            for (int i = 1; i <= 4; ++i) argMap[i] = "arg" + std::to_string(i);
        }
        // C 的空参数列表可接受任意实参，避免调用/定义参数个数不一致导致无法编译
        std::string decl = "int64_t " + f.name + "()";
        f.decl = decl;

        ss << "// " << f.name << " at " << toHex(f.start)
           << " (" << f.insns.size() << " instructions)\n";
        if (!f.callees.empty()) {
            std::string cs;
            size_t n = 0;
            for (const auto& s : f.callees) {
                if (n == 12) { cs += ", ..."; break; }
                if (n) cs += ", ";
                cs += s;
                ++n;
            }
            ss << "// calls: " << cs << "\n";
        }
        if (!f.literals.empty()) {
            std::string ls;
            size_t n = 0;
            for (const auto& s : f.literals) {
                if (n == 6) { ls += " | ..."; break; }
                std::string t = s;
                if (t.size() > 48) t = t.substr(0, 48) + "...";
                for (char& c : t)
                    if (c == '\n' || c == '\r' || c == '\t') c = ' ';
                if (n) ls += " | ";
                ls += "\"" + t + "\"";
                ++n;
            }
            ss << "// strings: " << ls << "\n";
        }
        ss << decl << " {\n";
        for (const auto& kv : argMap)
            ss << "    int64_t " << kv.second << " = 0;\n";
        for (const auto& l : locals) ss << "    int64_t " << l << " = 0;\n";
        std::set<int> done, loopDone;
        std::string body;
        emitRegion(f, 0, -1, done, loopDone, 1, body);
        ss << tidyBody(body) << "}\n";
        f.code = ss.str();
    }

    std::set<std::string> m_usedApis;
};

// ===========================================================================
// 主程序
// ===========================================================================
int main(int argc, char* argv[]) {
    auto printHelp = [](const char* exe) {
        std::printf("MiniDecompiler - pseudo C decompiler based on Zydis 4.0\n\n");
        std::printf("Usage: %s -help | %s -f <in> -c <out>\n\n", exe, exe);
        std::printf("Options:\n");
        std::printf("  -help       show this help\n");
        std::printf("  -f <in>     PE/EXE file to analyze\n");
        std::printf("  -c <out>    output pseudo C file\n");
    };

    std::string inPath, outPath;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-help") { printHelp(argv[0]); return 0; }
        if (a == "-f" && i + 1 < argc) inPath = argv[++i];
        else if (a == "-c" && i + 1 < argc) outPath = argv[++i];
        else {
            std::printf("Error: unknown option or missing value: %s. Use -help.\n", a.c_str());
            return 1;
        }
    }
    if (inPath.empty() || outPath.empty()) {
        std::printf("Error: missing -f or -c. Use -help.\n");
        return 1;
    }

    std::ifstream file(inPath, std::ios::binary | std::ios::ate);
    if (!file) { std::printf("Error: cannot open input file.\n"); return 1; }
    size_t fsize = (size_t)file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(fsize);
    if (fsize) file.read(reinterpret_cast<char*>(data.data()), fsize);
    file.close();

    if (fsize < sizeof(IMAGE_DOS_HEADER) || data[0] != 'M' || data[1] != 'Z') {
        std::printf("Error: input is not a PE file.\n");
        return 1;
    }
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > fsize) {
        std::printf("Error: invalid PE header.\n");
        return 1;
    }
    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { std::printf("Error: invalid PE signature.\n"); return 1; }

    bool is64 = nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    uint64_t imageBase = is64
        ? reinterpret_cast<const IMAGE_NT_HEADERS64*>(nt)->OptionalHeader.ImageBase
        : reinterpret_cast<const IMAGE_NT_HEADERS32*>(nt)->OptionalHeader.ImageBase;
    uint64_t entryRva = nt->OptionalHeader.AddressOfEntryPoint;
    uint64_t entry = imageBase + entryRva;

    uint32_t textSize = 0;
    const uint8_t* text = rvaToPtr(data, nt->OptionalHeader.BaseOfCode, &textSize);
    if (!text) {
        auto sec = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (std::strncmp(reinterpret_cast<const char*>(sec[i].Name), ".text", 5) == 0) {
                text = data.data() + sec[i].PointerToRawData;
                textSize = sec[i].SizeOfRawData;
                entry = imageBase + sec[i].VirtualAddress + entryRva;
                break;
            }
        }
    }
    if (!text) { std::printf("Error: no code section found.\n"); return 1; }

    ImportResolver imports;
    imports.load(data, imageBase, is64);
    ApiDb api;
    Decompiler dec(is64, imageBase, imports, api);
    dec.setOptions(false, false, true);
    dec.loadStrings(data);
    auto insns = dec.decode(std::vector<uint8_t>(text, text + textSize), imageBase + nt->OptionalHeader.BaseOfCode);
    dec.analyze(insns, entry);
    dec.write(outPath);

    std::printf("[SUCCESS] %zu instructions decoded, output: %s\n",
                insns.size(), outPath.c_str());
    return 0;
}
