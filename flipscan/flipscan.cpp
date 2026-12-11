// flipscan: exhaustive single-bit-flip analysis of a raw DEFLATE stream.
//
// For every bit i of the stream r, decide what zlib's raw inflater does with
// r XOR e_i, and, when the result is a complete stream with the expected
// length N, report the CRC-32 of its output. Multi-block, stored, fixed and
// dynamic blocks are all handled.
//
// Speed comes from two facts.
//  1. DEFLATE parsing never depends on output byte values. Once the flipped
//     decode reaches the start of an original token of the same block (or an
//     original block header) the rest of the parse is identical, shifted only
//     in output position by delta. Validity is then decided by precomputed
//     suffix data (distance slack, final position, length).
//  2. When delta = 0 the output differs from the base only in the small
//     re-decoded region and in bytes that copy (transitively) from it. The
//     CRC change is linear: sum_j table[E(j)] (x) W[j], where W[j] collects
//     x^(8(N-1-k)) over j and all its descendants in the copy forest.
// Flips that never resynchronise are decoded to the end.
#include <zlib.h>

#include <algorithm>
#include <atomic>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fs {

enum : uint8_t { C_VALID = 0, C_SAME = 1, C_ERROR = 2, C_TRUNC = 3, C_TRAIL = 4, C_LENGTH = 5 };
enum : uint8_t {
    R_FLAGS = 0, R_DYNHDR, R_STHDR, R_STDATA, R_LIT, R_LENC, R_LENX, R_DISTC, R_DISTX,
    R_EOB, R_PAD, R_BEYOND, R_ERRTOK, R_COUNT
};
static const char* CLS[] = {"valid", "same", "error", "trunc", "trail", "length"};
static const char* ROLE[] = {"flags", "dyn_header", "stored_header", "stored_data", "literal",
                             "length_code", "length_extra", "dist_code", "dist_extra", "eob",
                             "final_pad", "beyond_end", "error_token"};

struct FBits {
    const uint8_t* b;
    int64_t end;
    int64_t f1 = -1, f2 = -1;
    inline uint32_t peek(int64_t pos, int w) const {
        const uint8_t* p = b + (pos >> 3);
        uint32_t word = uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 |
                        uint32_t(p[3]) << 24;
        const int64_t base = pos & ~int64_t(7);
        uint64_t d1 = uint64_t(f1 - base), d2 = uint64_t(f2 - base);
        if (d1 < 32) word ^= 1u << d1;
        if (d2 < 32) word ^= 1u << d2;
        return w ? (word >> (pos & 7)) & ((1u << w) - 1) : 0;
    }
};

struct Alphabet {
    int width = 0;
    std::vector<uint16_t> lut;  // symbol | length << 9 ; 0 = invalid
    // zlib inflate_table semantics: over-subscribed always fails; incomplete
    // fails for CODES and for LENS/DISTS unless the longest code has length 1.
    bool build(const uint8_t* len, int n, bool codes) {
        int count[16] = {0}, mx = 0;
        for (int i = 0; i < n; ++i) {
            if (len[i] > 15) return false;
            if (len[i]) { ++count[len[i]]; mx = std::max<int>(mx, len[i]); }
        }
        if (mx == 0) { width = 0; lut.assign(1, 0); return !codes; }
        int left = 1;
        for (int l = 1; l <= 15; ++l) { left <<= 1; left -= count[l]; if (left < 0) return false; }
        if (left > 0 && (codes || mx != 1)) return false;
        int next[16] = {0}, code = 0;
        for (int l = 1; l <= 15; ++l) { code = (code + count[l - 1]) << 1; next[l] = code; }
        next[0] = 0;
        width = mx;
        lut.assign(size_t(1) << width, 0);
        for (int s = 0; s < n; ++s) {
            int l = len[s];
            if (!l) continue;
            int c = next[l]++, rev = 0;
            for (int i = 0; i < l; ++i) rev = (rev << 1) | ((c >> i) & 1);
            for (int i = rev; i < (1 << width); i += 1 << l) lut[i] = uint16_t(s | (l << 9));
        }
        return true;
    }
    // Returns symbol, or -1 with st set to C_ERROR or C_TRUNC.
    inline int read(const FBits& in, int64_t& pos, uint8_t& st) const {
        const uint16_t e = lut[in.peek(pos, width)];
        const int l = e >> 9;
        const int64_t avail = in.end - pos;
        if (!l) { st = (width <= avail && avail > 0) ? C_ERROR : C_TRUNC; return -1; }
        if (l > avail) { st = C_TRUNC; return -1; }
        pos += l;
        return e & 511;
    }
};

struct Tables {
    Alphabet lit, dist;
    uint8_t lens[320];
    int nlen = 0, ndist = 0;
    bool fixed = false;
    bool same(const Tables& o) const {
        if (fixed || o.fixed) return fixed == o.fixed;
        return nlen == o.nlen && ndist == o.ndist && !std::memcmp(lens, o.lens, nlen + ndist);
    }
};

static Tables make_fixed() {
    Tables t;
    t.fixed = true;
    uint8_t ll[288], dl[32];
    for (int i = 0; i < 288; ++i) ll[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
    for (int i = 0; i < 32; ++i) dl[i] = 5;
    t.lit.build(ll, 288, false);
    t.dist.build(dl, 32, false);
    return t;
}
static const Tables FIXED = make_fixed();

static const int LBASE[] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                            35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const int LEXT[] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                           3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const int DBASE[] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129,
                            193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097,
                            6145, 8193, 12289, 16385, 24577};
static const int DEXT[] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6,
                           6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

struct Header {
    int final = 0, type = 0, slen = 0;
};

// Parse a block header at pos. Returns 0, C_ERROR or C_TRUNC. Order of
// checks follows zlib inflate.c.
static uint8_t parse_header(const FBits& in, int64_t& pos, Header& h, Tables& T) {
    if (in.end - pos < 3) return C_TRUNC;
    uint32_t v = in.peek(pos, 3);
    pos += 3;
    h.final = v & 1;
    h.type = v >> 1;
    if (h.type == 3) return C_ERROR;
    if (h.type == 0) {
        pos = (pos + 7) & ~int64_t(7);
        if (in.end - pos < 32) return C_TRUNC;
        uint32_t L = in.peek(pos, 16), NL = in.peek(pos + 16, 16);
        pos += 32;
        if (L != (NL ^ 0xffff)) return C_ERROR;
        h.slen = int(L);
        return 0;
    }
    if (h.type == 1) return 0;
    if (in.end - pos < 14) return C_TRUNC;
    int hlit = in.peek(pos, 5), hdist = in.peek(pos + 5, 5), hclen = in.peek(pos + 10, 4);
    pos += 14;
    T.fixed = false;
    T.nlen = hlit + 257;
    T.ndist = hdist + 1;
    if (T.nlen > 286 || T.ndist > 30) return C_ERROR;
    static const int order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    uint8_t cl[19] = {0};
    for (int i = 0; i < hclen + 4; ++i) {
        if (in.end - pos < 3) return C_TRUNC;
        cl[order[i]] = uint8_t(in.peek(pos, 3));
        pos += 3;
    }
    Alphabet codes;
    if (!codes.build(cl, 19, true)) return C_ERROR;
    const int total = T.nlen + T.ndist;
    int have = 0;
    uint8_t st = 0;
    while (have < total) {
        int sym = codes.read(in, pos, st);
        if (sym < 0) return st;
        if (sym < 16) { T.lens[have++] = uint8_t(sym); continue; }
        int xb = sym == 16 ? 2 : sym == 17 ? 3 : 7;
        if (in.end - pos < xb) return C_TRUNC;
        int rep = int(in.peek(pos, xb));
        pos += xb;
        uint8_t val = 0;
        if (sym == 16) {
            if (have == 0) return C_ERROR;
            val = T.lens[have - 1];
            rep += 3;
        } else rep += sym == 17 ? 3 : 11;
        if (have + rep > total) return C_ERROR;
        while (rep--) T.lens[have++] = val;
    }
    if (T.lens[256] == 0) return C_ERROR;
    if (!T.lit.build(T.lens, T.nlen, false)) return C_ERROR;
    if (!T.dist.build(T.lens + T.nlen, T.ndist, false)) return C_ERROR;
    return 0;
}

struct Tok {
    int kind;  // 0 literal, 1 eob, 2 copy
    int len, dist;
    uint8_t wc, wle, wdc, wde;
};

// Decode one token. Returns 0 or C_ERROR/C_TRUNC. Distance-too-far is NOT
// checked here (it depends on the output position).
static inline uint8_t read_token(const Tables& T, const FBits& in, int64_t& pos, Tok& t) {
    uint8_t st = 0;
    const int64_t p0 = pos;
    int sym = T.lit.read(in, pos, st);
    if (sym < 0) return st;
    t.wc = uint8_t(pos - p0);
    t.wle = t.wdc = t.wde = 0;
    if (sym < 256) { t.kind = 0; t.len = sym; return 0; }
    if (sym == 256) { t.kind = 1; return 0; }
    if (sym > 285) return C_ERROR;
    const int idx = sym - 257, le = LEXT[idx];
    if (in.end - pos < le) return C_TRUNC;
    t.len = LBASE[idx] + int(in.peek(pos, le));
    pos += le;
    t.wle = uint8_t(le);
    const int64_t p1 = pos;
    int d = T.dist.read(in, pos, st);
    if (d < 0) return st;
    t.wdc = uint8_t(pos - p1);
    if (d > 29) return C_ERROR;
    const int de = DEXT[d];
    if (in.end - pos < de) return C_TRUNC;
    t.dist = DBASE[d] + int(in.peek(pos, de));
    pos += de;
    t.wde = uint8_t(de);
    t.kind = 2;
    return 0;
}

// ---------------------------------------------------------------- CRC algebra
static const uint32_t POLY = 0xedb88320u;
static inline uint32_t multmodp(uint32_t a, uint32_t b) {
    uint32_t m = 1u << 31, p = 0;
    for (;;) {
        if (a & m) {
            p ^= b;
            if ((a & (m - 1)) == 0) break;
        }
        m >>= 1;
        b = b & 1 ? (b >> 1) ^ POLY : b >> 1;
    }
    return p;
}

// x^(8k) mod P in zlib's reflected representation (x^0 = 1 << 31).
static uint32_t xpow8(uint64_t k) {
    uint32_t r = 1u << 31, b = 1u << 23;  // b = x^8
    while (k) {
        if (k & 1) r = multmodp(r, b);
        b = multmodp(b, b);
        k >>= 1;
    }
    return r;
}
static const uint32_t* CRCT = nullptr;
static bool ADLER = false;           // checksum of candidates: Adler-32 instead of CRC-32
static const uint32_t AMOD = 65521;
static inline int64_t amod(int64_t x) { x %= AMOD; return x < 0 ? x + AMOD : x; }

// ---------------------------------------------------------------- base parse
enum : uint8_t { K_HEADER = 0, K_TOKEN, K_STORED, K_ERRTOK, K_END };
struct Item {
    int64_t start;
    int64_t off;
    int32_t count;  // token: 0 eob, 1 literal, >=3 copy; stored: length
    int32_t value;  // literal byte or distance
    uint32_t block;
    uint8_t kind;
    uint8_t level;  // for K_ERRTOK: 0 header, 1 body ; class in errcls
    uint8_t errcls;
    uint8_t wc, wle, wdc, wde, pad;
};

struct Block {
    int64_t start, body;
    int final, type;
    int tables;  // index into tables, -1 for stored
};

struct Base {
    std::vector<uint8_t> raw;  // padded
    int64_t bytes = 0, bits = 0;
    std::vector<Item> items;
    std::vector<Block> blocks;
    std::vector<std::unique_ptr<Tables>> tables;
    std::vector<uint8_t> out;
    std::vector<uint64_t> starts;  // bitmap of item starts
    std::vector<int64_t> slack;    // suffix min of off - dist over valid-structure copies
    int64_t first_bad = INT64_MAX; // first item with distance > off
    uint8_t status = C_ERROR;      // C_VALID (final EOB reached), C_ERROR, C_TRUNC
    int64_t struct_end = 0;
    int64_t N = 0;                 // base output length
    std::vector<uint32_t> W;
    std::vector<uint32_t> WA, WB;  // Adler-32 subtree weights (mod 65521)
    std::vector<uint8_t> copied;   // byte has a copy descendant
    uint32_t crc = 0;

    bool is_start(int64_t p) const { return (starts[p >> 6] >> (p & 63)) & 1; }
    int64_t item_at(int64_t p) const {  // last item with start <= p
        size_t lo = 0, hi = items.size();
        while (hi - lo > 1) {
            size_t mid = (lo + hi) / 2;
            if (items[mid].start <= p) lo = mid; else hi = mid;
        }
        return int64_t(lo);
    }

    void parse() {
        FBits in{raw.data(), bits};
        int64_t pos = 0, off = 0;
        for (;;) {
            Item hi{};
            hi.start = pos; hi.off = off; hi.kind = K_HEADER; hi.block = uint32_t(blocks.size());
            items.push_back(hi);
            Header h;
            auto T = std::make_unique<Tables>();
            uint8_t st = parse_header(in, pos, h, *T);
            if (st) {
                items.back().kind = K_ERRTOK; items.back().level = 0; items.back().errcls = st;
                status = st; break;
            }
            Block b{hi.start, pos, h.final, h.type, -1};
            const Tables* TT = nullptr;
            if (h.type == 2) { b.tables = int(tables.size()); tables.push_back(std::move(T)); TT = tables.back().get(); }
            else if (h.type == 1) TT = &FIXED;
            blocks.push_back(b);
            const uint32_t bi = uint32_t(blocks.size() - 1);
            if (h.type == 0) {
                Item si{};
                si.start = pos; si.off = off; si.kind = K_STORED; si.count = h.slen; si.block = bi;
                if (in.end - pos < 8 * int64_t(h.slen)) {
                    si.kind = K_ERRTOK; si.level = 1; si.errcls = C_TRUNC;
                    items.push_back(si); status = C_TRUNC; break;
                }
                items.push_back(si);
                out.insert(out.end(), raw.begin() + pos / 8, raw.begin() + pos / 8 + h.slen);
                pos += 8 * int64_t(h.slen); off += h.slen;
            } else {
                bool stop = false;
                for (;;) {
                    Item ti{};
                    ti.start = pos; ti.off = off; ti.kind = K_TOKEN; ti.block = bi;
                    Tok t;
                    st = read_token(*TT, in, pos, t);
                    if (st) {
                        ti.kind = K_ERRTOK; ti.level = 1; ti.errcls = st;
                        items.push_back(ti); status = st; stop = true; break;
                    }
                    ti.wc = t.wc; ti.wle = t.wle; ti.wdc = t.wdc; ti.wde = t.wde;
                    if (t.kind == 0) {
                        ti.count = 1; ti.value = t.len; out.push_back(uint8_t(t.len)); ++off;
                        items.push_back(ti);
                    } else if (t.kind == 1) {
                        ti.count = 0; items.push_back(ti); break;
                    } else {
                        ti.count = t.len; ti.value = t.dist;
                        if (t.dist > off) {
                            if (first_bad == INT64_MAX) first_bad = int64_t(items.size());
                            out.insert(out.end(), size_t(t.len), uint8_t(0));
                        } else {
                            for (int k = 0; k < t.len; ++k) out.push_back(out[size_t(off + k - t.dist)]);
                        }
                        off += t.len;
                        items.push_back(ti);
                    }
                }
                if (stop) break;
            }
            if (h.final) { status = C_VALID; break; }
        }
        struct_end = status == C_VALID ? pos : bits;
        Item e{};
        e.start = struct_end; e.off = off; e.kind = K_END;
        items.push_back(e);
        N = off;
        starts.assign(size_t(bits / 64 + 2), 0);
        for (auto& it : items) if (it.start < bits) starts[it.start >> 6] |= 1ull << (it.start & 63);
        slack.assign(items.size() + 1, INT64_MAX);
        for (int64_t i = int64_t(items.size()) - 1; i >= 0; --i) {
            int64_t s = slack[i + 1];
            const Item& it = items[i];
            if (it.kind == K_TOKEN && it.count >= 3) s = std::min<int64_t>(s, it.off - it.value);
            slack[i] = s;
        }
    }

    // Analytic "immediate" model: a flip is immediately valid when the
    // changed token keeps its width and output count. Literal code bits:
    // the flipped codeword is a literal of the same length. Distance code
    // bits: same length, same number of extra bits, distance within history.
    // Distance extra bits: new distance within history. Stored data: always.
    uint64_t imm[R_COUNT] = {}, rbits[R_COUNT] = {};
    void model() {
        for (size_t i = 0; i + 1 < items.size(); ++i) {
            const Item& it = items[i];
            const int64_t len = items[i + 1].start - it.start;
            if (it.kind == K_STORED) { rbits[R_STDATA] += 8 * uint64_t(it.count); imm[R_STDATA] += 8 * uint64_t(it.count); continue; }
            if (it.kind == K_HEADER) {
                rbits[R_FLAGS] += 3;
                rbits[blocks[it.block].type == 0 ? R_STHDR : R_DYNHDR] += uint64_t(std::max<int64_t>(0, len - 3));
                continue;
            }
            if (it.kind != K_TOKEN) continue;
            const Block& b = blocks[it.block];
            const Tables& T = b.type == 1 ? FIXED : *tables[b.tables];
            const uint8_t rc = it.count == 1 ? R_LIT : it.count == 0 ? R_EOB : R_LENC;
            rbits[rc] += it.wc;
            if (it.count == 1) {
                for (int m = 0; m < it.wc; ++m) {
                    FBits fb{raw.data(), bits, it.start + m, -1};
                    const uint16_t e = T.lit.lut[fb.peek(it.start, T.lit.width)];
                    if ((e >> 9) == it.wc && (e & 511) < 256) imm[R_LIT]++;
                }
            }
            if (it.count < 3) continue;
            rbits[R_LENX] += it.wle;
            rbits[R_DISTC] += it.wdc;
            rbits[R_DISTX] += it.wde;
            const int64_t ds = it.start + it.wc + it.wle;
            FBits in{raw.data(), bits, -1, -1};
            const int d0 = T.dist.lut[in.peek(ds, T.dist.width)] & 511;
            const int extra = int(in.peek(ds + it.wdc, it.wde));
            (void)extra;
            for (int m = 0; m < it.wdc; ++m) {
                FBits fb{raw.data(), bits, ds + m, -1};
                const uint16_t e = T.dist.lut[fb.peek(ds, T.dist.width)];
                const int l1 = e >> 9, d1 = e & 511;
                if (!l1 || d1 > 29 || l1 + DEXT[d1] != it.wdc + it.wde) continue;
                const int dist = DBASE[d1] + int(fb.peek(ds + l1, DEXT[d1]));
                if (dist <= it.off) imm[R_DISTC]++;
            }
            for (int m = 0; m < it.wde; ++m)
                if (DBASE[d0] + ((it.value - DBASE[d0]) ^ (1 << m)) <= it.off) imm[R_DISTX]++;
        }
    }

    void weights() {
        W.assign(size_t(N), 0);
        copied.assign(size_t(N), 0);
        uint32_t x = 1u << 31;
        for (int64_t k = N - 1; k >= 0; --k) {
            W[k] = x;
            x = CRCT[x & 255] ^ (x >> 8);
        }
        for (int64_t i = int64_t(items.size()) - 1; i >= 0; --i) {
            const Item& it = items[i];
            if (it.kind != K_TOKEN || it.count < 3 || it.value > it.off) continue;
            for (int64_t k = it.off + it.count - 1; k >= it.off; --k) {
                W[k - it.value] ^= W[k];
                copied[k - it.value] = 1;
            }
        }
        crc = uint32_t(crc32(0, out.data(), uInt(0)));
        // crc32 over large buffers in chunks
        uint32_t c = 0;
        const uint8_t* p = out.data();
        int64_t left = N;
        while (left > 0) {
            uInt n = uInt(std::min<int64_t>(left, 1 << 30));
            c = uint32_t(crc32(c, p, n));
            p += n; left -= n;
        }
        crc = c;
        if (ADLER) {
            WA.assign(size_t(N), 1);
            WB.assign(size_t(N), 0);
            for (int64_t k = 0; k < N; ++k) WB[k] = uint32_t((N - k) % AMOD);
            for (int64_t i = int64_t(items.size()) - 1; i >= 0; --i) {
                const Item& it = items[i];
                if (it.kind != K_TOKEN || it.count < 3 || it.value > it.off) continue;
                for (int64_t k = it.off + it.count - 1; k >= it.off; --k) {
                    WA[k - it.value] = uint32_t((WA[k - it.value] + WA[k]) % AMOD);
                    WB[k - it.value] = uint32_t((WB[k - it.value] + WB[k]) % AMOD);
                }
            }
            crc = adler_of(out.data(), N);
        }
    }
    static uint32_t adler_of(const uint8_t* p, int64_t n, uint32_t a = 1) {
        while (n > 0) {
            uInt m = uInt(std::min<int64_t>(n, 1 << 30));
            a = uint32_t(adler32(a, p, m)); p += m; n -= m;
        }
        return a;
    }
    // Candidate Adler-32 after integer changes: sum of E * weights.
    uint32_t adler_add(int64_t dA, int64_t dB) const {
        int64_t A = amod(int64_t(crc & 0xffff) + dA), Bv = amod(int64_t(crc >> 16) + dB);
        return uint32_t(Bv << 16 | A);
    }
};

// ---------------------------------------------------------------- results
#pragma pack(push, 1)
struct Rec {
    uint64_t bit;
    uint64_t a;        // first changed output byte (region start if none)
    int64_t dlen;      // output length change at resync (0 for valid)
    uint32_t crc;      // candidate CRC (valid/same only)
    uint32_t rlen;     // region length (bytes of base output replaced)
    uint32_t span;     // last-first nonzero byte of d in region, +1 (0: no change)
    uint16_t dweight;  // popcount of region difference (capped)
    uint16_t ntok;     // modified tokens decoded before resync
    uint8_t cls, role, flags, pad;  // flags: 1 resynced, 2 changed byte has copy descendants
    uint32_t shape;    // span == 1: W[a] * x^(8a), the copy pattern of the changed byte (0 otherwise)
};
#pragma pack(pop)

struct Stats {
    uint64_t cnt[R_COUNT][6] = {};
    std::vector<uint64_t> matches;           // valid flips whose CRC equals the target
    std::map<int64_t, uint64_t> dlen_hist;   // resynced, structure ok, by delta
    std::map<int, uint64_t> ntok_hist;       // valid flips by tokens to resync
    uint64_t nonresync = 0, nonresync_tokens = 0;
    void merge(const Stats& o) {
        for (int r = 0; r < R_COUNT; ++r) for (int c = 0; c < 6; ++c) cnt[r][c] += o.cnt[r][c];
        for (auto& kv : o.dlen_hist) dlen_hist[kv.first] += kv.second;
        for (auto& kv : o.ntok_hist) ntok_hist[kv.first] += kv.second;
        nonresync += o.nonresync; nonresync_tokens += o.nonresync_tokens;
        matches.insert(matches.end(), o.matches.begin(), o.matches.end());
    }
};

struct Scanner {
    const Base& B;
    int64_t N;  // required output length
    bool record_all_resync;
    uint32_t target;
    bool keep_records;
    Scanner(const Base& b, int64_t n, bool rec, uint32_t tgt, bool keep)
        : B(b), N(n), record_all_resync(rec), target(tgt), keep_records(keep) {}

    static uint8_t role_of(const Base& B, int64_t t, int64_t f) {
        const Item& it = B.items[t];
        int64_t rel = f - it.start;
        switch (it.kind) {
            case K_HEADER: {
                if (rel < 3) return R_FLAGS;
                return B.blocks[it.block].type == 0 ? R_STHDR : R_DYNHDR;
            }
            case K_STORED: return R_STDATA;
            case K_ERRTOK: return R_ERRTOK;
            case K_END: return R_PAD;
            default: break;
        }
        if (rel < it.wc) return it.count == 1 ? R_LIT : it.count == 0 ? R_EOB : R_LENC;
        rel -= it.wc;
        if (rel < it.wle) return R_LENX;
        rel -= it.wle;
        if (rel < it.wdc) return R_DISTC;
        return R_DISTX;
    }

    // Classify a structurally complete stream whose remaining parse equals
    // the base from item u with output shift dlen.
    uint8_t classify_resync(int64_t u, int64_t dlen) const {
        const Item& it = B.items[u];
        if (it.kind == K_ERRTOK) return it.errcls;
        if (B.slack[u] != INT64_MAX && B.slack[u] + dlen < 0) return C_ERROR;
        if (B.status != C_VALID) return B.status;
        if ((B.struct_end + 7) / 8 < B.bytes) return C_TRAIL;
        return B.N + dlen == N ? C_VALID : C_LENGTH;
    }

    struct TS {
        std::vector<uint8_t> reg;
        Tables foreign;
        Stats st;
        std::vector<Rec> recs;
    };

    // CRC change for a delta-0 region [a, a+L) replaced by reg (same length),
    // base items t..u-1 cover the region.
    void region_delta(TS& ts, int64_t t, int64_t u, int64_t a, uint32_t& delta, uint32_t& span,
                      uint16_t& weight, bool& desc, int64_t& firstpos) const {
        const int64_t L = int64_t(ts.reg.size());
        delta = 0; weight = 0; desc = false;
        int64_t first = -1, last = -1;
        int64_t dA = 0, dB = 0;
        for (int64_t v = t; v < u; ++v) {
            const Item& it = B.items[v];
            const int64_t n = it.kind == K_TOKEN ? it.count : it.kind == K_STORED ? it.count : 0;
            for (int64_t k = 0; k < n; ++k) {
                const int64_t j = it.off + k;
                const uint8_t d = ts.reg[j - a] ^ B.out[j];
                uint8_t e = d;
                int64_t ei = int64_t(ts.reg[j - a]) - int64_t(B.out[j]);
                if (it.kind == K_TOKEN && it.count >= 3 && it.value <= it.off) {
                    const int64_t p = j - it.value;
                    if (p >= a) {
                        e ^= ts.reg[p - a] ^ B.out[p];
                        ei -= int64_t(ts.reg[p - a]) - int64_t(B.out[p]);
                    }
                }
                if (ADLER && ei) { dA += ei * int64_t(B.WA[j]); dB += ei * int64_t(B.WB[j]); }
                if (d) {
                    if (first < 0) first = j;
                    last = j;
                    weight = uint16_t(std::min<int>(65535, weight + __builtin_popcount(d)));
                    if (B.copied[j]) desc = true;
                }
                if (e && !ADLER) delta ^= multmodp(CRCT[e], B.W[j]);
            }
        }
        (void)L;
        span = first < 0 ? 0 : uint32_t(last - first + 1);
        firstpos = first < 0 ? a : first;
        if (ADLER) delta = B.adler_add(dA % int64_t(AMOD), dB % int64_t(AMOD)) ^ B.crc;
    }

    void scan_bit(int64_t f, TS& ts) const {
        Rec r{};
        r.bit = uint64_t(f);
        // Beyond the structural end: nothing changes.
        if (B.status == C_VALID && f >= B.struct_end) {
            r.role = f < ((B.struct_end + 7) & ~int64_t(7)) ? R_PAD : R_BEYOND;
            uint8_t c = B.first_bad != INT64_MAX ? uint8_t(C_ERROR)
                                                 : classify_resync(int64_t(B.items.size()) - 1, 0);
            r.cls = c == C_VALID ? uint8_t(C_SAME) : c;
            r.crc = B.crc;
            finish(ts, r, c == C_VALID);
            return;
        }
        const int64_t t = B.item_at(f);
        const Item& it0 = B.items[t];
        r.role = role_of(B, t, f);
        if (t > B.first_bad) { r.cls = C_ERROR; finish(ts, r, false); return; }
        const int64_t a = it0.off;
        r.a = uint64_t(a);
        if (it0.kind == K_STORED) {
            const int64_t j = a + (f - it0.start) / 8;
            const uint8_t d = uint8_t(1u << ((f - it0.start) & 7));
            uint8_t c = classify_resync(t + 1, 0);
            r.cls = c; r.flags = 1; r.rlen = 1; r.span = 1; r.dweight = 1;
            if (B.copied[j]) r.flags |= 2;
            if (c == C_VALID && !ADLER) r.shape = multmodp(B.W[j], xpow8(uint64_t(j)));
            if (c == C_VALID) {
                if (ADLER) {
                    const int64_t ei = int64_t(B.out[j] ^ d) - int64_t(B.out[j]);
                    r.crc = B.adler_add(ei * int64_t(B.WA[j]), ei * int64_t(B.WB[j]));
                } else r.crc = B.crc ^ multmodp(CRCT[d], B.W[j]);
            }
            finish(ts, r, c == C_VALID);
            return;
        }
        FBits in{B.raw.data(), B.bits, f, -1};
        ts.reg.clear();
        int64_t pos = it0.start, off = a;
        bool body;                   // false: at a block header
        const Tables* T = nullptr;
        bool base_tables = false;
        uint32_t blk = it0.block;
        int final = 0;
        if (it0.kind == K_HEADER || (it0.kind == K_ERRTOK && it0.level == 0)) body = false;
        else {
            body = true;
            const Block& b = B.blocks[blk];
            T = b.type == 1 ? &FIXED : B.tables[b.tables].get();
            base_tables = true;
            final = b.final;
        }
        bool first = true, allow_resync = true, storing = true;
        int ntok = 0;
        uint8_t cls = 0;
        int64_t resync_u = -1;
        auto emit = [&](uint8_t v) {
            if (storing) {
                if (off >= N + 1 && off >= B.N + 1) storing = false;
                else ts.reg.push_back(v);
            }
            ++off;
        };
        auto hist = [&](int64_t src) -> uint8_t {
            return src >= a ? ts.reg[size_t(src - a)] : B.out[size_t(src)];
        };
        for (;;) {
            if (!first && allow_resync && B.is_start(pos)) {
                const int64_t u = B.item_at(pos);
                const Item& iu = B.items[u];
                bool ok;
                if (body) ok = base_tables && iu.block == blk &&
                               (iu.kind == K_TOKEN || (iu.kind == K_ERRTOK && iu.level == 1));
                else ok = iu.kind == K_HEADER || (iu.kind == K_ERRTOK && iu.level == 0) ||
                          (iu.kind == K_END && false);
                if (ok) { resync_u = u; break; }
            }
            first = false;
            if (!body) {
                Header h;
                const int64_t hstart = pos;
                uint8_t st = parse_header(in, pos, h, ts.foreign);
                if (st) { cls = st; break; }
                final = h.final;
                if (h.type == 0) {
                    if (in.end - pos < 8 * int64_t(h.slen)) { cls = C_TRUNC; break; }
                    for (int k = 0; k < h.slen; ++k) emit(uint8_t(in.peek(pos + 8 * k, 8)));
                    pos += 8 * int64_t(h.slen);
                    ++ntok;
                    if (final) { cls = 0xff; break; }
                    continue;
                }
                T = h.type == 1 ? &FIXED : &ts.foreign;
                base_tables = false;
                // Same header re-read at an original block start: identical parse.
                const int64_t hb = hstart == it0.start && it0.kind == K_HEADER ? int64_t(it0.block) : -1;
                if (hb >= 0) {
                    const Block& ob = B.blocks[hb];
                    if (ob.type == h.type && ob.final == h.final && ob.body == pos &&
                        (h.type == 1 || B.tables[ob.tables]->same(ts.foreign))) {
                        T = h.type == 1 ? &FIXED : B.tables[ob.tables].get();
                        base_tables = true;
                        blk = uint32_t(hb);
                    }
                }
                body = true;
                continue;
            }
            Tok tk;
            uint8_t st = read_token(*T, in, pos, tk);
            ++ntok;
            if (st) { cls = st; break; }
            if (tk.kind == 0) { emit(uint8_t(tk.len)); continue; }
            if (tk.kind == 1) {
                if (final) { cls = 0xff; break; }
                body = false;
                continue;
            }
            if (tk.dist > off) { cls = C_ERROR; break; }
            if (storing && off + tk.len <= N + 1) {
                for (int k = 0; k < tk.len; ++k) emit(hist(off - tk.dist));
            } else {
                storing = false;
                off += tk.len;
            }
        }
        r.ntok = uint16_t(std::min(ntok, 65535));
        if (resync_u >= 0) {
            const int64_t dlen = off - B.items[resync_u].off;
            uint8_t c = classify_resync(resync_u, dlen);
            r.flags |= 1;
            r.dlen = dlen;
            r.rlen = uint32_t(B.items[resync_u].off - a);
            if (c != C_ERROR && c != C_TRUNC) ts.st.dlen_hist[dlen]++;
            if (c == C_VALID && dlen == 0) {
                uint32_t delta, span; uint16_t w; bool desc; int64_t fp;
                region_delta(ts, t, resync_u, a, delta, span, w, desc, fp);
                r.a = uint64_t(fp);
                r.span = span; r.dweight = w;
                if (span == 1 && !ADLER) r.shape = multmodp(B.W[fp], xpow8(uint64_t(fp)));
                if (desc) r.flags |= 2;
                r.crc = B.crc ^ delta;
                r.cls = span == 0 ? C_SAME : C_VALID;
                ts.st.ntok_hist[ntok]++;
                finish(ts, r, true);
                return;
            }
            if (c == C_VALID) {
                // Length restored by a shift: decode to the end without resync.
                full_decode(f, ts, r);
                return;
            }
            r.cls = c;
            finish(ts, r, record_all_resync && (c == C_LENGTH || c == C_TRAIL));
            return;
        }
        ts.st.nonresync++;
        ts.st.nonresync_tokens += uint64_t(ntok);
        if (cls != 0xff) { r.cls = cls; finish(ts, r, false); return; }
        end_class(f, ts, r, pos, off, a);
    }

    void end_class(int64_t, TS& ts, Rec& r, int64_t pos, int64_t off, int64_t a) const {
        if ((pos + 7) / 8 < B.bytes) { r.cls = C_TRAIL; finish(ts, r, false); return; }
        if (off != N) { r.cls = C_LENGTH; finish(ts, r, false); return; }
        // Direct CRC of base prefix + region.
        uint32_t c = 0;
        const uint8_t* p = B.out.data();
        int64_t left = a;
        while (left > 0) {
            uInt n = uInt(std::min<int64_t>(left, 1 << 30));
            c = uint32_t(crc32(c, p, n)); p += n; left -= n;
        }
        c = uint32_t(crc32(c, ts.reg.data(), uInt(ts.reg.size())));
        if (ADLER) c = Base::adler_of(ts.reg.data(), int64_t(ts.reg.size()), Base::adler_of(B.out.data(), a));
        bool same = off == B.N && std::equal(ts.reg.begin(), ts.reg.end(), B.out.begin() + a);
        r.cls = same ? C_SAME : C_VALID;
        r.crc = c;
        r.rlen = uint32_t(off - a);
        // weight / span against base when lengths agree
        if (off == B.N && !same) {
            int64_t first = -1, last = -1; int w = 0;
            for (int64_t j = a; j < off; ++j) {
                uint8_t d = ts.reg[j - a] ^ B.out[j];
                if (d) { if (first < 0) first = j; last = j; w += __builtin_popcount(d); }
            }
            r.span = uint32_t(last - first + 1);
            r.a = uint64_t(first);
            r.dweight = uint16_t(std::min(w, 65535));
        }
        finish(ts, r, true);
    }

    void full_decode(int64_t f, TS& ts, Rec& r) const {
        // Decode the flipped stream from the start of the flipped item with
        // resync disabled (rare path).
        FBits in{B.raw.data(), B.bits, f, -1};
        const int64_t t = B.item_at(f);
        const Item& it0 = B.items[t];
        const int64_t a = it0.off;
        ts.reg.clear();
        int64_t pos = it0.start, off = a;
        bool body = !(it0.kind == K_HEADER || (it0.kind == K_ERRTOK && it0.level == 0));
        const Tables* T = nullptr;
        int final = 0;
        if (body) {
            const Block& b = B.blocks[it0.block];
            T = b.type == 1 ? &FIXED : B.tables[b.tables].get();
            final = b.final;
        }
        for (;;) {
            if (!body) {
                Header h;
                uint8_t st = parse_header(in, pos, h, ts.foreign);
                if (st) { r.cls = st; finish(ts, r, false); return; }
                final = h.final;
                if (h.type == 0) {
                    if (in.end - pos < 8 * int64_t(h.slen)) { r.cls = C_TRUNC; finish(ts, r, false); return; }
                    for (int k = 0; k < h.slen; ++k) { ts.reg.push_back(uint8_t(in.peek(pos + 8 * k, 8))); ++off; }
                    pos += 8 * int64_t(h.slen);
                    if (final) break;
                    continue;
                }
                T = h.type == 1 ? &FIXED : &ts.foreign;
                body = true;
                continue;
            }
            Tok tk;
            uint8_t st = read_token(*T, in, pos, tk);
            if (st) { r.cls = st; finish(ts, r, false); return; }
            if (tk.kind == 0) { ts.reg.push_back(uint8_t(tk.len)); ++off; continue; }
            if (tk.kind == 1) { if (final) break; body = false; continue; }
            if (tk.dist > off) { r.cls = C_ERROR; finish(ts, r, false); return; }
            if (off + tk.len > N + 1) { r.cls = C_LENGTH; finish(ts, r, false); return; }
            for (int k = 0; k < tk.len; ++k) {
                int64_t src = off - tk.dist;
                ts.reg.push_back(src >= a ? ts.reg[size_t(src - a)] : B.out[size_t(src)]);
                ++off;
            }
        }
        end_class(f, ts, r, pos, off, a);
    }

    void finish(TS& ts, const Rec& r, bool keep) const {
        ts.st.cnt[r.role][r.cls]++;
        if (r.cls == C_VALID && r.crc == target) ts.st.matches.push_back(r.bit);
        if (keep && keep_records) ts.recs.push_back(r);
    }
};

}  // namespace fs

using namespace fs;

static std::vector<uint8_t> read_file(const char* path) {
    FILE* fp = std::fopen(path, "rb");
    if (!fp) { std::perror(path); std::exit(2); }
    std::vector<uint8_t> v;
    uint8_t buf[1 << 16];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, fp)) > 0) v.insert(v.end(), buf, buf + n);
    std::fclose(fp);
    return v;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
                     "usage: flipscan RAW [--size N] [--threads T] [--records FILE] [--classes FILE]\n"
                     "                    [--all-resync] [--range LO HI]\n");
        return 2;
    }
    CRCT = reinterpret_cast<const uint32_t*>(get_crc_table());
    int64_t want = -1;
    int64_t want_crc = -1;
    int threads = int(std::thread::hardware_concurrency());
    const char* recfile = nullptr;
    const char* clsfile = nullptr;
    bool all_resync = false;
    int64_t lo = 0, hi = -1;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--size") want = std::atoll(argv[++i]);
        else if (a == "--crc") want_crc = std::strtoll(argv[++i], nullptr, 0);
        else if (a == "--threads") threads = std::atoi(argv[++i]);
        else if (a == "--records") recfile = argv[++i];
        else if (a == "--classes") clsfile = argv[++i];
        else if (a == "--all-resync") all_resync = true;
        else if (a == "--adler") ADLER = true;
        else if (a == "--range") { lo = std::atoll(argv[++i]); hi = std::atoll(argv[++i]); }
        else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); return 2; }
    }
    Base B;
    B.raw = read_file(argv[1]);
    B.bytes = int64_t(B.raw.size());
    B.bits = 8 * B.bytes;
    B.raw.resize(B.raw.size() + 8, 0);
    B.parse();
    B.weights();
    B.model();
    const int64_t N = want >= 0 ? want : B.N;
    if (hi < 0 || hi > B.bits) hi = B.bits;
    const uint32_t target = want_crc >= 0 ? uint32_t(want_crc) : B.crc;
    Scanner S(B, N, all_resync, target, recfile != nullptr);
    std::vector<Scanner::TS> ts(size_t(std::max(1, threads)));
    std::vector<uint8_t> classes;
    if (clsfile) classes.assign(size_t(hi - lo), 0);
    std::atomic<int64_t> next{lo};
    const int64_t chunk = 1 << 14;
    auto worker = [&](int id) {
        auto& T = ts[size_t(id)];
        for (;;) {
            int64_t s = next.fetch_add(chunk);
            if (s >= hi) break;
            int64_t e = std::min(hi, s + chunk);
            for (int64_t f = s; f < e; ++f) {
                size_t before = T.recs.size();
                uint64_t c0[R_COUNT][6];
                if (clsfile) std::memcpy(c0, T.st.cnt, sizeof c0);
                S.scan_bit(f, T);
                if (clsfile) {
                    for (int r = 0; r < R_COUNT; ++r) for (int c = 0; c < 6; ++c)
                        if (T.st.cnt[r][c] != c0[r][c]) classes[size_t(f - lo)] = uint8_t(c | (r << 3));
                }
                (void)before;
            }
        }
    };
    std::vector<std::thread> pool;
    for (int i = 0; i < int(ts.size()); ++i) pool.emplace_back(worker, i);
    for (auto& th : pool) th.join();
    Stats tot;
    size_t nrec = 0;
    for (auto& T : ts) { tot.merge(T.st); nrec += T.recs.size(); }
    if (recfile) {
        std::vector<Rec> all;
        all.reserve(nrec);
        for (auto& T : ts) all.insert(all.end(), T.recs.begin(), T.recs.end());
        std::sort(all.begin(), all.end(), [](const Rec& x, const Rec& y) { return x.bit < y.bit; });
        FILE* fp = std::fopen(recfile, "wb");
        std::fwrite(all.data(), sizeof(Rec), all.size(), fp);
        std::fclose(fp);
    }
    if (clsfile) {
        FILE* fp = std::fopen(clsfile, "wb");
        std::fwrite(classes.data(), 1, classes.size(), fp);
        std::fclose(fp);
    }
    // JSON summary
    std::printf("{\"checksum\":\"%s\",\"bytes\":%" PRId64 ",\"bits\":%" PRId64 ",\"base_output\":%" PRId64
                ",\"required_output\":%" PRId64 ",\"base_status\":\"%s\",\"base_crc\":%u,"
                "\"blocks\":%zu,\"items\":%zu,\"first_bad_item\":%" PRId64 ",\"records\":%zu,",
                ADLER ? "adler32" : "crc32", B.bytes, B.bits, B.N, N, CLS[B.status], B.crc, B.blocks.size(), B.items.size(),
                B.first_bad == INT64_MAX ? int64_t(-1) : B.first_bad, nrec);
    int bt[3] = {0, 0, 0};
    for (auto& b : B.blocks) bt[b.type]++;
    std::printf("\"block_types\":{\"stored\":%d,\"fixed\":%d,\"dynamic\":%d},", bt[0], bt[1], bt[2]);
    std::printf("\"model_immediate\":{");
    for (int r = 0, f0 = 1; r < R_COUNT; ++r) if (B.rbits[r]) {
        std::printf("%s\"%s\":[%" PRIu64 ",%" PRIu64 "]", f0 ? "" : ",", ROLE[r], B.imm[r], B.rbits[r]);
        f0 = 0;
    }
    std::printf("},");
    std::printf("\"counts\":{");
    bool firstr = true;
    for (int r = 0; r < R_COUNT; ++r) {
        uint64_t s = 0;
        for (int c = 0; c < 6; ++c) s += tot.cnt[r][c];
        if (!s) continue;
        std::printf("%s\"%s\":{", firstr ? "" : ",", ROLE[r]);
        firstr = false;
        bool fc = true;
        for (int c = 0; c < 6; ++c) if (tot.cnt[r][c]) {
            std::printf("%s\"%s\":%" PRIu64, fc ? "" : ",", CLS[c], tot.cnt[r][c]);
            fc = false;
        }
        std::printf("}");
    }
    std::sort(tot.matches.begin(), tot.matches.end());
    std::printf("},\"target_crc\":%u,\"crc_matches\":[", target);
    for (size_t i = 0; i < tot.matches.size() && i < 10000; ++i)
        std::printf("%s%" PRIu64, i ? "," : "", tot.matches[i]);
    std::printf("],\"crc_match_count\":%zu", tot.matches.size());
    std::printf(",\"nonresync\":%" PRIu64 ",\"nonresync_tokens\":%" PRIu64 ",\"dlen_hist\":{",
                tot.nonresync, tot.nonresync_tokens);
    bool f1 = true;
    for (auto& kv : tot.dlen_hist) {
        std::printf("%s\"%" PRId64 "\":%" PRIu64, f1 ? "" : ",", kv.first, kv.second);
        f1 = false;
    }
    std::printf("},\"ntok_hist\":{");
    f1 = true;
    for (auto& kv : tot.ntok_hist) {
        std::printf("%s\"%d\":%" PRIu64, f1 ? "" : ",", kv.first, kv.second);
        f1 = false;
    }
    std::printf("}}\n");
    return 0;
}
