"""Rebuild worksheet XML from the cells whose reference and value are certified.

Unknown bytes are mapped to NUL, which never occurs in XML text, so a regular
expression that forbids NUL in the captured parts accepts a cell only when
its reference, type and value bytes are all certified. Cells are emitted in
row order inside a fresh <sheetData>; the certified text before <sheetData>
(dimension, column widths, views) is reused when it is wholly certified.
"""

import re

CELL = re.compile(rb'<c\s([^>\x00]*?)(/>|>(.*?)</c>)', re.S)
REF = re.compile(rb'\br="([A-Z]{1,3})([1-9][0-9]{0,6})"')
TYPE = re.compile(rb'\bt="([a-zA-Z]+)"')
STYLE = re.compile(rb'\bs="([0-9]+)"')
VALUE = re.compile(rb'<v>([^<\x00]*)</v>')
INLINE = re.compile(rb'<is>(.*?)</is>', re.S)
TEXT = re.compile(rb'<t(?:\s[^>\x00]*)?>([^<\x00]*)</t>')
NS = (b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
      b'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">')


def col_index(letters):
    n = 0
    for ch in letters:
        n = n * 26 + ch - 64
    return n


def extract_cells(data):
    """data: bytes with NUL for unknown. Returns {(row, col): cell xml} of fully certified cells."""
    cells = {}
    for m in CELL.finditer(data):
        attrs, inner = m.group(1), m.group(3) or b""
        # the whole element must be certified, and must not run into another cell
        if b"\x00" in m.group(0) or re.search(rb"<c[\s>/]", inner):
            continue
        ref = REF.search(attrs)
        if not ref:
            continue
        # attributes must be certified as a whole (type and style change meaning)
        if b"\x00" in attrs:
            continue
        t = TYPE.search(attrs)
        kind = t.group(1) if t else b"n"
        if kind == b"inlineStr":
            body = INLINE.search(inner)
            if not body or b"\x00" in body.group(1):
                continue
            parts = TEXT.findall(body.group(1))
            if not parts:
                continue
            content = b"<is>" + body.group(1) + b"</is>"
        elif m.group(2) == b"/>":
            content = None
        else:
            v = VALUE.search(inner)
            if not v:
                continue
            f = re.search(rb"<f[\s>]", inner)
            if f and b"\x00" in inner:
                continue              # formula partly unknown: keep nothing
            content = inner if b"\x00" not in inner else b"<v>" + v.group(1) + b"</v>"
        row, col = int(ref.group(2)), col_index(ref.group(1))
        xml = b"<c " + attrs + (b"/>" if content is None else b">" + content + b"</c>")
        cells[(row, col)] = xml
    return cells


def rebuild_sheet(values):
    data = bytes(v if v >= 0 else 0 for v in values)
    cells = extract_cells(data)
    k = data.find(b"<sheetData")
    head = data[:k] if k > 0 and b"\x00" not in data[:k] else b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + NS
    rows = {}
    for (r, c), xml in cells.items():
        rows.setdefault(r, []).append((c, xml))
    body = [b"<sheetData>"]
    for r in sorted(rows):
        body.append(b'<row r="%d">' % r)
        body.extend(x for _, x in sorted(rows[r]))
        body.append(b"</row>")
    body.append(b"</sheetData>")
    e = data.rfind(b"</sheetData>")
    tail = data[e + len(b"</sheetData>"):] if e >= 0 and b"\x00" not in data[e:] else b"</worksheet>"
    # drop elements in the tail that reference parts of sheetData we may have lost
    tail = re.sub(rb"<mergeCells.*?</mergeCells>|<conditionalFormatting.*?</conditionalFormatting>", b"", tail, flags=re.S)
    return head + b"".join(body) + tail, len(cells)


# --- Word documents -------------------------------------------------------

WT_OPEN = re.compile(rb"<w:t(?:\s[^<>]*)?>\Z")
RUN_OPEN = re.compile(rb"<w:r(?:\s[^<>]*)?>")
RPR = re.compile(rb"<w:rPr>.*?</w:rPr>", re.S)
ENTITY_HEAD = re.compile(rb"&[A-Za-z0-9#]{0,10}\Z")
ENTITY_TAIL = re.compile(rb"[A-Za-z0-9#]{1,10};")
PLACEHOLDER = "▒"
# Why the bound is 11. In valid WordprocessingML a <w:t> holds text only. To get
# from text in one paragraph to text in another, the stream must close t, r, p
# and open p, r, t: at least six tags, i.e. twelve '<' or '>' characters. We
# bridge a text node only when its certified pieces contain no '<' or '>', so
# every such character would have to be an unknown byte. With at most 11
# unknown bytes in the node no paragraph boundary can be hidden; with at most 3
# not even a run or line break can (any markup needs two tags here).
MAX_HIDDEN = 11


def _text_context(cur):
    """If `cur` ends inside a <w:t> text node of a run whose start is certified,
    return (rPr bytes, index where the text node's content starts)."""
    lt = cur.rfind(b"<")
    if lt < 0:
        return None
    gt = cur.find(b">", lt)
    if gt < 0 or not WT_OPEN.match(bytes(cur[lt:gt + 1])) or b">" in cur[gt + 1:]:
        return None
    window = bytes(cur[max(0, lt - 4096):lt])
    r = None
    for m in RUN_OPEN.finditer(window):
        r = m
    if r is None:
        return None
    between = window[r.end():]
    rpr = RPR.search(between)
    rest = RPR.sub(b"", between, count=1)
    if rest.strip():                       # something other than rPr before <w:t>
        return None
    return (rpr.group(0) if rpr else b""), gt + 1


def _utf8_incomplete_tail(buf):
    """Number of trailing bytes of buf that form an incomplete UTF-8 sequence."""
    for k in range(1, min(4, len(buf)) + 1):
        b = buf[-k]
        if b < 0x80:
            return 0
        if b >= 0xC0:
            need = 2 if b < 0xE0 else 3 if b < 0xF0 else 4
            return k if k < need else 0
    return 0


def _scan_text_node(values, j, n, max_hidden):
    """From the unknown byte at j, walk alternating unknown runs and certified
    pieces up to the certified '</w:t>' that closes the node. Returns the list
    of pieces [(is_unknown, bytes_or_count)] and the index of '</w:t>', or None."""
    pieces, hidden, i = [], 0, j
    while i < n:
        if values[i] < 0:
            k = i
            while k < n and values[k] < 0:
                k += 1
            hidden += k - i
            if hidden > max_hidden:
                return None
            pieces.append((True, k - i))
            i = k
            continue
        k = i
        while k < n and values[k] >= 0 and values[k] not in (0x3C, 0x3E):
            k += 1
        if k < n and values[k] == 0x3E:            # '>' in a certified piece: refuse
            return None
        pieces.append((False, bytes(values[i:k])))
        if k < n and values[k] == 0x3C:
            ok = all(x >= 0 for x in values[k:k + 6]) and bytes(values[k:k + 6]) == b"</w:t>"
            return (pieces, k) if ok else None
        i = k
    return None


def docx_segments(values, max_hidden=MAX_HIDDEN):
    """Split document.xml into certified segments for `splice`, bridging text
    nodes that contain a few unknown bytes with visible placeholder runs.

    A placeholder only says "unknown bytes were here"; it never stands for a
    value. Returns (segments, bridged text nodes, unknown bytes shown as placeholders).
    """
    n, segs, cur, i = len(values), [], bytearray(), 0
    bridged = shown = 0
    while i < n:
        if values[i] >= 0:
            cur.append(values[i])
            i += 1
            continue
        ctx = _text_context(cur)
        scan = _scan_text_node(values, i, n, max_hidden) if ctx else None
        if scan is None:
            j = i
            while j < n and values[j] < 0:
                j += 1
            segs.append(bytes(cur))
            cur = bytearray()
            i = j
            continue
        rpr, text_start = ctx
        pieces, end = scan
        # Text shown must be self-contained: certified bytes next to an unknown
        # run that belong to a partial entity or UTF-8 character join the run.
        text = bytes(cur[text_start:])
        del cur[text_start:]
        items = [(False, text)] + pieces
        out_items = []
        for idx, (unk, x) in enumerate(items):
            if unk:
                out_items.append([True, x])
                continue
            x = bytearray(x)
            if idx + 1 < len(items):               # followed by an unknown run
                head = ENTITY_HEAD.search(bytes(x))
                cut = max(len(x) - head.start() if head else 0, _utf8_incomplete_tail(x))
                tail_bytes = len(x) - cut
                moved = len(x) - tail_bytes
                del x[tail_bytes:]
                if moved:
                    items[idx + 1] = (True, items[idx + 1][1] + moved)
            if idx > 0 and out_items and out_items[-1][0]:  # preceded by an unknown run
                c = 0
                while c < len(x) and 0x80 <= x[c] <= 0xBF:
                    c += 1
                m = ENTITY_TAIL.match(bytes(x[c:c + 11]))
                c += m.end() if m else 0
                out_items[-1][1] += c
                del x[:c]
            out_items.append([False, bytes(x)])
        out = bytearray()
        for unk, x in out_items:
            if unk:
                out += (b"</w:t></w:r><w:r><w:rPr><w:highlight w:val=\"lightGray\"/></w:rPr><w:t>"
                        + (PLACEHOLDER * x).encode() + b"</w:t></w:r><w:r>" + rpr
                        + b"<w:t xml:space=\"preserve\">")
                shown += x
            else:
                out += x
        cur += out
        bridged += 1
        i = end                                    # continue at the certified '</w:t>'
    segs.append(bytes(cur))
    return segs, bridged, shown


MARKER_RUN = re.compile(rb"(?:<w:p><w:r><w:rPr><w:highlight w:val=\"yellow\"/></w:rPr><w:t>\[missing data \d+\]</w:t></w:r></w:p>){2,}")


def collapse_markers(xml):
    """Several adjacent 'missing data' paragraphs become one."""
    return MARKER_RUN.sub(lambda m: re.search(rb"<w:p>.*?</w:p>", m.group(0)).group(0), xml)


DOC_TOKEN = re.compile(rb"<[^<>]*>|[^<]+")
BODY_ELEMENTS = (b"w:p", b"w:tbl", b"w:sdt")
TAG_NAME = re.compile(rb"</?([A-Za-z_][\w.\-]*:?[\w.\-]*)")
FRAG_SEP = " … ".encode()
SECT = re.compile(rb"<w:sectPr[\s>].*?</w:sectPr>", re.S)


def _tok_kind(t):
    if not t.startswith(b"<"):
        return "text", None
    if t.startswith((b"<?", b"<!")):
        return "other", None
    m = TAG_NAME.match(t)
    name = m.group(1) if m else b""
    if t.startswith(b"</"):
        return "close", name
    if t.endswith(b"/>"):
        return "empty", name
    return "open", name


def _element_end(toks, k):
    """toks[k] opens an element; index of its matching close token, or None."""
    name, depth = _tok_kind(toks[k])[1], 0
    for i in range(k, len(toks)):
        kind, nm = _tok_kind(toks[i])
        if nm != name:
            continue
        if kind == "open":
            depth += 1
        elif kind == "close":
            depth -= 1
            if depth == 0:
                return i
    return None


RUN_GLUE = {b"w:t", b"w:r", b"w:rPr"}


def _fragments(toks, first_partial):
    """Certified text of <w:t> nodes among `toks` (one certified segment), in order.

    Text of consecutive runs in the same paragraph is joined when only run
    structure (</w:t></w:r><w:r><w:rPr>...</w:rPr><w:t>) lies between them;
    anything else (paragraph ends, breaks, tabs, fields) starts a new fragment.
    The first token may be the tail of something cut by an unknown region."""
    frags, cur, glue, in_rpr = [], b"", False, 0
    for i, t in enumerate(toks):
        kind, name = _tok_kind(t)
        if kind != "text":
            if name == b"w:rPr":
                # a segment may start inside rPr: an unmatched closer resets
                in_rpr = in_rpr + 1 if kind == "open" else max(0, in_rpr - 1) if kind == "close" else in_rpr
            elif not in_rpr and name not in RUN_GLUE:
                glue = False
            continue
        prev = _tok_kind(toks[i - 1]) if i else None
        nxt = _tok_kind(toks[i + 1]) if i + 1 < len(toks) else None
        if i == 0 and first_partial:
            # Tail of a tag or of a text node, cut by the unknown region. Only the
            # bytes right before a certified '</w:t>' are text, and of those only
            # what follows the last '>' (the end of <w:t ...>, or text) is sure.
            if nxt != ("close", b"w:t"):
                continue
            gt = t.rfind(b">")
            if gt >= 0:
                t = t[gt + 1:]
            else:
                c = 0
                while c < len(t) and 0x80 <= t[c] <= 0xBF:
                    c += 1
                m = ENTITY_TAIL.match(t[c:c + 11])
                t = t[c + (m.end() if m else 0):]
        elif prev == ("open", b"w:t"):
            if nxt is None:                 # text cut by the unknown region
                head = ENTITY_HEAD.search(t)
                t = t[:head.start()] if head else t
                t = t[:len(t) - _utf8_incomplete_tail(t)]
        else:
            continue
        if glue:
            cur += t
        else:
            if cur.strip():
                frags.append(cur)
            cur = t
        glue = nxt is not None              # a cut text node ends the fragment
    if cur.strip():
        frags.append(cur)
    return frags


def rebuild_docx(values, max_hidden=MAX_HIDDEN):
    """Rebuild word/document.xml from certified bytes.

    Kept as is: every body element (paragraph, table, content control) whose
    bytes are all certified, or certified except bridged text nodes.
    Elsewhere: one 'missing data' paragraph per lost stretch, listing the
    certified text fragments of that stretch in order, separated by an
    ellipsis (the structure between fragments is unknown).
    Returns (xml bytes, stats) or (None, reason) when the document start is lost.
    """
    segs, bridged, shown = docx_segments(values, max_hidden)
    head_seg = segs[0]
    bs = head_seg.find(b"<w:body>")
    if bs < 0:
        return None, "document start not certified"
    head = head_seg[:bs + len(b"<w:body>")]
    segs = [head_seg[bs + len(b"<w:body>"):]] + segs[1:]
    # final section properties, if certified
    last = segs[-1]
    be = last.rfind(b"</w:body>")
    sect = b""
    if be >= 0:
        tail_part = last[:be]
        ms = None
        for m in SECT.finditer(tail_part):
            ms = m
        if ms and ms.end() == len(tail_part.rstrip()):
            sect = ms.group(0)
            tail_part = tail_part[:ms.start()]
        segs[-1] = tail_part
    out, lost, stats = [head], [], {"elements": 0, "bridged_nodes": bridged, "placeholder_bytes": shown,
                                    "missing_markers": 0, "fragments": 0, "fragment_bytes": 0}
    marker_no = [0]

    def flush_lost(force=False):
        if not lost and not force:
            return
        marker_no[0] += 1
        frags = [f for f in lost if f]
        runs = [b'<w:r><w:rPr><w:highlight w:val="yellow"/></w:rPr><w:t>[missing data %d]</w:t></w:r>' % marker_no[0]]
        if frags:
            text = FRAG_SEP + FRAG_SEP.join(frags) + FRAG_SEP
            runs.append(b'<w:r><w:rPr><w:color w:val="626F86"/></w:rPr><w:t xml:space="preserve">' + text + b"</w:t></w:r>")
        out.append(b"<w:p>" + b"".join(runs) + b"</w:p>")
        stats["missing_markers"] += 1
        stats["fragments"] += len(frags)
        stats["fragment_bytes"] += sum(len(f) for f in frags)
        lost.clear()

    for si, seg in enumerate(segs):
        toks = DOC_TOKEN.findall(seg)
        if si > 0:
            lost.append(b"")                    # an unknown region lies before this segment
        k = 0
        # In the first segment we are synchronised at body level; afterwards the
        # first token may be partial, and nested content may precede the next
        # body element. Only complete, certified body elements are kept.
        frag_start = 0
        while k < len(toks):
            kind, name = _tok_kind(toks[k])
            if kind == "open" and name in BODY_ELEMENTS and not (si > 0 and k == 0):
                e = _element_end(toks, k)
                if e is not None:
                    lost.extend(_fragments(toks[frag_start:k], si > 0 and frag_start == 0))
                    if any(lost):
                        flush_lost()
                    elif lost:
                        flush_lost()
                    out.append(b"".join(toks[k:e + 1]))
                    stats["elements"] += 1
                    k = e + 1
                    frag_start = k
                    continue
            k += 1
        lost.extend(_fragments(toks[frag_start:], si > 0 and frag_start == 0))
    if lost:
        flush_lost()
    out.append(sect + b"</w:body></w:document>")
    return b"".join(out), stats
