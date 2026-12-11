"""Rebuild well-formed XML from certified spans separated by unknown regions.

Only certified bytes are used. At each unknown region the open elements of
the text before it are closed down to a container level, and the text after
it is skipped until it returns to that level, so partial elements on either
side are dropped rather than guessed. Office containers use their natural
repeating parent (sheetData for worksheets, w:body for documents).
"""

import re

TOKEN = re.compile(rb"<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\?.*?\?>|<[^<>]*>|[^<]+", re.S)
NAME = re.compile(rb"</?\s*([^\s/>]+)")
CONTAINERS = (b"sheetData", b"w:body", b"p:spTree", b"sst")


def tokens(data):
    for m in TOKEN.finditer(data):
        yield m.group(0)


def kind(tok):
    if not tok.startswith(b"<") or tok.startswith((b"<?", b"<!")):
        return "text", None
    name = NAME.match(tok).group(1)
    if tok.startswith(b"</"):
        return "close", name
    if tok.endswith(b"/>"):
        return "empty", name
    return "open", name


def trim_segment(seg, first, last):
    """Drop a partial tag at either end of a certified segment."""
    if not first:
        k = seg.find(b"<")
        seg = seg[k:] if k >= 0 else b""
    if not last:
        k = seg.rfind(b">")
        seg = seg[:k + 1] if k >= 0 else b""
    return seg


def splice(segments, marker=None):
    """segments: list of certified byte strings in order; unknown regions lie between them.

    marker(stack, gap_index) may return bytes to insert at a container-level splice.
    Returns (xml bytes, list of splice records).
    """
    out, stack, records = [], [], []
    opened = []          # len(out) before each open element's start tag
    for i, seg in enumerate(segments):
        seg = trim_segment(seg, i == 0, i == len(segments) - 1)
        toks = list(tokens(seg))
        j = 0
        if i:
            # Unmatched closers at the start of this segment describe the
            # elements still open at its first byte (innermost first).
            depth, closers = 0, []
            for t in toks:
                k, name = kind(t)
                if k == "open":
                    depth += 1
                elif k == "close":
                    if depth:
                        depth -= 1
                    else:
                        closers.append(name)
            ci = max((k for k, name in enumerate(stack) if name in CONTAINERS), default=None)
            same_row = row_continues(stack, opened, out, toks)
            if same_row is not None:
                # Worksheet row proven to continue: keep it, drop only partial cells.
                m, need = same_row
            elif ci is not None:
                # Keep the container open; everything opened below it inside the
                # gap closes before the container's own closer (if present).
                m = ci + 1
                need = closers.index(stack[ci]) if stack[ci] in closers else len(closers)
            elif closers:
                outer = list(reversed(closers))       # outermost first
                m = 0
                while m < min(len(stack), len(outer)) and stack[m] == outer[m]:
                    m += 1
                need = len(outer) - m
            else:
                m, need = len(stack), 0
            if len(stack) > m:                        # drop the partial element before the gap
                del out[opened[m]:]
                del stack[m:], opened[m:]
            if marker:
                ins = marker(stack, i)
                if ins:
                    out.append(ins)
            records.append({"gap": i, "kept_depth": m, "closed": len(closers)})
            # skip the remainder of elements opened inside the gap
            depth = 0
            while j < len(toks) and need > 0:
                k, _ = kind(toks[j])
                if k == "open":
                    depth += 1
                elif k == "close":
                    if depth:
                        depth -= 1
                    else:
                        need -= 1
                j += 1
        for t in toks[j:]:
            k, name = kind(t)
            if k == "open":
                stack.append(name)
                opened.append(len(out))
            elif k == "close":
                if name in stack:
                    while stack and stack[-1] != name:
                        out.append(b"</" + stack.pop() + b">")
                        opened.pop()
                    stack.pop()
                    opened.pop()
                else:
                    continue
            out.append(t)
    while stack:
        out.append(b"</" + stack.pop() + b">")
    return b"".join(out), records


ROW_ATTR = re.compile(rb'\sr="(\d+)"')
CELL_ATTR = re.compile(rb'\sr="[A-Z]+(\d+)"')


def row_continues(stack, opened, out, toks):
    """If an open <row r=N> resumes after the gap (its next cell is in row N), return (m, need)."""
    if b"row" not in stack:
        return None
    ri = len(stack) - 1 - stack[::-1].index(b"row")
    m = ROW_ATTR.search(out[opened[ri]])
    if not m:
        return None
    depth, closers = 0, 0
    for t in toks:
        k, name = kind(t)
        if k == "close":
            if depth:
                depth -= 1
                continue
            if name == b"row":
                return None
            closers += 1
        elif k in ("open", "empty"):
            if name == b"c" and depth == 0:
                cm = CELL_ATTR.search(t)
                return (ri + 1, closers) if cm and cm.group(1) == m.group(1) else None
            if k == "open":
                depth += 1
    return None


def docx_marker(stack, i, nbytes=None):
    if stack and stack[-1] == b"w:body":
        text = "[missing data %d]" % i
        return (b'<w:p><w:r><w:rPr><w:highlight w:val="yellow"/></w:rPr><w:t>'
                + text.encode() + b"</w:t></w:r></w:p>")
    return None
