"""A tool's package and program rows, as one fenced block, and the one place they leave a run's text.

A tool prints ```inventory with one row a line, five tab-separated fields (hktool's Report.block):
kind, source, name, version, flags. InventoryFilter sits on a run's output stream ahead of images.ImageFilter: it
holds the rows, passes all other text on, and says what it dropped in one dim line at the end. So the block never
reaches `latest`, blocks.parse, a stream or /api/status. Engine._apply_ok, for a scheduled run only, gives the rows to
Store.inventory_apply. A block is bounded by the runner's output cap (runner.OUTPUT_CAP).

Fence rules are blocks.segments()'s, so an inventory fence inside a `log` or `code` fence stays text."""
from hkcore.blocks import _CLOSE, _LINES, _OPEN

KINDS = ("package", "kernel", "binary", "unit", "folder", "tool", "container")
OVERVIEW_KINDS = tuple(k for k in KINDS if k != "package")    # a read that asks for nothing: all but thousands of packages
READ_LATE_S = 86400    # a host not read for this long is late: the tool runs every 6 hours
WORDS_MAX = 64    # words in one search
FIELDS = 5
FIELD_MAX = 400    # characters
NAME_FIELD = 2


def _row(line):
    """The line's fields as a row, or None when it isn't one."""
    fields = tuple(line.split("\t"))
    if (len(fields) != FIELDS or fields[0] not in KINDS or not fields[NAME_FIELD].strip()
            or any(len(f) > FIELD_MAX for f in fields)):
        return None
    return fields


class InventoryFilter:
    """feed() a run's output piece by piece; it returns the text to pass on. end() returns the rest when the stream
    ends: a held partial line, and the line for any bad rows. The caller serialises the calls (Engine._run holds its
    lock around each).

    `rows` holds every good row, an unclosed block's too. `seen` says a block opened. `whole` says every block that
    opened also closed: false with no block, and false for a run cut in the middle of one, whose missing rows say
    nothing."""

    def __init__(self):
        self.rows = []
        self.seen = False
        self.whole = False
        self._tail = ""    # an incomplete last line
        self._fence = None    # the open fence's marker
        self._inside = False    # that fence is an inventory block
        self._bad = 0

    def feed(self, piece):
        data = self._tail + piece
        stop = len(data) - 1 if data.endswith("\r") else len(data)    # a "\r" may be half of a "\r\n"
        out, start = [], 0
        for m in _LINES.finditer(data, 0, stop):
            out.append(self._line(data[start:m.start()], data[start:m.end()]))
            start = m.end()
        self._tail = data[start:]
        return "".join(out)

    def end(self):
        tail, self._tail = self._tail, ""
        out = self._line(tail.removesuffix("\r"), tail) if tail else ""
        if self._bad:
            if out and not out.endswith(("\n", "\r")):
                out += "\n"
            out += "{{dim:inventory: %d bad rows dropped}}\n" % self._bad
            self._bad = 0
        return out

    def _line(self, line, raw):
        """What one line (`raw` with its line ending) turns into."""
        if self._fence is None:
            o = _OPEN.match(line)
            if o and not (o.group(1)[0] == "`" and "`" in o.group(2)):
                self._fence = o.group(1)
                words = o.group(2).split(None, 1)
                if words and words[0].lower() == "inventory":
                    self._inside, self.seen, self.whole = True, True, False
                    return ""
            return raw
        c = _CLOSE.match(line)
        if c and c.group(1)[0] == self._fence[0] and len(c.group(1)) >= len(self._fence):
            self._fence = None
            if self._inside:
                self._inside, self.whole = False, True
                return ""
            return raw
        if not self._inside:
            return raw
        if line:
            row = _row(line)
            if row is None:
                self._bad += 1
            else:
                self.rows.append(row)
        return ""
