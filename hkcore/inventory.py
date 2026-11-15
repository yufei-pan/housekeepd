"""A tool's package and program rows, as one fenced block, and the one place they leave a run's text.

A tool prints ```inventory with one row a line, five tab-separated fields (hktool's Report.block):
kind, source, name, version, flags. InventoryFilter is the block for that fence on a run's blocks.Walker: it holds the
rows, and says what it dropped in one dim line at the end. So the block never reaches `latest`, blocks.parse, a
stream or /api/status. Engine._apply_ok, for a scheduled run only, gives the rows to Store.inventory_apply. A block is
bounded by the runner's output cap (runner.OUTPUT_CAP).

The walker reads the fences, with blocks.segments()'s rules, so an inventory fence inside a `log` or `code` fence
stays text."""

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
    """The block of an ```inventory fence on a blocks.Walker: its lines leave the text, and end() gives the line for
    any bad rows.

    `rows` holds every good row, an unclosed block's too. `seen` says a block opened. `whole` says every block that
    opened also closed: false with no block, and false for a run cut in the middle of one, whose missing rows say
    nothing."""

    def __init__(self):
        self.rows = []
        self.seen = False
        self.whole = False
        self._bad = 0

    def open(self, info, raw):
        self.seen, self.whole = True, False

    def line(self, line, raw):
        if line:
            row = _row(line)
            if row is None:
                self._bad += 1
            else:
                self.rows.append(row)

    def close(self, raw):
        self.whole = True
        return ""

    def end(self):
        bad, self._bad = self._bad, 0
        return "{{dim:inventory: %d bad rows dropped}}\n" % bad if bad else ""
