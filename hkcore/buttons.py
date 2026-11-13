"""A card's fix buttons, and the one place a refused one leaves a run's text.

A tool prints a fix button as an ```action fence: one JSON object a line (or one JSON document), `{"label", "tool",
"args", "for"}`. ButtonFilter sits on a run's output stream, between inventory.InventoryFilter and images.ImageFilter,
and asks `refuse` about each button: a note (a string) takes it out, None leaves it. So a refused button never reaches
`latest`, blocks.parse, a stream, /api/detail or /api/status from a run made after the rule: no finding row, case,
push, offer or auto-run is made with it. Where it stood, one dim line says why (a card's page and `hk read` show it),
as images.DROPPED does for an image. That is what a card shows, never a guard: whether a restart runs is asked at the
one door every run passes (engine.Engine.run_now), and whether a stored fix (a finding row's button, a case's code, an
offer) is shown is asked when it is read (Engine._actions, cases.CaseBook.offered). All ask triage.refused_restart;
nothing stores its answer. Text kept from an earlier run (a kept detail) is not asked again: a button in it is drawn
as it was run, and its tap is refused at the door.

Fence rules are blocks.segments()'s, so an action fence inside a `log` or `code` fence stays text, and a fence that is
never closed reads as closed at the end of the text. Anything in an action fence that is not a button (a line that is
not JSON, an object that is no button) passes as it was."""
import json

from hkcore.blocks import _CLOSE, _LINES, _OPEN, _loads, _make_action


class ButtonFilter:
    """feed() a run's output piece by piece; it returns the text to pass on. end() returns the rest when the stream
    ends: a held partial line, and an action fence that never closed. The caller serialises the calls (Engine._run
    holds its lock around each). `refuse(action)`, with a blocks.Action, returns why its button goes or None."""

    def __init__(self, refuse):
        self._refuse = refuse
        self._tail = ""    # an incomplete last line
        self._fence = None    # the open fence's marker
        self._held = None    # (the opening line, [(line, raw line)]) while an action fence is open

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
        if self._held is not None:
            (opening, body), self._held, self._fence = self._held, None, None
            out += self._judge(opening, body, "")
        return out

    def _line(self, line, raw):
        """What one line (`raw` with its line ending) turns into."""
        if self._fence is None:
            o = _OPEN.match(line)
            if o and not (o.group(1)[0] == "`" and "`" in o.group(2)):
                self._fence = o.group(1)
                words = o.group(2).split(None, 1)
                if words and words[0].lower() == "action":
                    self._held = (raw, [])
                    return ""
            return raw
        c = _CLOSE.match(line)
        closes = bool(c) and c.group(1)[0] == self._fence[0] and len(c.group(1)) >= len(self._fence)
        if self._held is None:
            if closes:
                self._fence = None
            return raw
        if closes:
            (opening, body), self._held, self._fence = self._held, None, None
            return self._judge(opening, body, raw)
        self._held[1].append((line, raw))
        return ""

    def _why(self, item):
        action = _make_action(item)
        return self._refuse(action) if action is not None else None

    def _judge(self, opening, body, closing):
        """The held fence as it passes on: its lines less the refused buttons, one dim line after it for each. No
        button left, no fence."""
        whole = _loads("\n".join(line for line, _ in body))
        notes, kept = [], []
        if whole is not None:    # one JSON document: what is left is written one object a line
            for item in whole if isinstance(whole, list) else [whole]:
                why = self._why(item)
                if why:
                    notes.append(why)
                else:
                    kept.append(json.dumps(item) + "\n")
        else:    # one object a line: a line that is no button stays as it is
            for line, raw in body:
                item = _loads(line) if line.strip() else None
                why = self._why(item) if item is not None else None
                if why:
                    notes.append(why)
                else:
                    kept.append(raw)
        if not notes:
            return opening + "".join(raw for _, raw in body) + closing
        out = (opening + "".join(kept) + closing) if any(k.strip() for k in kept) else ""
        if out and not out.endswith(("\n", "\r")):
            out += "\n"
        return out + "".join("{{dim:%s}}\n" % n for n in notes)
