"""A card's fix buttons, and the one place a refused one leaves a run's text.

A tool prints a fix button as an ```action fence: one JSON object a line (or one JSON document), `{"label", "tool",
"args", "for"}`. ButtonFilter is the block for that fence on a run's blocks.Walker, and asks `refuse` about each
button: a note (a string) takes it out, None leaves it. So a refused button never reaches
`latest`, blocks.parse, a stream, /api/detail or /api/status from a run made after the rule: no finding row, case,
push, offer or auto-run is made with it. Where it stood, one dim line says why (a card's page and `hk read` show it),
as images.DROPPED does for an image. That is what a card shows, never a guard: the rule
(triage.refused_restart) and every place that asks it are written once, in docs/design.md, "Units whose restart is
no fix".

The walker reads the fences, with blocks.segments()'s rules, so an action fence inside a `log` or `code` fence stays
text, and a fence that is never closed reads as closed at the end of the text. Anything in an action fence that is not
a button (a line that is not JSON, an object that is no button) passes as it was."""
import json

from hkcore.blocks import _loads, _make_action


class ButtonFilter:
    """The block of an ```action fence on a blocks.Walker: the fence is held until it closes, then passes on less its
    refused buttons; end() judges a fence still held, as one with no closing line. `refuse(action)`, with a
    blocks.Action, returns why its button goes or None."""

    def __init__(self, refuse):
        self._refuse = refuse
        self._held = None    # (the opening line, [(line, raw line)]) while an action fence is open

    def open(self, info, raw):
        self._held = (raw, [])

    def line(self, line, raw):
        self._held[1].append((line, raw))

    def close(self, raw):
        (opening, body), self._held = self._held, None
        return self._judge(opening, body, raw)

    def end(self):
        return self.close("") if self._held is not None else ""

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
