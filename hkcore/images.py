"""Images from tools as base64 blocks (triage design: "Images from remote tools as base64").

A tool on any host may print an image as a fenced block, ```image <name> <alt>, whose body is the file in base64
(hktool's Report.image). ImageFilter sits on a run's output stream: it passes all other text through, holds an
image block until it closes, and replaces it with one markdown line. A PNG or JPEG (checked by its magic bytes)
is written into the run's own output folder under a safe name of ours and becomes `![alt](name)`; anything else
becomes a dim "dropped" line. The base64 text never passes through, so it never reaches the card's stored text
or /api/status. The block is bounded by the runner's output cap (runner.OUTPUT_CAP), a run by IMAGES_MAX images,
and the whole out folder by the daemon's clean_out.

Fence rules are blocks.segments()'s, so an image fence inside a `log` or `code` fence stays text."""
import base64
import binascii
import os
import re

from hkcore.blocks import _CLOSE, _LINES, _OPEN

DROPPED = "{{dim:image dropped: not a PNG or JPEG}}\n"
_MAGIC = ((b"\x89PNG\r\n\x1a\n", ".png"), (b"\xff\xd8\xff", ".jpg"))
_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]")
_IMAGE_EXT = re.compile(r"\.(png|jpe?g)$", re.IGNORECASE)
_WS = re.compile(rb"\s+")
NAME_MAX = 64
IMAGES_MAX = 8    # per run: later image blocks are dropped, so one run cannot make thousands of files


def safe_stem(name):
    """The name's stem with only [A-Za-z0-9_.-] kept, no image extension and no leading or trailing dots."""
    stem = _IMAGE_EXT.sub("", _UNSAFE.sub("", name)).strip(".")[:NAME_MAX].strip(".")
    return stem or "image"


def _alt(text):
    """One line, without the brackets that would end the markdown image's alt text."""
    return " ".join(text.replace("[", "(").replace("]", ")").split())[:200]


def decode(body):
    """The image's bytes and extension, or None: strict base64 (whitespace aside), a PNG or JPEG by magic."""
    try:
        data = base64.b64decode(_WS.sub(b"", body.encode("ascii")), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return None
    for magic, ext in _MAGIC:
        if data.startswith(magic):
            return data, ext
    return None


class ImageFilter:
    """feed() a run's output piece by piece; it returns the text to pass on. end() returns the rest when the
    stream ends: a held partial line, or the dropped line for an image fence that never closed. The caller
    serialises the calls (Engine._run holds its lock around each). The folder is made when the first image is
    written, so a run without images, or one whose folder cannot be made, costs only its images."""

    def __init__(self, out_dir):
        self.out_dir = out_dir
        self._tail = ""    # an incomplete last line
        self._fence = None    # the open fence's marker
        self._image = None    # (name, alt, body lines) while an image fence is open
        self._written = 0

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
        out = self._line(tail, tail) if tail else ""
        if self._image is not None:
            self._image, self._fence = None, None
            out += DROPPED
        return out

    def _line(self, line, raw):
        """What one line (`raw` with its line ending) turns into."""
        if self._fence is None:
            o = _OPEN.match(line)
            if o and not (o.group(1)[0] == "`" and "`" in o.group(2)):
                self._fence = o.group(1)
                words = o.group(2).split(None, 2)
                if words and words[0].lower() == "image":
                    self._image = (words[1] if len(words) > 1 else "", words[2] if len(words) > 2 else "", [])
                    return ""
            return raw
        c = _CLOSE.match(line)
        if c and c.group(1)[0] == self._fence[0] and len(c.group(1)) >= len(self._fence):
            self._fence = None
            if self._image is not None:
                name, alt, body = self._image
                self._image = None
                return self._write(name, alt, "".join(body))
            return raw
        if self._image is not None:
            self._image[2].append(line)
            return ""
        return raw

    def _write(self, name, alt, body):
        found = decode(body) if self._written < IMAGES_MAX else None
        if found is None:
            return DROPPED
        data, ext = found
        try:
            os.makedirs(self.out_dir, exist_ok=True)
        except OSError:
            return DROPPED
        stem = safe_stem(name)
        for n in range(1, 1000):
            fname = stem + ("-%d" % n if n > 1 else "") + ext
            try:
                fd = os.open(os.path.join(self.out_dir, fname),
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
            except FileExistsError:
                continue
            except OSError:
                return DROPPED
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
            except OSError:    # a full disk: no half image is left behind
                try:
                    os.unlink(os.path.join(self.out_dir, fname))
                except OSError:
                    pass
                return DROPPED
            self._written += 1
            return "![%s](%s)\n" % (_alt(alt), fname)
        return DROPPED
