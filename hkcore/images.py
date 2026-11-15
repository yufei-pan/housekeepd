"""Images from tools as base64 blocks, so a tool on a remote host can show one too.

A tool on any host may print an image as a fenced block, ```image <name> <alt>, whose body is the file in base64
(hktool's Report.image). ImageFilter is the block for that fence on a run's blocks.Walker: it holds an image block
until it closes, and replaces it with one markdown line. A PNG or JPEG (checked by its magic bytes)
is written into the run's own output folder under a safe name of ours and becomes `![alt](name)`; anything else
becomes a dim "dropped" line. The base64 text never passes through, so it never reaches the card's stored text
or /api/status. The block is bounded by the runner's output cap (runner.OUTPUT_CAP), a run by IMAGES_MAX images,
and the run folders together by the daemon's clean_out.

The walker reads the fences, with blocks.segments()'s rules, so an image fence inside a `log` or `code` fence stays
text."""
import base64
import binascii
import os
import re

from hkcore import scrub

DROPPED = "{{dim:image dropped: not a PNG or JPEG}}\n"
_MAGIC = ((b"\x89PNG\r\n\x1a\n", ".png"), (b"\xff\xd8\xff", ".jpg"))
_WS = re.compile(rb"\s+")
IMAGES_MAX = 8    # per run: later image blocks are dropped, so one run cannot make thousands of files


def _alt(text, known=()):
    """One line, without the brackets that would end the markdown image's alt text. It is stored in the card's output,
    which the door redacts: cut outside any span the door hides with the `known` values."""
    text = " ".join(text.replace("[", "(").replace("]", ")").split())
    return text[:scrub.cut_back(text, 200, known)]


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
    """The block of an ```image fence on a blocks.Walker: close() gives the markdown image or the dropped line, and
    end() the dropped line for an image fence that never closed. The folder is made when the first image is written,
    so a run without images, or one whose folder cannot be made, costs only its images."""

    def __init__(self, out_dir, run_id, known=()):
        self.out_dir, self.run_id, self.known = out_dir, run_id, known
        self._image = None    # (name, alt, body lines) while an image fence is open
        self._written = 0
        self._next = 1    # the next image's number in this run

    def open(self, info, raw):
        words = info.split(None, 1)    # its name, which no file takes (see _write), and its alt
        self._image = (words[0] if words else "", words[1] if len(words) > 1 else "", [])

    def line(self, line, raw):
        self._image[2].append(line)

    def close(self, raw):
        (_, alt, body), self._image = self._image, None
        return self._write(alt, "".join(body))

    def end(self):
        held, self._image = self._image, None
        return DROPPED if held is not None else ""

    def _write(self, alt, body):
        found = decode(body) if self._written < IMAGES_MAX else None
        if found is None:
            return DROPPED
        data, ext = found
        try:
            os.makedirs(self.out_dir, exist_ok=True)
        except OSError:
            return DROPPED
        # named by the run and a count, never by the tool's own name for it: that is text from outside, and a file's
        # name reaches the page's markdown and the disk without passing the door
        for n in range(self._next, self._next + 1000):
            fname = "%s-%d%s" % (self.run_id, n, ext)
            self._next = n + 1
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
            return "![%s](%s)\n" % (_alt(alt, self.known), fname)
        return DROPPED
