import base64
import os

from hkcore.images import DROPPED, ImageFilter
from hktool import Report

PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 3
JPEG = b"\xff\xd8\xff\xe0" + b"jpegdata" * 50
GIF = b"GIF89a" + b"x" * 40


def block(data, name, alt="", width=76):
    b = base64.b64encode(data).decode()
    body = "\n".join(b[i:i + width] for i in range(0, len(b), width))
    return "```image %s%s\n%s\n```\n" % (name, " " + alt if alt else "", body)


def run(text, out, pieces=None):
    f = ImageFilter(out)
    if pieces is None:
        return f.feed(text) + f.end()
    return "".join(f.feed(text[i:i + pieces]) for i in range(0, len(text), pieces)) + f.end()


def test_png_block_becomes_a_file_and_a_markdown_image(tmp_path):
    out = run("# Power\n" + block(PNG, "power_day.png", "Power today") + "after\n", tmp_path)
    assert out == "# Power\n![Power today](power_day.png)\nafter\n"
    assert (tmp_path / "power_day.png").read_bytes() == PNG


def test_report_image_round_trips(tmp_path, capsys):
    r = Report()
    r.image(PNG, "chart", alt="A chart")
    r.emit()
    out = run(capsys.readouterr().out, tmp_path)
    assert "![A chart](chart.png)" in out and (tmp_path / "chart.png").read_bytes() == PNG


def test_jpeg_name_gets_jpg_and_dedup_suffix(tmp_path):
    (tmp_path / "cam.jpg").write_bytes(b"a local tool's own file")
    out = run(block(JPEG, "cam.png") + block(JPEG, "cam.JPEG") + block(PNG, "cam"), tmp_path)
    assert out == "![](cam-2.jpg)\n![](cam-3.jpg)\n![](cam.png)\n"
    assert (tmp_path / "cam.jpg").read_bytes() == b"a local tool's own file"
    assert (tmp_path / "cam-2.jpg").read_bytes() == JPEG and (tmp_path / "cam-3.jpg").read_bytes() == JPEG
    assert sorted(os.listdir(tmp_path)) == ["cam-2.jpg", "cam-3.jpg", "cam.jpg", "cam.png"]


def test_unsafe_names_stay_inside_the_folder(tmp_path):
    out = run(block(PNG, "/etc/passwd") + block(PNG, "..") + block(PNG, ".hidden") + block(PNG, "a<b>\"c"), tmp_path)
    assert out == "![](etcpasswd.png)\n![](image.png)\n![](hidden.png)\n![](abc.png)\n"
    assert sorted(os.listdir(tmp_path)) == ["abc.png", "etcpasswd.png", "hidden.png", "image.png"]


def test_alt_cannot_break_out_of_the_markdown_image(tmp_path):
    assert run(block(PNG, "x", "a](javascript:x) [b"), tmp_path) == "![a)(javascript:x) (b](x.png)\n"


def test_gif_or_garbage_is_dropped_with_a_dim_line(tmp_path):
    bad = "```image g.png\n!!not base64!!\n```\n"
    half = "```image h.png\n" + base64.b64encode(PNG).decode()[:-1] + "\n```\n"    # bad padding
    empty = "```image e.png\n```\n"
    out = run(block(GIF, "g.gif") + bad + half + empty + "end\n", tmp_path)
    assert out == DROPPED * 4 + "end\n"
    assert DROPPED == "{{dim:image dropped: not a PNG or JPEG}}\n"
    assert os.listdir(tmp_path) == []


def test_unclosed_image_fence_is_dropped_at_end(tmp_path):
    b64 = base64.b64encode(PNG).decode()
    out = run("top\n```image x.png\n" + b64[:200] + "\n", tmp_path)
    assert out == "top\n" + DROPPED and b64[:40] not in out and os.listdir(tmp_path) == []


def test_image_fence_split_across_pieces(tmp_path):
    text = "a\r\n" + block(PNG, "p", "pic", width=76).replace("\n", "\r\n") + "b"
    for size in (1, 2, 7, 77):
        for f in tmp_path.iterdir():
            f.unlink()
        assert run(text, tmp_path, pieces=size) == "a\r\n![pic](p.png)\nb"
        assert (tmp_path / "p.png").read_bytes() == PNG


def test_closing_fence_without_a_newline_at_the_end(tmp_path):
    assert run(block(PNG, "p").rstrip("\n"), tmp_path) == "![](p.png)\n"


def test_text_inside_a_log_fence_that_looks_like_an_image_stays_text(tmp_path):
    inner = block(PNG, "x.png")
    text = "````log\n" + inner + "````\n" + "~~~\n" + inner + "~~~\n"
    assert run(text, tmp_path) == text and os.listdir(tmp_path) == []


def test_other_text_streams_through_at_once(tmp_path):
    f = ImageFilter(tmp_path)
    assert f.feed("line one\n") == "line one\n"
    assert f.feed("```status\nwarn x\n```\n") == "```status\nwarn x\n```\n"
    assert f.feed("```image y.png\nAAAA") == ""
    assert f.feed("\n```\nz") == DROPPED
    assert f.end() == "z"


def test_at_most_images_max_per_run(tmp_path):
    from hkcore.images import IMAGES_MAX
    assert IMAGES_MAX == 8
    out = run("".join(block(PNG, "same") for _ in range(IMAGES_MAX + 3)), tmp_path)
    assert out.count("](same") == IMAGES_MAX and out.count(DROPPED) == 3
    assert len(os.listdir(tmp_path)) == IMAGES_MAX


def test_the_folder_is_made_by_the_first_image_and_a_failure_drops_only_images(tmp_path):
    folder = tmp_path / "out" / "7"
    assert run("text\n", folder) == "text\n" and not folder.exists()
    assert run(block(PNG, "p"), folder) == "![](p.png)\n" and (folder / "p.png").exists()
    blocked = tmp_path / "file"
    blocked.write_text("a file where the folder should be")
    assert run("a\n" + block(PNG, "p") + "b\n", blocked / "7") == "a\n" + DROPPED + "b\n"
