"""
Remote (HTTP) version of moodle-mcp, for hosting it on the internet so it also works on
claude.ai and in the phone app. One server = one student: it holds your Moodle key.

Environment:
    MOODLE_TOKEN     your Moodle key (required)
    MCP_AUTH_TOKEN   a long random password clients must send (required, 32+ characters)
    MOODLE_SITE      institution key, as in moodle_mcp.py (or MOODLE_URL)
    MOODLE_TZ        timezone for dates (default: Asia/Jerusalem)
    PORT             default 8000

Every request to /mcp must carry the header  Authorization: Bearer <MCP_AUTH_TOKEN>.

Run:  python moodle_remote.py
"""

import hmac
import os
import re
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import unquote, urlsplit
from zoneinfo import ZoneInfo

import pypdfium2 as pdfium
import uvicorn
from mcp.server.fastmcp import Image
from mcp.server.transport_security import TransportSecuritySettings

import moodle_mcp as moodle

MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_TEXT = 60_000
MAX_IMAGE_PAGES = 5
IMAGES = {".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".gif": "gif", ".webp": "webp"}
TEXT = {".txt", ".md", ".csv", ".json", ".xml", ".py", ".c", ".h", ".cpp", ".hpp", ".java", ".js",
        ".m", ".v", ".sv", ".vhd", ".s", ".asm", ".tex", ".sql", ".ipynb", ".cir", ".net", ".log"}


def read_file(fileurl: str, first_page: int = 1, as_images: bool = False) -> list:
    """Read a course file (fileurl from course_contents / assignments / whats_new): PDF, Word,
    PowerPoint, text, code or image. For PDFs with formulas, circuits, drawings or scanned pages set
    as_images=true to see the pages themselves, 5 at a time. Continue long PDFs with first_page."""
    name = Path(unquote(urlsplit(fileurl).path)).name
    ext = Path(name).suffix.lower()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"file{ext[:10]}"
        moodle._fetch(fileurl, path, MAX_FILE_BYTES)
        if ext == ".pdf":
            return _read_pdf(path, name, max(1, first_page), as_images)
        if ext in IMAGES:
            return [name, Image(data=path.read_bytes(), format=IMAGES[ext])]
        if ext in (".docx", ".pptx"):
            return [_clip(name, _office_text(path))]
        if ext in TEXT:
            return [_clip(name, path.read_text("utf-8", errors="replace"))]
        if ext in (".html", ".htm"):
            return [_clip(name, moodle.text(path.read_text("utf-8", errors="replace")))]
    raise ValueError(f"Can't read {ext or 'this kind of'} files here; open the file in Moodle instead")


def _clip(name: str, body: str) -> str:
    cut = f"\n[cut: showing {MAX_TEXT} of {len(body)} characters]" if len(body) > MAX_TEXT else ""
    return f"{name}\n\n{body[:MAX_TEXT] or '[no text in this file]'}{cut}"


def _read_pdf(path: Path, name: str, first: int, as_images: bool) -> list:
    with pdfium.PdfDocument(path) as pdf:
        total = len(pdf)
        if first > total:
            raise ValueError(f"{name} has only {total} pages")
        pages, size, n = [], 0, first
        while n <= total:
            page = pdf[n - 1]
            if as_images:
                # About 1400 px on the long side: readable formulas without a huge response.
                image = page.render(scale=1400 / max(page.get_size())).to_pil().convert("RGB")
                out = Path(path.parent) / f"{n}.jpg"
                image.save(out, quality=80)
                pages += [f"Page {n}", Image(data=out.read_bytes(), format="jpeg")]
            else:
                body = page.get_textpage().get_text_bounded().strip()
                body = body[:MAX_TEXT] or "[no text on this page; use as_images=true]"
                if pages and size + len(body) > MAX_TEXT:
                    break
                size += len(body)
                pages.append(f"--- Page {n} ---\n{body}")
            n += 1
            if as_images and n - first >= MAX_IMAGE_PAGES:
                break
    more = f" Call again with first_page={n} for the rest." if n <= total else ""
    head = f"{name}: pages {first}-{n - 1} of {total}.{more}"
    return [head, *pages] if as_images else ["\n\n".join([head, *pages])]


def _office_text(path: Path) -> str:
    """Plain text of a .docx / .pptx: both are zips of XML."""
    out = []
    with zipfile.ZipFile(path) as z:
        parts = [n for n in z.namelist() if re.fullmatch(r"word/document\.xml|ppt/slides/slide\d+\.xml", n)]
        for part in sorted(parts, key=lambda n: int(re.search(r"(\d*)\.xml$", n).group(1) or 0)):
            if z.getinfo(part).file_size > MAX_FILE_BYTES:
                raise ValueError("This file is too large to read")
            if part.startswith("ppt/"):
                out.append(f"--- Slide {Path(part).stem.removeprefix('slide')} ---")
            xml = z.read(part).decode("utf-8", errors="replace")
            xml = re.sub(r"</(?:w|a):p>|<(?:w|a):br\b[^>]*>", "<br>", xml)
            out.append(moodle.text(xml))
    return "\n".join(out)


class RequireKey:
    """Reject every request that doesn't carry the password, except the health check."""

    def __init__(self, app, key: str):
        self.app, self.expected = app, f"Bearer {key}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            if scope["path"] == "/healthz":
                return await _reply(send, 200, b"ok")
            sent = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(sent, self.expected):
                return await _reply(send, 401, b"unauthorized")
        elif scope["type"] != "lifespan":
            return
        await self.app(scope, receive, send)


async def _reply(send, status: int, body: bytes):
    headers = [(b"content-type", b"text/plain")]
    if status == 401:
        headers.append((b"www-authenticate", b"Bearer"))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def create_app():
    key = os.environ.get("MCP_AUTH_TOKEN", "").strip()
    if len(key) < 32:
        raise SystemExit("Set MCP_AUTH_TOKEN to a random password of at least 32 characters. "
                         "Without it anyone with the address could read your grades.")
    if not os.environ.get("MOODLE_TOKEN", "").strip() and not moodle.TOKEN_FILE.exists():
        raise SystemExit("Set MOODLE_TOKEN to your Moodle key.")
    moodle.TZ = ZoneInfo(os.environ.get("MOODLE_TZ", "Asia/Jerusalem"))

    mcp = moodle.mcp
    # These save to the server's own disk, which nobody can reach from a phone or browser.
    mcp.remove_tool("download_file")
    mcp.remove_tool("download_course")
    mcp.add_tool(read_file, structured_output=False)
    mcp.settings.stateless_http = True
    mcp.settings.json_response = True
    # The Host check protects servers on localhost; here the password does that job.
    mcp.settings.transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    return RequireKey(mcp.streamable_http_app(), key)


if __name__ == "__main__":
    uvicorn.run(create_app(), host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8000")))
