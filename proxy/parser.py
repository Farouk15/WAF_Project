"""
Strict HTTP/1.x request parser.

Why a custom parser?  Python's http.server merges/normalises headers before
our code sees them, which hides exactly the things that matter for HTTP
request smuggling (duplicate Content-Length headers, "Transfer-Encoding :"
with a space, obsolete line folding, ...).  This parser reads the raw bytes
from the client socket and rejects anything ambiguous with 400 Bad Request.

Parsing is done in two steps so that the server can answer
"Expect: 100-continue" only after the headers passed validation:

    head    = read_request_head(rfile, limits)
    framing = validate_framing(head, options)
    body    = read_body(rfile, framing, limits)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# RFC 9110 "token" characters for methods and header names.
TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
REQUEST_LINE_RE = re.compile(r"^([!#$%&'*+.^_`|~0-9A-Za-z-]+) ([^\s]+) HTTP/(\d)\.(\d)$")
CONTENT_LENGTH_RE = re.compile(r"^[0-9]{1,15}$")
CHUNK_SIZE_RE = re.compile(rb"^([0-9A-Fa-f]{1,8})(;[^\r\n]*)?\r\n$")
# Header values may contain visible ASCII, obs-text, space and horizontal tab.
INVALID_VALUE_CHARS_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

CATEGORY_PROTOCOL = "Protocol Violation"
CATEGORY_SMUGGLING = "HTTP Request Smuggling"


class HTTPParseError(Exception):
    """A request that must be rejected.  The connection is always closed afterwards."""

    def __init__(self, status: int, detail: str, category: str = CATEGORY_PROTOCOL):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.category = category


class ClientClosed(Exception):
    """The client closed the connection before sending a request (not an error)."""


@dataclass
class ParseLimits:
    max_request_line: int = 8190
    max_header_bytes: int = 16384
    max_header_count: int = 100
    max_body_bytes: int = 1048576


@dataclass
class FramingOptions:
    reject_duplicate_content_length: bool = True
    reject_cl_with_te: bool = True
    reject_te_in_http10: bool = True
    require_host_header: bool = True


@dataclass
class HTTPRequest:
    method: str
    target: str                      # raw request-target exactly as sent ("/search?q=a")
    path: str                        # raw path part (still percent-encoded)
    query: str                       # raw query string (still percent-encoded)
    version: str                     # "HTTP/1.1"
    headers: list = field(default_factory=list)   # list of (name, value) - order and duplicates kept
    body: bytes = b""

    def get_all(self, name: str) -> list:
        lname = name.lower()
        return [v for (n, v) in self.headers if n.lower() == lname]

    def get(self, name: str, default=None):
        values = self.get_all(name)
        return values[0] if values else default


@dataclass
class Framing:
    kind: str          # "none", "length" or "chunked"
    length: int = 0


def _readline(rfile, limit: int) -> bytes:
    """Read one line (up to limit bytes).  Raises if the line is too long."""
    line = rfile.readline(limit + 1)
    if len(line) > limit:
        raise HTTPParseError(431, "Header line too long")
    return line


def read_request_head(rfile, limits: ParseLimits) -> HTTPRequest:
    # --- request line --------------------------------------------------
    line = rfile.readline(limits.max_request_line + 1)
    if line in (b"\r\n",):
        # RFC 9112 2.2: a server SHOULD ignore at least one empty line before the request line.
        line = rfile.readline(limits.max_request_line + 1)
    if not line:
        raise ClientClosed()
    if len(line) > limits.max_request_line:
        raise HTTPParseError(414, "Request line too long")
    if not line.endswith(b"\r\n") or b"\n" in line[:-2] or b"\r" in line[:-2]:
        raise HTTPParseError(400, "Request line must end with CRLF and contain no bare CR/LF")

    try:
        text = line[:-2].decode("ascii")
    except UnicodeDecodeError:
        raise HTTPParseError(400, "Request line contains non-ASCII bytes")

    match = REQUEST_LINE_RE.match(text)
    if not match:
        raise HTTPParseError(400, "Malformed request line")
    method, target, major, minor = match.groups()
    if (major, minor) not in (("1", "0"), ("1", "1")):
        raise HTTPParseError(505, f"HTTP version {major}.{minor} not supported")
    version = f"HTTP/{major}.{minor}"

    if target == "*":
        if method != "OPTIONS":
            raise HTTPParseError(400, "Asterisk target only allowed with OPTIONS")
        path, query = "*", ""
    elif target.startswith("/"):
        path, _, query = target.partition("?")
        if "#" in target:
            raise HTTPParseError(400, "Fragment not allowed in request target")
    else:
        # absolute-form (http://host/...) is used for forward proxies; a reverse proxy refuses it.
        raise HTTPParseError(400, "Only origin-form request targets are accepted")

    # --- header fields -------------------------------------------------
    headers = []
    total = 0
    while True:
        hline = _readline(rfile, limits.max_header_bytes)
        if not hline:
            raise HTTPParseError(400, "Connection closed in the middle of the headers")
        total += len(hline)
        if total > limits.max_header_bytes:
            raise HTTPParseError(431, "Request header section too large")
        if hline == b"\r\n":
            break
        if not hline.endswith(b"\r\n") or b"\n" in hline[:-2] or b"\r" in hline[:-2]:
            raise HTTPParseError(400, "Header line must end with CRLF (bare LF/CR rejected)",
                                 CATEGORY_SMUGGLING)
        if hline[:1] in (b" ", b"\t"):
            raise HTTPParseError(400, "Obsolete header line folding is not allowed", CATEGORY_SMUGGLING)
        raw = hline[:-2].decode("latin-1")
        name, sep, value = raw.partition(":")
        if not sep:
            raise HTTPParseError(400, "Header line without a colon")
        if not TOKEN_RE.match(name):
            # Catches "Transfer-Encoding : chunked" (space before colon) and similar tricks.
            raise HTTPParseError(400, f"Invalid header name {name!r}", CATEGORY_SMUGGLING)
        value = value.strip(" \t")
        if INVALID_VALUE_CHARS_RE.search(value):
            raise HTTPParseError(400, f"Invalid control character in header {name!r}", CATEGORY_SMUGGLING)
        headers.append((name, value))
        if len(headers) > limits.max_header_count:
            raise HTTPParseError(431, "Too many header fields")

    return HTTPRequest(method=method, target=target, path=path, query=query,
                       version=version, headers=headers)


def validate_framing(req: HTTPRequest, opts: FramingOptions, limits: ParseLimits) -> Framing:
    """Decide how the body is delimited, rejecting every ambiguous combination."""
    cl_values = req.get_all("Content-Length")
    te_values = req.get_all("Transfer-Encoding")

    if opts.require_host_header and req.version == "HTTP/1.1":
        hosts = req.get_all("Host")
        if len(hosts) != 1:
            raise HTTPParseError(400, f"HTTP/1.1 requires exactly one Host header (got {len(hosts)})",
                                 CATEGORY_SMUGGLING if len(hosts) > 1 else CATEGORY_PROTOCOL)
        if not hosts[0] or not re.match(r"^[A-Za-z0-9.\-_\[\]:]+$", hosts[0]):
            raise HTTPParseError(400, "Invalid Host header")

    if te_values:
        if req.version == "HTTP/1.0" and opts.reject_te_in_http10:
            raise HTTPParseError(400, "Transfer-Encoding is not valid in HTTP/1.0", CATEGORY_SMUGGLING)
        if cl_values and opts.reject_cl_with_te:
            raise HTTPParseError(400, "Both Content-Length and Transfer-Encoding present (CL.TE / TE.CL ambiguity)",
                                 CATEGORY_SMUGGLING)
        codings = [c.strip().lower() for v in te_values for c in v.split(",")]
        if codings != ["chunked"]:
            # Anything other than exactly one 'chunked' (e.g. 'chunked, identity', 'xchunked',
            # two TE headers) is a known smuggling trick, so it is refused.
            raise HTTPParseError(400, f"Unsupported or obfuscated Transfer-Encoding: {', '.join(te_values)!r}",
                                 CATEGORY_SMUGGLING)
        return Framing("chunked")

    if cl_values:
        if len(cl_values) > 1 and opts.reject_duplicate_content_length:
            raise HTTPParseError(400, f"Multiple Content-Length headers: {cl_values}", CATEGORY_SMUGGLING)
        distinct = {v.strip() for v in cl_values}
        if len(distinct) > 1:
            raise HTTPParseError(400, f"Conflicting Content-Length values: {cl_values}", CATEGORY_SMUGGLING)
        value = cl_values[0].strip()
        if not CONTENT_LENGTH_RE.match(value):
            # rejects "abc", "-1", "+5", "10, 10", "0x10", " 5 6" ...
            raise HTTPParseError(400, f"Invalid Content-Length value {value!r}", CATEGORY_SMUGGLING)
        length = int(value)
        if length > limits.max_body_bytes:
            raise HTTPParseError(413, f"Request body too large ({length} bytes)")
        return Framing("length", length)

    return Framing("none")


def _read_exact(rfile, n: int) -> bytes:
    data = rfile.read(n)
    if data is None or len(data) != n:
        raise HTTPParseError(400, f"Body shorter than declared (expected {n} bytes, got {len(data or b'')})")
    return data


def read_body(rfile, framing: Framing, limits: ParseLimits) -> bytes:
    if framing.kind == "none":
        return b""
    if framing.kind == "length":
        return _read_exact(rfile, framing.length) if framing.length else b""

    # --- strict chunked decoding ---------------------------------------
    body = bytearray()
    while True:
        size_line = rfile.readline(1024 + 1)
        if not size_line:
            raise HTTPParseError(400, "Connection closed inside chunked body")
        m = CHUNK_SIZE_RE.match(size_line)
        if not m:
            raise HTTPParseError(400, "Malformed chunk size line", CATEGORY_SMUGGLING)
        size = int(m.group(1), 16)
        if size == 0:
            break
        if len(body) + size > limits.max_body_bytes:
            raise HTTPParseError(413, "Chunked request body too large")
        body += _read_exact(rfile, size)
        if rfile.read(2) != b"\r\n":
            raise HTTPParseError(400, "Chunk data not followed by CRLF", CATEGORY_SMUGGLING)

    # trailer section: read and discard (never forwarded), must end with an empty line
    trailer_bytes = 0
    while True:
        line = rfile.readline(limits.max_header_bytes + 1)
        if not line:
            raise HTTPParseError(400, "Connection closed inside chunked trailer")
        trailer_bytes += len(line)
        if trailer_bytes > limits.max_header_bytes:
            raise HTTPParseError(431, "Chunked trailer too large")
        if line == b"\r\n":
            break
        if not line.endswith(b"\r\n"):
            raise HTTPParseError(400, "Malformed chunked trailer", CATEGORY_SMUGGLING)
    return bytes(body)
