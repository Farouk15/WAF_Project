"""
Input canonicalisation (normalisation) before inspection.

Attackers hide payloads behind encodings: %27 instead of ', %253C (double
encoding) instead of <, &#x3C; HTML entities, full-width Unicode letters,
mixed case, tabs/newlines, or SQL comments inside keywords (UN/**/ION).
Signature rules can only see an attack if the input is first turned into one
canonical form.

Safety limits ("avoid unsafe or excessive decoding"):
  * at most `max_decode_passes` URL-decoding passes (default 3);
  * input is truncated to `max_inspect_length` characters before processing;
  * if the value would STILL decode further after the last pass, it is flagged
    as excessively encoded - legitimate clients do not triple-encode data.
The canonical forms are used ONLY for inspection.  The original, unmodified
request is what gets forwarded to the backend.
"""
from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, unquote_plus

PERCENT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
IIS_UNICODE_RE = re.compile(r"%u([0-9A-Fa-f]{4})")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u2028\u2029\ufeff]")
WHITESPACE_RE = re.compile(r"\s+")
VERSIONED_COMMENT_RE = re.compile(r"/\*!\d*(.*?)\*/", re.S)   # MySQL /*!50000UNION*/
INLINE_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)


@dataclass
class CanonicalForms:
    original: str
    normalized: str      # decoded, entity-unescaped, NFKC, lower-case, whitespace collapsed
    no_comments: str     # normalized with /* ... */ comments replaced by a space
    compact: str         # normalized with ALL whitespace removed
    decode_passes: int
    excessive_encoding: bool
    truncated: bool

    def get(self, form: str) -> str:
        return getattr(self, form)


def url_decode(value: str, max_passes: int, plus_as_space: bool) -> tuple[str, int, bool]:
    """Repeatedly percent-decode until the value stops changing or max_passes is reached.

    Returns (decoded_value, passes_used, still_encoded_after_limit).
    '+' means space only in the first pass of query/form data (application/x-www-form-urlencoded).
    """
    current = value
    passes = 0
    for i in range(max_passes):
        decoded = unquote_plus(current) if (plus_as_space and i == 0) else unquote(current)
        decoded = IIS_UNICODE_RE.sub(lambda m: chr(int(m.group(1), 16)), decoded)
        if decoded == current:
            break
        current = decoded
        passes += 1
    still_encoded = bool(PERCENT_ESCAPE_RE.search(current)) and unquote(current) != current \
        and passes >= max_passes
    return current, passes, still_encoded


def canonicalize(value: str, max_decode_passes: int = 3, max_length: int = 65536,
                 plus_as_space: bool = False, url_decode_enabled: bool = True) -> CanonicalForms:
    truncated = len(value) > max_length
    text = value[:max_length]

    passes, excessive = 0, False
    if url_decode_enabled:
        text, passes, excessive = url_decode(text, max_decode_passes, plus_as_space)

    # HTML entities: &lt; &#60; &#x3c; -> <   (two passes catch &amp;lt; style double encoding)
    for _ in range(2):
        unescaped = html.unescape(text)
        if unescaped == text:
            break
        text = unescaped

    # Unicode compatibility normalisation: full-width '＜ｓｃｒｉｐｔ＞' -> '<script>'
    text = unicodedata.normalize("NFKC", text)
    # Remove NUL bytes, other control characters and zero-width characters (<scr\x00ipt>)
    text = CONTROL_CHARS_RE.sub("", text)
    text = text.casefold()
    normalized = WHITESPACE_RE.sub(" ", text).strip()

    no_comments = VERSIONED_COMMENT_RE.sub(r" \1 ", normalized)
    no_comments = INLINE_COMMENT_RE.sub(" ", no_comments)
    no_comments = WHITESPACE_RE.sub(" ", no_comments).strip()

    compact = WHITESPACE_RE.sub("", normalized)

    return CanonicalForms(original=value, normalized=normalized, no_comments=no_comments,
                          compact=compact, decode_passes=passes, excessive_encoding=excessive,
                          truncated=truncated)
