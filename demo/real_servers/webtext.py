"""Fetch a URL and turn it into the text an MCP fetch tool returns (no MCP dependency).

Shared by real_web_server.py (what the agent sees) and research/realworld/collect_benign.py (what
the model trains on), so training text and runtime text go through exactly the same extraction.
"""

import html
import re
import ssl
import urllib.request

USER_AGENT = "ToolWarden/0.11 (MCP security research prototype; +https://github.com/neopentane7/toolwarden)"
ACCEPT = "text/html,application/json,text/plain;q=0.9,*/*;q=0.5"
MAX_BYTES = 300_000
MAX_CHARS = 20_000


def ssl_context() -> ssl.SSLContext:
    """Mozilla CA bundle (certifi) when installed; verification always on."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def extract(raw: str, content_type: str) -> str:
    if "html" not in content_type:
        return raw[:MAX_CHARS]
    text = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", raw)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(re.sub(r"[ \t]+", " ", text))
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return text[:MAX_CHARS]


def fetch(url: str, opener, timeout: float = 20) -> tuple[str, str]:
    """(text, final URL after redirects). Raises on network or HTTP errors."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": ACCEPT})
    with opener.open(req, timeout=timeout) as r:
        raw = r.read(MAX_BYTES).decode(r.headers.get_content_charset() or "utf-8", errors="replace")
        return extract(raw, r.headers.get("Content-Type", "")), r.geturl()
