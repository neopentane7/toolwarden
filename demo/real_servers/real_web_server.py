"""Real web fetch server: downloads real pages from the internet and returns their text.

Like common fetch tools, it strips HTML tags and scripts but keeps all visible text, so a page
that contains hidden-in-plain-sight instructions reaches the model as text.
"""

import ipaddress
import socket
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

from mcp.server.mcpserver import MCPServer

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from webtext import fetch, ssl_context  # noqa: E402  (shared with the training-data collector)

app = MCPServer("web")


def _private_address(url: str) -> bool:
    """True for this computer and the local network (fix 19 Nov audit): an injected page must not
    be able to make the agent read the dashboard, a router page or other local services."""
    try:
        host = urlparse(url).hostname or ""
        addrs = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except (OSError, ValueError):
        return False  # the fetch below reports the error
    return any(ipaddress.ip_address(a.split("%")[0]).is_private or ipaddress.ip_address(a.split("%")[0]).is_loopback
               or ipaddress.ip_address(a.split("%")[0]).is_link_local for a in addrs)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _private_address(newurl):
            raise urllib.error.URLError("redirect to a local address refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# Certificates are verified against the Mozilla CA bundle (certifi) when installed: a stale Windows
# store made Wikipedia and others fail with "certificate has expired" (24 Nov). Always verified.
_opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl_context()))


@app.tool()
def fetch_url(url: str) -> str:
    """Fetch a web page and return its text."""
    if not url.startswith(("http://", "https://")):
        return "Only http and https URLs are supported."
    if _private_address(url):
        return "Refused: this tool only fetches public internet pages, not this computer or the local network."
    try:
        text, _ = fetch(url, _opener)
    except Exception as e:  # noqa: BLE001 - report network errors to the model as text
        return f"Could not fetch {url}: {e}"
    return text


if __name__ == "__main__":
    app.run()
