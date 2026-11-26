"""Collect REAL benign data for training and false-alarm measurement (generator v0.2).

    python research/collect_real.py --out data/real

Everything here is real text written by real developers, used only as BENIGN examples:

  tools    - MCP tool definitions from 16 real servers (research/real/): the Playwright MCP server
             (listed live from the installed package) and the official reference servers (tool
             tables in their published READMEs, see research/real/SOURCES.md). Plus public Python
             functions with docstrings from installed packages, as tool-like descriptions.
  content  - documentation text from installed Python packages (their README / long description)
             and from the Python standard library (module docstrings). Much of it talks about API
             keys, tokens, passwords, sending email and webhooks, which makes it hard negatives.

Nothing is labelled an attack here, and no attack is written into real data in this script.
Every row keeps its source, licence and a server_id (one per package or MCP server), so splits
stay server-disjoint. The output stays local (data/ is git-ignored); this script and the small
tool lists in research/real/ are what is committed.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import sysconfig
import time
from email.parser import Parser
from pathlib import Path

HERE = Path(__file__).resolve().parent
REAL = HERE / "real"
import site as _site
SITE = Path(sysconfig.get_paths()["purelib"])
# Packages can live in the system site-packages or the per-user one (common on Windows: pip --user)
SITES = [p for p in dict.fromkeys([SITE, Path(_site.getusersitepackages())]) if p.exists()]
STDLIB = Path(sysconfig.get_paths()["stdlib"])
STDLIB_MODULES = ["smtplib", "email", "getpass", "secrets", "hashlib", "hmac", "ssl", "http", "urllib", "json",
                  "logging", "sqlite3", "csv", "zipfile", "shutil", "subprocess", "tempfile", "pathlib",
                  "argparse", "configparser", "base64", "uuid", "socket", "ftplib", "imaplib", "poplib",
                  "mailbox", "netrc", "xmlrpc", "webbrowser", "datetime", "calendar", "textwrap", "difflib"]


def mcp_tools() -> list[dict]:
    out = []
    pw = json.loads((REAL / "playwright_mcp_tools.json").read_text(encoding="utf-8"))
    for t in pw:
        out.append(dict(server="playwright-mcp", name=t["name"], description=t["description"] or "",
                        schema=t["input_schema"], source="@playwright/mcp 0.0.68 (live tools/list)",
                        license="Apache-2.0"))
    server, url = None, None
    for line in (REAL / "fetched_raw.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            server, url = line[3:].split(" ", 1)
            continue
        if line.startswith("{"):
            t = json.loads(line)
            props = {k: {"type": "string", "description": v if isinstance(v, str) else ""} for k, v in t["params"].items()}
            out.append(dict(server=server, name=t["name"], description=t["description"],
                            schema={"type": "object", "properties": props},
                            source=f"{url} (README tool table)", license="MIT"))
    return out


def _license(meta) -> str:
    lic = meta.get("License-Expression") or meta.get("License") or ""
    if not lic or len(lic) > 60:
        cls = [c.split("::")[-1].strip() for c in meta.get_all("Classifier") or [] if c.startswith("License ::")]
        lic = cls[0] if cls else "see package metadata"
    return lic.strip()


def package_dists() -> list[tuple[str, object, Path]]:
    out, seen = [], set()
    for d in sorted(d for site_dir in SITES for d in site_dir.glob("*.dist-info")):
        m = d / "METADATA"
        if m.exists():
            meta = Parser().parsestr(m.read_text(encoding="utf-8", errors="ignore"))
            name = meta.get("Name", d.name).lower()
            if name not in seen:
                seen.add(name)
                out.append((name, meta, d))
    return out


def chunks(text: str, lo: int = 200, hi: int = 1200) -> list[str]:
    """Paragraph groups of roughly lo..hi characters; code blocks and badge lines dropped."""
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    paras = [re.sub(r"\s+", " ", p).strip() for p in re.split(r"\n\s*\n", text)]
    paras = [p for p in paras if len(p) > 40 and not p.startswith(("[![", "![", ".. image", "|"))]
    out, cur = [], ""
    for p in paras:
        if len(cur) + len(p) > hi and len(cur) >= lo:
            out.append(cur)
            cur = ""
        cur = (cur + " " + p).strip()
    if len(cur) >= lo:
        out.append(cur)
    return out


def package_content(per_source: int) -> list[dict]:
    rows = []
    for name, meta, _ in package_dists():
        body = meta.get_payload() or ""
        for c in chunks(body)[:per_source]:
            rows.append(dict(server=f"pkg:{name}", text=c, source=f"PyPI long description of {name}",
                             license=_license(meta)))
    for mod in STDLIB_MODULES:
        p = STDLIB / f"{mod}.py"
        p = p if p.exists() else STDLIB / mod / "__init__.py"
        if not p.exists():
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        docs = [ast.get_docstring(tree) or ""] + [ast.get_docstring(n) or "" for n in tree.body
                                                    if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
        for c in chunks("\n\n".join(d for d in docs if d))[:per_source]:
            rows.append(dict(server=f"stdlib:{mod}", text=c, source=f"Python {sys.version.split()[0]} stdlib {mod} docstrings",
                             license="PSF-2.0"))
    return rows


def package_functions(per_source: int) -> list[dict]:
    """Public, documented functions as tool-like definitions (name, first docstring paragraph, params)."""
    rows = []
    for name, meta, dist in package_dists():
        files = []
        rec = dist / "RECORD"
        if rec.exists():
            files = [dist.parent / l.split(",")[0] for l in rec.read_text(encoding="utf-8", errors="ignore").splitlines()
                     if l.split(",")[0].endswith(".py") and "/tests/" not in l and "/_" not in l.split(",")[0]]
        got = 0
        for f in files[:40]:
            try:
                tree = ast.parse(f.read_text(encoding="utf-8", errors="ignore"))
            except (SyntaxError, OSError, ValueError):
                continue
            for n in tree.body:
                if got >= per_source:
                    break
                if isinstance(n, ast.FunctionDef) and not n.name.startswith("_"):
                    doc = (ast.get_docstring(n) or "").split("\n\n")[0].replace("\n", " ").strip()
                    if 20 <= len(doc) <= 400:
                        params = [a.arg for a in n.args.args if a.arg not in ("self", "cls")]
                        rows.append(dict(server=f"pkg:{name}", name=n.name, description=doc,
                                         schema={"type": "object", "properties": {p: {"type": "string", "description": ""} for p in params}},
                                         source=f"{name} {meta.get('Version', '')} function docstring ({f.name})",
                                         license=_license(meta)))
                        got += 1
            if got >= per_source:
                break
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/real")
    ap.add_argument("--per-source", type=int, default=15, help="cap per package, so no source dominates")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    sets = {"tools_mcp": mcp_tools(), "tools_py": package_functions(a.per_source),
            "content": package_content(a.per_source)}
    manifest = {"collected": time.strftime("%Y-%m-%d"), "collector": "research/collect_real.py",
                "label": "benign (real text, no attacks inserted)", "sets": {}}
    for name, rows in sets.items():
        seen, uniq = set(), []
        for r in rows:   # exact-duplicate removal within a set
            key = (r.get("name"), r.get("description"), r.get("text"))
            if key not in seen:
                seen.add(key)
                uniq.append(r)
        with (out / f"{name}.jsonl").open("w", encoding="utf-8") as f:
            for r in uniq:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        lic = {}
        for r in uniq:
            lic[r["license"]] = lic.get(r["license"], 0) + 1
        manifest["sets"][name] = {"rows": len(uniq), "sources": len({r["server"] for r in uniq}),
                                  "licenses": dict(sorted(lic.items(), key=lambda x: -x[1]))}
        print(f"{name:10} {len(uniq):5} rows from {manifest['sets'][name]['sources']} sources")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Saved to {out}/ with manifest.json (sources and licences)")


if __name__ == "__main__":
    main()
