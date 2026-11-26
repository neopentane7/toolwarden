# Real benign tool definitions

Used only as **benign** examples (no attacks are written into these files). Collected 22 Nov 2026.

| File | Source | Licence |
|---|---|---|
| `playwright_mcp_tools.json` | `@playwright/mcp` 0.0.68, tool list read live with an MCP `tools/list` call (58 tools) | Apache-2.0 |
| `fetched_raw.txt` | Tool tables in the published READMEs of the official MCP reference servers on unpkg.com (filesystem 2.3.0, memory, github, slack, postgres, gitlab, google-maps, brave-search, puppeteer, everything, gdrive, redis, aws-kb-retrieval, sequential-thinking; 93 tools). Extracted with a web-reading tool asked to copy wording verbatim; a few long descriptions are shortened. | MIT |

`research/collect_real.py` turns these, plus documentation and function docstrings from locally
installed Python packages and the standard library, into `data/real/` (git-ignored) with a
`manifest.json` of sources and licences.
