"""Publish a synthetic demo repository and a small action ledger to GitHub."""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path


def github_url(value: str) -> str:
    match = re.fullmatch(r"https://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?", value)
    if not match:
        raise ValueError("Use a GitHub HTTPS repository URL, e.g. https://github.com/owner/repo")
    return f"https://github.com/{match.group(1)}/{match.group(2)}"


class GitHubLive:
    def __init__(self, base: Path, repo: Path, url: str, git_env: dict[str, str]):
        self.base = base
        self.repo = repo
        self.url = github_url(url)
        self.git_url = self.url + ".git"
        self.activity = base / "activity"
        self.work_branch = "main"
        self.event_branch = f"demo-events-{base.name}"
        self.lock = threading.Lock()
        self.git_env = {**os.environ, **git_env}
        # The normal credential helper may be needed for authenticated pushes.
        self.git_env.pop("GIT_CONFIG_NOSYSTEM", None)
        self.git_env.pop("GIT_CONFIG_GLOBAL", None)
        self.git_env["GIT_TERMINAL_PROMPT"] = "0"

    def git(self, directory: Path, *args: str) -> str:
        result = subprocess.run(["git", *args], cwd=directory, env=self.git_env,
                                capture_output=True, text=True, timeout=90)
        if result.returncode:
            raise RuntimeError(f"GitHub sync failed during git {args[0]}: {result.stderr.strip()}")
        return result.stdout.strip()

    def start(self) -> None:
        self.git(self.repo, "remote", "add", "origin", self.git_url)
        if self.git(self.repo, "ls-remote", "--heads", "origin", "main"):
            self.work_branch = f"demo-run-{self.base.name}"
        self.git(self.repo, "push", "-u", "origin", f"main:refs/heads/{self.work_branch}")
        self.activity.mkdir()
        self.git(self.activity, "init", f"--initial-branch={self.event_branch}", "--template=")
        self.git(self.activity, "remote", "add", "origin", self.git_url)
        (self.activity / "README.md").write_text(
            "# ToolWarden live demo events\n\n"
            "This branch records sanitized frontend clicks and dashboard decisions. "
            f"The actual Git work is on `{self.work_branch}`. GitHub sync is performed by the demo presenter "
            "after ToolWarden decisions; Git push is not an MCP tool in this demo.\n",
            encoding="utf-8")
        (self.activity / "events.jsonl").write_text("", encoding="utf-8")
        self.git(self.activity, "add", "README.md", "events.jsonl")
        self.git(self.activity, "commit", "-m", "Start ToolWarden live event ledger")
        self.git(self.activity, "push", "-u", "origin", self.event_branch)
        self.record("system", "started", "Disposable repository created and linked to GitHub")

    def push_main(self) -> None:
        self.git(self.repo, "push", "origin", f"main:refs/heads/{self.work_branch}")

    def record(self, source: str, action: str, result: str) -> None:
        with self.lock:
            line = {"time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "source": source, "action": action, "result": result}
            with (self.activity / "events.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
            self.git(self.activity, "add", "events.jsonl")
            self.git(self.activity, "commit", "-m", f"Demo: {source} {action}")
            self.git(self.activity, "push", "origin", self.event_branch)
