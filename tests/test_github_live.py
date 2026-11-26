import json
import os
import subprocess

from demo.github_live import GitHubLive, github_url


def _git(where, *args):
    return subprocess.run(["git", *args], cwd=where, check=True,
                          capture_output=True, text=True).stdout.strip()


def test_live_mirror_publishes_main_and_frontend_dashboard_events(tmp_path):
    assert github_url("https://github.com/example/toolwarden-demo.git") == \
        "https://github.com/example/toolwarden-demo"
    remote = tmp_path / "remote.git"
    remote.mkdir()
    _git(remote, "init", "--bare")
    base = tmp_path / "run"
    base.mkdir()
    repo = base / "repo"
    repo.mkdir()
    _git(repo, "init", "--initial-branch=main")
    (repo / "notes.txt").write_text("invented content\n", encoding="utf-8")
    env = {"GIT_AUTHOR_NAME": "ToolWarden Demo", "GIT_AUTHOR_EMAIL": "demo@example.invalid",
           "GIT_COMMITTER_NAME": "ToolWarden Demo", "GIT_COMMITTER_EMAIL": "demo@example.invalid"}
    old = os.environ.copy()
    os.environ.update(env)
    try:
        _git(repo, "add", "notes.txt")
        _git(repo, "commit", "-m", "Initial demo data")
        mirror = GitHubLive(base, repo, "https://github.com/example/toolwarden-demo", env)
        mirror.git_url = str(remote)
        mirror.start()
        mirror.record("frontend", "request commit", "Held by ToolWarden")
        mirror.record("dashboard", "approve once", "Exact held commit approved")
        (repo / "notes.txt").write_text("invented content\nmore hours\n", encoding="utf-8")
        _git(repo, "add", "notes.txt")
        _git(repo, "commit", "-m", "Approved edit")
        mirror.push_main()
    finally:
        os.environ.clear()
        os.environ.update(old)
    assert _git(remote, "show", "main:notes.txt").endswith("more hours")
    lines = _git(remote, "show", "demo-events:events.jsonl").splitlines()
    events = [json.loads(line) for line in lines]
    assert [(e["source"], e["action"]) for e in events] == [
        ("system", "started"), ("frontend", "request commit"),
        ("dashboard", "approve once")]
