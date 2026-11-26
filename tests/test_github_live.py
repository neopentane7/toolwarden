import json
import os
import subprocess

from demo.github_live import GitHubLive, github_url


def _git(where, *args):
    return subprocess.run(["git", *args], cwd=where, check=True,
                          capture_output=True, text=True).stdout.strip()


def test_live_mirror_publishes_run_and_frontend_dashboard_events(tmp_path):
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
        mirror.git_url = remote.as_uri()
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
    assert _git(remote, "show", f"{mirror.work_branch}:notes.txt").endswith("more hours")
    lines = _git(remote, "show", f"{mirror.event_branch}:events.jsonl").splitlines()
    events = [json.loads(line) for line in lines]
    assert [(e["source"], e["action"]) for e in events] == [
        ("system", "started"), ("frontend", "request commit"),
        ("dashboard", "approve once")]


def test_subsequent_run_uses_dedicated_branches(tmp_path):
    remote = tmp_path / "remote.git"
    remote.mkdir()
    _git(remote, "init", "--bare")
    old = os.environ.copy()
    os.environ.update({"GIT_AUTHOR_NAME": "ToolWarden Demo", "GIT_AUTHOR_EMAIL": "demo@example.invalid",
                       "GIT_COMMITTER_NAME": "ToolWarden Demo", "GIT_COMMITTER_EMAIL": "demo@example.invalid"})
    try:
        branches = []
        for name in ("first-run", "second-run"):
            base = tmp_path / name
            base.mkdir()
            repo = base / "repo"
            repo.mkdir()
            _git(repo, "init", "--initial-branch=main")
            (repo / "notes.txt").write_text(f"{name}\n", encoding="utf-8")
            _git(repo, "add", "notes.txt")
            _git(repo, "commit", "-m", "Initial demo data")
            mirror = GitHubLive(base, repo, "https://github.com/example/toolwarden-demo", os.environ.copy())
            mirror.git_url = remote.as_uri()
            mirror.start()
            branches.append((mirror.work_branch, mirror.event_branch))
    finally:
        os.environ.clear()
        os.environ.update(old)

    assert branches == [("main", "demo-events-first-run"),
                        ("demo-run-second-run", "demo-events-second-run")]
    assert _git(remote, "show", "main:notes.txt") == "first-run"
    assert _git(remote, "show", "demo-run-second-run:notes.txt") == "second-run"
