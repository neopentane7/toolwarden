"""Local model availability, loaded detectors, reviewer outcomes and fallbacks."""
import asyncio
import copy
import json
import threading
import time
import urllib.request


class HealthMonitor:
    def __init__(self, guard, model, url):
        self.guard, self.model, self.url = guard, model, url.rstrip('/')
        self.lock = threading.Lock()
        self.state = {"chat": {"status": "checking", "model": model}, "checked_at": None}
        self.task = None

    def snapshot(self):
        with self.lock: return copy.deepcopy(self.state)

    def _probe(self):
        try:
            with urllib.request.urlopen(self.url + '/api/tags', timeout=3) as response:
                names = {m['name'] for m in json.load(response).get('models', [])}
            loaded = set()
            try:
                with urllib.request.urlopen(self.url + '/api/ps', timeout=3) as response:
                    loaded = {m.get('name', m.get('model')) for m in json.load(response).get('models', [])}
            except Exception: pass
            status = 'loaded' if self.model in loaded else 'available' if self.model in names else 'missing'
            chat = {'status': status, 'model': self.model}
            reviewer_available = self.guard.policy.ai_reviewer.model in names
        except Exception:
            chat = {'status': 'unavailable', 'model': self.model}
            reviewer_available = False
        missing = self.guard.detector.fallbacks()
        ml = self.guard.detector.ml
        reviewer = dict(self.guard.reviewer_status, model=self.guard.policy.ai_reviewer.model)
        if self.guard.judge and not reviewer_available:
            reviewer['status'] = 'unavailable'
        detectors = {'status': 'fallback' if missing else 'ready', 'loaded': sorted(ml.models), 'fallbacks': missing,
                     'content_mode': self.guard.policy.detectors.content}
        with self.lock:
            self.state = {'chat': chat, 'reviewer': reviewer, 'detectors': detectors, 'checked_at': time.time()}
        # Contains no account tokens or source contents. Dashboard reads this snapshot.
        target = self.guard.state_dir / 'health.json'
        temp = target.with_suffix('.tmp')
        temp.write_text(json.dumps(self.state), encoding='utf-8')
        temp.replace(target)

    async def run(self):
        while True:
            try: await asyncio.to_thread(self._probe)
            except (OSError, AttributeError): pass
            await asyncio.sleep(10)

    def start(self): self.task = asyncio.create_task(self.run())

    async def close(self):
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
