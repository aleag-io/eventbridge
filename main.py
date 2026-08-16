import base64
import hashlib
import json
import logging
import os
import queue
import re
import socketserver
import threading
import time
import uuid
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib import error, request


logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("eventbridge")


def env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        logger.warning("Invalid int for %s=%r; using %d", name, value, default)
        return default


def env_float(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return float(value)
    except ValueError:
        logger.warning("Invalid float for %s=%r; using %.2f", name, value, default)
        return default


def as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


class DedupeCache:
    def __init__(self, ttl_seconds: int, max_size: int) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_size = max_size
        self._cache: Dict[str, float] = {}
        self._lock = threading.Lock()

    def seen_recently(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            expired = [k for k, ts in self._cache.items() if now - ts > self.ttl_seconds]
            for k in expired:
                del self._cache[k]

            if key in self._cache:
                self._cache[key] = now
                return True

            if len(self._cache) >= self.max_size:
                oldest_key = min(self._cache.keys(), key=lambda k: self._cache[k])
                del self._cache[oldest_key]

            self._cache[key] = now
            return False


class ConfigStore:
    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._config = self._defaults()
        self._compiled_rules: List[Tuple[Dict[str, Any], re.Pattern[str]]] = []
        self._set_compiled(self._config)
        self._load()

    def _defaults(self) -> Dict[str, Any]:
        seed_patterns = [p.strip() for p in os.getenv("MATCH_PATTERNS", "(fail|error|critical|unauthorized)").split(",") if p.strip()]
        rules = [
            {
                "id": str(uuid.uuid4()),
                "name": f"rule-{idx}",
                "pattern": pattern,
                "enabled": True,
            }
            for idx, pattern in enumerate(seed_patterns, start=1)
        ]
        return {
            "webhook_url": os.getenv("WEBHOOK_URL", ""),
            "webhook_token": os.getenv("WEBHOOK_TOKEN", ""),
            "source_name": os.getenv("SOURCE_NAME", "eventbridge"),
            "environment": os.getenv("ENVIRONMENT", "prod"),
            "rules": rules,
            "updated_at": now_iso(),
        }

    def _validate(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        rules_in = cfg.get("rules", [])
        if not isinstance(rules_in, list):
            raise ValueError("rules must be a list")

        rules: List[Dict[str, Any]] = []
        for idx, raw in enumerate(rules_in, start=1):
            if not isinstance(raw, dict):
                continue
            rule = {
                "id": str(raw.get("id") or uuid.uuid4()),
                "name": str(raw.get("name") or f"rule-{idx}").strip() or f"rule-{idx}",
                "pattern": str(raw.get("pattern") or "").strip(),
                "enabled": as_bool(raw.get("enabled", True)),
            }
            if rule["pattern"]:
                rules.append(rule)

        validated = {
            "webhook_url": str(cfg.get("webhook_url") or "").strip(),
            "webhook_token": str(cfg.get("webhook_token") or ""),
            "source_name": str(cfg.get("source_name") or "eventbridge").strip() or "eventbridge",
            "environment": str(cfg.get("environment") or "prod").strip() or "prod",
            "rules": rules,
            "updated_at": now_iso(),
        }

        for rule in validated["rules"]:
            re.compile(rule["pattern"], re.IGNORECASE)

        return validated

    def _set_compiled(self, cfg: Dict[str, Any]) -> None:
        compiled: List[Tuple[Dict[str, Any], re.Pattern[str]]] = []
        for rule in cfg.get("rules", []):
            if not as_bool(rule.get("enabled", True)):
                continue
            pattern = str(rule.get("pattern", "")).strip()
            if not pattern:
                continue
            compiled.append((rule, re.compile(pattern, re.IGNORECASE)))

        self._compiled_rules = compiled

    def _load(self) -> None:
        if not os.path.exists(self.path):
            self.save(self._config)
            return

        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                raise ValueError("config file must contain a JSON object")
            self.save(raw)
        except Exception as exc:
            logger.error("Failed to load config %s: %s", self.path, exc)

    def save(self, cfg: Dict[str, Any]) -> None:
        validated = self._validate(cfg)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(validated, f, indent=2)

        with self._lock:
            self._config = validated
            self._set_compiled(validated)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            cfg = dict(self._config)
            cfg["rules"] = [dict(r) for r in self._config.get("rules", [])]
            return cfg

    def public_snapshot(self) -> Dict[str, Any]:
        cfg = self.snapshot()
        cfg["webhook_token"] = ""
        cfg["has_webhook_token"] = bool(self.snapshot().get("webhook_token"))
        return cfg

    def update(self, patch: Dict[str, Any]) -> None:
        current = self.snapshot()
        next_cfg = dict(current)

        if "webhook_url" in patch:
            next_cfg["webhook_url"] = str(patch.get("webhook_url") or "").strip()
        if "webhook_token" in patch:
            incoming = str(patch.get("webhook_token") or "")
            if incoming == "__KEEP__":
                next_cfg["webhook_token"] = current.get("webhook_token", "")
            else:
                next_cfg["webhook_token"] = incoming
        if "source_name" in patch:
            next_cfg["source_name"] = str(patch.get("source_name") or "").strip()
        if "environment" in patch:
            next_cfg["environment"] = str(patch.get("environment") or "").strip()
        if "rules" in patch:
            next_cfg["rules"] = patch.get("rules")

        self.save(next_cfg)

    def match_rule(self, message: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            compiled = list(self._compiled_rules)
        for rule, pattern in compiled:
            if pattern.search(message):
                return rule
        return None

    def delivery(self) -> Dict[str, str]:
        with self._lock:
            return {
                "webhook_url": str(self._config.get("webhook_url", "")),
                "webhook_token": str(self._config.get("webhook_token", "")),
                "source_name": str(self._config.get("source_name", "eventbridge")),
                "environment": str(self._config.get("environment", "prod")),
            }


class WebhookClient:
    def __init__(self, timeout: int, retries: int, backoff_seconds: float) -> None:
        self.timeout = timeout
        self.retries = retries
        self.backoff_seconds = backoff_seconds

    def send(self, url: str, token: str, payload: Dict[str, Any]) -> Tuple[bool, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "eventbridge/1.0",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        body = json.dumps(payload).encode("utf-8")

        for attempt in range(1, self.retries + 2):
            req = request.Request(url, data=body, headers=headers, method="POST")
            try:
                with request.urlopen(req, timeout=self.timeout) as resp:
                    status = resp.getcode()
                    if 200 <= status < 300:
                        return True, f"HTTP {status}"
                    return False, f"HTTP {status}"
            except error.HTTPError as exc:
                if 400 <= exc.code < 500 and exc.code not in (408, 429):
                    return False, f"HTTP {exc.code}"
                if attempt > self.retries:
                    return False, f"HTTP {exc.code}"
            except (error.URLError, TimeoutError) as exc:
                if attempt > self.retries:
                    return False, f"Network error: {exc}"

            time.sleep(self.backoff_seconds * attempt)

        return False, "unknown error"


class EventBridge:
    def __init__(self) -> None:
        self.syslog_bind_host = os.getenv("SYSLOG_BIND_HOST", "0.0.0.0")
        self.syslog_port = env_int("SYSLOG_PORT", 5514)
        self.syslog_udp_enabled = os.getenv("SYSLOG_UDP_ENABLED", "true").lower() == "true"
        self.syslog_tcp_enabled = os.getenv("SYSLOG_TCP_ENABLED", "true").lower() == "true"

        self.web_bind_host = os.getenv("WEB_UI_BIND_HOST", "0.0.0.0")
        self.web_port = env_int("WEB_UI_PORT", 8088)
        self.web_username = os.getenv("WEB_UI_USERNAME", "admin")
        self.web_password = os.getenv("WEB_UI_PASSWORD", "")

        self.max_message_length = env_int("MAX_MESSAGE_LENGTH", 4096)
        self.queue_max_size = env_int("QUEUE_MAX_SIZE", 10000)
        self.config = ConfigStore(os.getenv("CONFIG_FILE", "/data/config.json"))
        self.dedupe = DedupeCache(env_int("DEDUPE_TTL_SECONDS", 120), env_int("DEDUPE_MAX_SIZE", 5000))
        self.webhook = WebhookClient(
            timeout=env_int("WEBHOOK_TIMEOUT_SECONDS", 10),
            retries=env_int("WEBHOOK_RETRIES", 3),
            backoff_seconds=env_float("WEBHOOK_BACKOFF_SECONDS", 1.5),
        )

        self.queue: "queue.Queue[Tuple[Dict[str, Any], str, str, str]]" = queue.Queue(maxsize=self.queue_max_size)
        self.last_webhook_warning = 0.0

    def render_ui(self) -> str:
        auth_state = "enabled" if self.web_password else "disabled"
        page = """<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
  <title>EventBridge Admin</title>
  <style>
    :root {{
      --bg: #eef3f9;
      --panel: #ffffff;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0f766e;
      --danger: #b91c1c;
      --border: #dbe4ee;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: radial-gradient(circle at 10% 10%, #d9f3ee, transparent 30%), var(--bg); font-family: ui-sans-serif, -apple-system, Segoe UI, sans-serif; color: var(--text); }}
    main {{ max-width: 980px; margin: 1.25rem auto; padding: 1rem; }}
    .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 1rem; margin-bottom: 1rem; box-shadow: 0 10px 28px rgba(15, 23, 42, 0.06); }}
    .row {{ display: grid; gap: 0.8rem; grid-template-columns: 1fr 1fr; }}
    label {{ display: block; color: var(--muted); font-size: 0.9rem; margin-bottom: 0.2rem; }}
    input, textarea {{ width: 100%; border: 1px solid var(--border); border-radius: 10px; padding: 0.55rem 0.65rem; font: inherit; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border-bottom: 1px solid var(--border); text-align: left; padding: 0.55rem; }}
    button {{ border: 0; border-radius: 10px; padding: 0.55rem 0.85rem; cursor: pointer; font-weight: 600; }}
    .primary {{ background: var(--accent); color: white; }}
    .danger {{ background: var(--danger); color: white; }}
    .toolbar {{ display: flex; gap: 0.6rem; flex-wrap: wrap; margin-top: 0.8rem; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    @media (max-width: 820px) {{ .row {{ grid-template-columns: 1fr; }} }}
  </style>
</head>
<body>
  <main>
    <section class=\"card\">
      <h1 style=\"margin:0\">EventBridge Admin</h1>
            <p class=\"meta\">Runtime config for syslog event routing. Auth is __AUTH_STATE__.</p>
    </section>

    <section class=\"card\">
      <div class=\"row\">
        <div>
          <label for=\"webhookUrl\">Claude Webhook URL</label>
          <input id=\"webhookUrl\" placeholder=\"https://...\" />
        </div>
        <div>
          <label for=\"webhookToken\">Webhook Token (blank = keep current)</label>
          <input id=\"webhookToken\" type=\"password\" />
        </div>
      </div>
      <div class=\"row\" style=\"margin-top: 0.8rem;\">
        <div>
          <label for=\"sourceName\">Source Name</label>
          <input id=\"sourceName\" />
        </div>
        <div>
          <label for=\"environment\">Environment</label>
          <input id=\"environment\" />
        </div>
      </div>
    </section>

    <section class=\"card\">
      <h2 style=\"margin-top:0\">Rules</h2>
      <p class=\"meta\">Rules are matched top-to-bottom. First matching rule sends the event.</p>
      <table>
        <thead>
          <tr><th>Enabled</th><th>Name</th><th>Regex</th><th>Action</th></tr>
        </thead>
        <tbody id=\"rulesBody\"></tbody>
      </table>
      <div class=\"toolbar\">
        <button onclick=\"addRule()\">Add Rule</button>
      </div>
    </section>

    <section class=\"card\">
      <label for=\"testMessage\">Test Message</label>
      <textarea id=\"testMessage\" rows=\"3\"></textarea>
      <div class=\"toolbar\">
        <button onclick=\"sendTest()\">Send Test</button>
      </div>
    </section>

    <section class=\"card\">
      <div class=\"toolbar\">
        <button class=\"primary\" onclick=\"saveConfig()\">Save</button>
        <button onclick=\"loadConfig()\">Reload</button>
      </div>
      <p id=\"status\" class=\"meta\"></p>
    </section>
  </main>

  <script>
    function status(text, isErr=false) {{
      const el = document.getElementById('status');
      el.textContent = text;
      el.style.color = isErr ? '#b91c1c' : '#475569';
    }}

    function row(rule = null) {{
      const tr = document.createElement('tr');
      tr.dataset.id = (rule && rule.id) || crypto.randomUUID();
      const name = (rule && rule.name) || '';
      const pattern = (rule && rule.pattern) || '';
      const enabled = !rule || rule.enabled !== false;
      tr.innerHTML = `
        <td><input type=\"checkbox\" class=\"enabled\" ${{enabled ? 'checked' : ''}} /></td>
        <td><input class=\"name\" value=\"${{name.replaceAll('"', '&quot;')}}\" /></td>
        <td><input class=\"pattern\" value=\"${{pattern.replaceAll('"', '&quot;')}}\" /></td>
        <td><button class=\"danger\" onclick=\"removeRule(this)\">Delete</button></td>
      `;
      return tr;
    }}

    function renderRules(rules) {{
      const body = document.getElementById('rulesBody');
      body.innerHTML = '';
      (rules || []).forEach(r => body.appendChild(row(r)));
      if (!rules || rules.length === 0) body.appendChild(row());
    }}

    function removeRule(btn) {{
      btn.closest('tr').remove();
    }}

    function addRule() {{
      document.getElementById('rulesBody').appendChild(row());
    }}

    function collectRules() {{
      return [...document.querySelectorAll('#rulesBody tr')].map((tr, idx) => {{
        return {{
          id: tr.dataset.id,
          name: tr.querySelector('.name').value.trim() || `rule-${{idx + 1}}`,
          pattern: tr.querySelector('.pattern').value.trim(),
          enabled: tr.querySelector('.enabled').checked,
        }};
      }}).filter(r => r.pattern);
    }}

    async function loadConfig() {{
      status('Loading...');
      const res = await fetch('/api/config');
      if (!res.ok) {{ status('Load failed', true); return; }}
      const data = await res.json();
      const cfg = data.config;
      document.getElementById('webhookUrl').value = cfg.webhook_url || '';
      document.getElementById('webhookToken').value = '';
      document.getElementById('sourceName').value = cfg.source_name || 'eventbridge';
      document.getElementById('environment').value = cfg.environment || 'prod';
      renderRules(cfg.rules || []);
      status(`Loaded config @ ${{cfg.updated_at || 'unknown'}}`);
    }}

    async function saveConfig() {{
      const token = document.getElementById('webhookToken').value;
      const payload = {{
        webhook_url: document.getElementById('webhookUrl').value.trim(),
        webhook_token: token ? token : '__KEEP__',
        source_name: document.getElementById('sourceName').value.trim(),
        environment: document.getElementById('environment').value.trim(),
        rules: collectRules(),
      }};
      const res = await fetch('/api/config', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(payload),
      }});
      if (!res.ok) {{
        const body = await res.json().catch(() => ({{ error: 'save_failed' }}));
        status(`Save failed: ${{body.error || 'unknown'}}`, true);
        return;
      }}
      status('Saved');
      await loadConfig();
    }}

    async function sendTest() {{
      const msg = document.getElementById('testMessage').value.trim();
      if (!msg) {{ status('Enter a test message', true); return; }}
      const res = await fetch('/api/test', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ message: msg }}),
      }});
      if (!res.ok) {{ status('Test send failed', true); return; }}
      status('Test sent');
    }}

    loadConfig().catch(() => status('Load failed', true));
  </script>
</body>
</html>
        """
        return page.replace("__AUTH_STATE__", auth_state)

    def process_message(self, message: str, sender_ip: str) -> None:
        if not message:
            return

        if len(message) > self.max_message_length:
            message = message[: self.max_message_length]

        rule = self.config.match_rule(message)
        if not rule:
            return

        delivery = self.config.delivery()
        webhook_url = delivery.get("webhook_url", "")
        webhook_token = delivery.get("webhook_token", "")
        if not webhook_url:
            now = time.time()
            if now - self.last_webhook_warning > 30:
                logger.warning("No webhook_url configured; dropping matched events")
                self.last_webhook_warning = now
            return

        fingerprint = sha256(f"{sender_ip}|{message}")
        if self.dedupe.seen_recently(fingerprint):
            return

        payload = {
            "event_type": "syslog.match",
            "source": delivery.get("source_name", "eventbridge"),
            "environment": delivery.get("environment", "prod"),
            "timestamp": now_iso(),
            "sender_ip": sender_ip,
            "message": message,
            "fingerprint": fingerprint,
            "matched_rule": {
                "id": rule.get("id"),
                "name": rule.get("name"),
                "pattern": rule.get("pattern"),
            },
        }

        try:
            self.queue.put_nowait((payload, fingerprint, webhook_url, webhook_token))
        except queue.Full:
            logger.warning("Queue full; dropped event %s", fingerprint[:12])

    def sender_loop(self) -> None:
        while True:
            payload, fingerprint, webhook_url, webhook_token = self.queue.get()
            ok, reason = self.webhook.send(webhook_url, webhook_token, payload)
            if ok:
                logger.info("Forwarded event %s (%s)", fingerprint[:12], reason)
            else:
                logger.error("Failed forwarding event %s: %s", fingerprint[:12], reason)
            self.queue.task_done()

    def run(self) -> None:
        if not self.syslog_tcp_enabled and not self.syslog_udp_enabled:
            raise ValueError("Enable at least one of SYSLOG_TCP_ENABLED or SYSLOG_UDP_ENABLED")

        sender_thread = threading.Thread(target=self.sender_loop, daemon=True)
        sender_thread.start()

        servers: List[Tuple[str, Any]] = []

        if self.syslog_udp_enabled:
            udp_server = socketserver.ThreadingUDPServer((self.syslog_bind_host, self.syslog_port), SyslogUDPHandler)
            udp_server.app = self
            threading.Thread(target=udp_server.serve_forever, daemon=True).start()
            servers.append(("udp", udp_server))
            logger.info("Syslog UDP listening on %s:%d", self.syslog_bind_host, self.syslog_port)

        if self.syslog_tcp_enabled:
            tcp_server = socketserver.ThreadingTCPServer((self.syslog_bind_host, self.syslog_port), SyslogTCPHandler)
            tcp_server.app = self
            threading.Thread(target=tcp_server.serve_forever, daemon=True).start()
            servers.append(("tcp", tcp_server))
            logger.info("Syslog TCP listening on %s:%d", self.syslog_bind_host, self.syslog_port)

        web_server = ThreadingHTTPServer((self.web_bind_host, self.web_port), AdminHandler)
        web_server.app = self
        threading.Thread(target=web_server.serve_forever, daemon=True).start()
        logger.info("Web UI listening on http://%s:%d", self.web_bind_host, self.web_port)

        if self.web_password:
            logger.info("Web UI auth enabled for user %s", self.web_username)
        else:
            logger.warning("Web UI auth disabled; set WEB_UI_PASSWORD")

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            for _, server in servers:
                server.shutdown()
                server.server_close()
            web_server.shutdown()
            web_server.server_close()


class SyslogUDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        payload = self.request[0].decode("utf-8", errors="replace").strip()
        app = self.server.app
        app.process_message(payload, self.client_address[0])


class SyslogTCPHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        app = self.server.app
        while True:
            line = self.rfile.readline()
            if not line:
                break
            payload = line.decode("utf-8", errors="replace").strip()
            app.process_message(payload, self.client_address[0])


class AdminHandler(BaseHTTPRequestHandler):
    def app(self) -> EventBridge:
        return self.server.app

    def is_authorized(self) -> bool:
        app = self.app()
        if not app.web_password:
            return True

        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Basic "):
            return False

        token = auth_header.split(" ", 1)[1].strip()
        try:
            decoded = base64.b64decode(token).decode("utf-8")
        except Exception:
            return False

        username, _, password = decoded.partition(":")
        return username == app.web_username and password == app.web_password

    def require_auth(self) -> bool:
        if self.is_authorized():
            return True
        self.send_response(HTTPStatus.UNAUTHORIZED)
        self.send_header("WWW-Authenticate", 'Basic realm="EventBridge"')
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"error":"unauthorized"}')
        return False

    def read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
            return body if isinstance(body, dict) else {}
        except json.JSONDecodeError:
            return {}

    def write_json(self, status: int, payload: Dict[str, Any]) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path.startswith("/api/") and not self.require_auth():
            return
        if self.path == "/" and not self.require_auth():
            return

        if self.path == "/":
            html = self.app().render_ui().encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if self.path == "/api/config":
            self.write_json(HTTPStatus.OK, {"config": self.app().config.public_snapshot()})
            return

        if self.path == "/healthz":
            self.write_json(HTTPStatus.OK, {"status": "ok"})
            return

        self.write_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:
        if not self.require_auth():
            return

        if self.path == "/api/config":
            payload = self.read_json()
            try:
                self.app().config.update(payload)
                self.write_json(HTTPStatus.OK, {"status": "saved"})
            except ValueError as exc:
                self.write_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if self.path == "/api/test":
            payload = self.read_json()
            message = str(payload.get("message", "")).strip()
            if not message:
                self.write_json(HTTPStatus.BAD_REQUEST, {"error": "message_required"})
                return
            self.app().process_message(message, "127.0.0.1")
            self.write_json(HTTPStatus.OK, {"status": "queued_if_matched"})
            return

        self.write_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def log_message(self, format: str, *args: Any) -> None:
        logger.info("admin %s - %s", self.client_address[0], format % args)


if __name__ == "__main__":
    EventBridge().run()
