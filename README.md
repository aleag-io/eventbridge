# EventBridge

Syslog ingestion with regex routing to a webhook. Intended for the SRE
agent ingestion layer (`POST /webhooks/eventbridge`): matched lines are
HMAC-signed and posted as JSON. A production Dynatrace tenant replaces
this source. The admin UI shows received lines, lets you draft a regex
from selected text, previews which recent events it would match, then
saves that as a rule.

Image: `ghcr.io/aleag-io/eventbridge:latest` (public).

## Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 5514 | TCP + UDP | Syslog receiver |
| 8088 | TCP | Admin UI and `/healthz` |

## Run

```bash
docker run --rm -p 5514:5514/udp -p 5514:5514/tcp -p 8088:8088 \
  -e WEB_UI_PASSWORD=change-me \
  -e WEBHOOK_URL= \
  -v eventbridge-data:/data \
  ghcr.io/aleag-io/eventbridge:latest
```

Send a test line:

```bash
logger -n 127.0.0.1 -P 5514 -d "unauthorized login from test"
```

Open `http://127.0.0.1:8088`. Every received line appears under **Received
Events** (including unmatched). Expand a row, select the text you care
about, click **Use selection as regex**, check the preview highlight, then
**Add as rule** and **Save**. The event log is in-memory and clears on
restart.

## Config

Runtime config is stored at `CONFIG_FILE` (default `/data/config.json`).
The UI and env vars share these settings:

| Variable | Default | Notes |
|----------|---------|--------|
| `SYSLOG_BIND_HOST` | `0.0.0.0` | |
| `SYSLOG_PORT` | `5514` | |
| `SYSLOG_UDP_ENABLED` | `true` | |
| `SYSLOG_TCP_ENABLED` | `true` | |
| `WEB_UI_BIND_HOST` | `0.0.0.0` | |
| `WEB_UI_PORT` | `8088` | |
| `WEB_UI_USERNAME` | `admin` | |
| `WEB_UI_PASSWORD` | empty | Empty disables HTTP basic auth |
| `WEBHOOK_URL` | empty | Matched events are dropped until set. Point at `…/webhooks/eventbridge` |
| `WEBHOOK_TOKEN` | empty | Shared HMAC secret; sent as `X-SRE-Signature: sha256=…`. Must match the agent's `SRE_EVENTBRIDGE_WEBHOOK_SECRET` |
| `MATCH_PATTERNS` | `(fail\|error\|critical\|unauthorized)` | Seed rules on first start |
| `CONFIG_FILE` | `/data/config.json` | |
| `DEDUPE_TTL_SECONDS` | `120` | |
| `EVENT_LOG_SIZE` | `500` | In-memory ring buffer of received lines shown in the UI |

Homelab Kubernetes deploy lives in [aleag-io/homelab](https://github.com/aleag-io/homelab).
