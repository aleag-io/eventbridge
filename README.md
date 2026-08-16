# EventBridge

Syslog ingestion with regex routing to a webhook (intended for a Claude
agent session). A small admin UI edits rules and the webhook target.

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
| `WEBHOOK_URL` | empty | Matched events are dropped until set |
| `WEBHOOK_TOKEN` | empty | Sent as `Authorization: Bearer` |
| `MATCH_PATTERNS` | `(fail\|error\|critical\|unauthorized)` | Seed rules on first start |
| `CONFIG_FILE` | `/data/config.json` | |
| `DEDUPE_TTL_SECONDS` | `120` | |

Homelab Kubernetes deploy lives in [aleag-io/homelab](https://github.com/aleag-io/homelab).
