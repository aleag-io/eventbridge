# EventBridge

EventBridge is a single-file Python 3.12 service (`main.py`, standard
library only, no dependencies to install) that receives syslog on port 5514
(UDP and TCP), matches each line against regex rules, and posts matches as
HMAC-signed JSON to a webhook, the SRE agent's `POST /webhooks/eventbridge`.
An admin UI and `/healthz` listen on port 8088. Rules and webhook settings
persist in `CONFIG_FILE` (default `/data/config.json`); the received-events
log is in memory. It ships as the public image
`ghcr.io/aleag-io/eventbridge`, built by `.github/workflows/image.yml`, and
its unit tests (`unittest`) live in `tests/`. `README.md` has the ports,
every config variable and a local `docker run`.

## Deploy

- **Target** - Production is the homelab Kubernetes cluster, running
  `ghcr.io/aleag-io/eventbridge:latest`. Its manifests (Deployment, Secret)
  and public hostnames live in [aleag-io/homelab](https://github.com/aleag-io/homelab),
  deliberately not in this public repo. There is no preview or staging
  environment: pull-request builds are never pushed.
- **Trigger** - A push to `main` runs `image.yml`, which automatically pushes
  `:latest` and `:sha-<7>` to GHCR. That does not roll the running pod: the
  Deployment uses `:latest` with `imagePullPolicy: Always` and no image
  automation, so the new image is pulled only when the pod restarts.
  Unknown: who restarts it after a merge, and how; owner to confirm.
- **Production branch** - `main` (default branch, not protected). Unknown:
  whether work should go through PRs; none has been opened, and every commit
  so far was pushed straight to `main`. A PR gets a build-only `image.yml` run.
- **Gate before deploy** - `python3 -m unittest discover` from the repo root.
  CI does not run the tests; `image.yml` only checks that the image builds.
- **Migrations** - None: no database. The only persistent state is
  `/data/config.json` on the `/data` volume, untouched by image changes.
- **Config and secrets** - Runtime env vars are set on the Deployment in
  aleag-io/homelab; `WEBHOOK_TOKEN` and `WEB_UI_PASSWORD` come from a
  Kubernetes Secret there. Once `/data/config.json` exists, its webhook URL,
  token and rules override `WEBHOOK_URL`, `WEBHOOK_TOKEN` and `MATCH_PATTERNS`:
  change those in the admin UI. CI uses only `GITHUB_TOKEN` (this repo has no
  GitHub environments, secrets or variables).
- **Verify** - `gh run list -R aleag-io/eventbridge --workflow image.yml -L 3`
  for the build; `gh api users/aleag-io/packages/container/eventbridge/versions --jq '.[0].metadata.container.tags'`
  should show `sha-<7>` of the merge next to `latest`. `GET /healthz` on 8088
  returns `{"status":"ok"}` without app auth (the pod's probes use it). The
  service logs to stderr; where logs are read and the admin UI hostname are in
  aleag-io/homelab `docs/services.md`.
- **Rollback** - Revert on `main` (which republishes `:latest`) and restart the
  pod, or point the homelab Deployment at an earlier per-commit `sha-<7>` tag
  (a change in aleag-io/homelab).
- **Ask first** - Pushing or merging to `main` (it republishes the public
  `:latest` that production pulls on its next restart), running `image.yml`
  by `workflow_dispatch`, restarting the production pod (one replica,
  `Recreate`, so nothing receives syslog while it is down), and any change in
  aleag-io/homelab, which reconciles the Secret (in-cluster edits are reverted).
  Repo and image are public: never commit hostnames, IPs, tokens or a `.env`.
