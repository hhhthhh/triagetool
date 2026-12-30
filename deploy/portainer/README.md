# Deploying triagetool with Docker Compose & Portainer

`triagetool` ships with a full application [`Dockerfile`](../../Dockerfile), a root [`docker-compose.yml`](../../docker-compose.yml), and ready-to-use Portainer deployment artifacts for every Portainer workflow.

---

## Which Stack Should I Choose?

| Deployment | File | Local Docker/Wine/FakeNet Sandboxes | Docker Socket Mounted | Runs As |
| :--- | :--- | :---: | :---: | :--- |
| **Docker Compose (CLI / GitOps)** | [`docker-compose.yml`](../../docker-compose.yml) | Yes (+ optional `sandbox-build` & `ollama` profiles) | Yes | `root` (for socket GID compatibility) |
| **Portainer Full Stack (Git / App Template)** | [`deploy/portainer/stack.yml`](stack.yml) | Yes | Yes | `root` |
| **Portainer Hardened Stack** | [`deploy/portainer/stack-hardened.yml`](stack-hardened.yml) | No (Cloud sandboxes only) | **No** | `10001:10001` (`read_only`, `cap_drop: ALL`) |
| **Portainer Web Editor (Prebuilt Image)** | [`deploy/portainer/stack-prebuilt.yml`](stack-prebuilt.yml) | Yes | Yes | `root` |

> **Security note:** Even in the Full Stack, **malware detonation containers are never run privileged** — `triagetool` launches them as isolated sibling containers with `--cap-drop=ALL`, `--read-only`, `--security-opt=no-new-privileges:true`, `--user=65534:65534`, and zero internet/LAN egress (`--network=none` or an ephemeral `--internal` FakeNet bridge).

---

## Method 1: Portainer Stacks → Git Repository (Recommended)

Portainer clones the repository directly, builds the image from `Dockerfile` (no external registry required), and supports GitOps redeploy webhooks.

1. In Portainer, open your Docker environment → **Stacks** → **+ Add stack**.
2. Name the stack `triagetool` and choose **Build method: Repository**.
3. Set:
   - **Repository URL**: `https://github.com/hhhthhh/triagetool`
   - **Repository reference**: `refs/heads/main` (or your branch)
   - **Compose path**:
     - `deploy/portainer/stack.yml` (Full workbench + local sandboxes), **or**
     - `deploy/portainer/stack-hardened.yml` (No Docker socket, non-root, read-only rootfs)
4. *(Optional)* Add environment variables under **Environment variables** (e.g. `TRIAGETOOL_PORT`, `TRIAGETOOL_ALLOWED_ORIGINS`, `TRIAGETOOL_WAZUH_TOKEN`, `VT_API_KEY`). All API keys can also be configured later inside the GUI's **API Keys** panel and persisted in the `triagetool_data` volume.
5. Click **Deploy the stack** and browse to `http://<docker-host>:8765`.

---

## Method 2: Portainer App Templates (`templates.json`)

1. In Portainer, go to **Settings** → **App Templates** (or **App Templates** → **Custom Templates**).
2. Point the App Templates URL to the raw GitHub URL of [`deploy/portainer/templates.json`](templates.json):
   ```text
   https://raw.githubusercontent.com/hhhthhh/triagetool/main/deploy/portainer/templates.json
   ```
3. Open **App Templates**, select either **triagetool — Full Workbench + Local Sandboxes** or **triagetool — Hardened**, fill in any optional form fields, and click **Deploy the stack**.

---

## Method 3: Portainer Stacks → Web Editor (Prebuilt / Registry Image)

Portainer's Web Editor has no local build context, so build or push the image first:

```bash
# Build once on the Docker host (or push to your private registry)
docker build -t triagetool:latest .
```

Then in Portainer:
1. Go to **Stacks** → **+ Add stack** → **Web editor**.
2. Paste the contents of [`deploy/portainer/stack-prebuilt.yml`](stack-prebuilt.yml).
3. *(Optional)* Set `TRIAGETOOL_IMAGE` if pulling from a registry (e.g. `ghcr.io/your-org/triagetool:latest`).
4. Click **Deploy the stack**.

---

## Method 4: Docker Compose CLI

```bash
# Build and start triagetool
docker compose up -d --build

# Optional: pre-build all 3 local sandbox images (Linux multi-arch, Wine, FakeNet/PCAP)
docker compose --profile sandbox-build build

# Optional: start with a local Ollama sidecar for offline AI summaries
LLM_PROVIDER=ollama LLM_BASE_URL=http://ollama:11434 docker compose --profile ollama up -d --build
```

---

## Provisioning Local Sandbox Images Inside Portainer

When using the Full Stack (with `/var/run/docker.sock` mounted), you do **not** have to build sandbox images ahead of time:
- **From the Web GUI**: Detonate a sample and click the built-in one-click image build prompt.
- **From Portainer Console** (Containers → `triagetool` → **Exec Console**):
  ```bash
  triagetool sandbox status
  triagetool sandbox setup all
  ```

### How Sibling Sandbox Mounts Work (Docker-out-of-Docker)
When `triagetool` runs inside a container and launches a sibling sandbox container over `/var/run/docker.sock`, the host Docker daemon needs the real host path to staged samples and PCAP outputs.

`triagetool` handles this **automatically** by inspecting its own container mounts (`docker inspect`) and mapping `/data/sandbox` (whether it is a named Docker volume like `triagetool_sandbox` or a host bind mount) to the host daemon's path.

If your environment restricts `docker inspect` or uses a non-standard storage driver, set `TRIAGETOOL_SANDBOX_HOST_TMPDIR` to the host path backing `/data/sandbox`.

---

## Reverse Proxy, Healthchecks & Persistent Data

- **Healthcheck**: Built-in `GET /health` returns `200 {"status":"ok","version":"..."}` so Portainer shows a live **healthy** status badge without triggering plugin or Docker checks.
- **Reverse Proxy (Traefik / Nginx Proxy Manager / Caddy)**: Set `TRIAGETOOL_ALLOWED_ORIGINS` to your public origin(s), e.g.:
  ```env
  TRIAGETOOL_ALLOWED_ORIGINS=https://triage.corp.local
  ```
  This keeps CSRF protection active while permitting requests from your reverse-proxied hostname.
- **Persistent Data (`/data` volume)**:
  - `/data/config/config.json` — API keys, MISP, webhook, LLM, and QEMU settings
  - `/data/config/scoring_weights.json` — self-tuning TP/FP calibration overrides
  - `/data/cache/cache.db` — SQLite WAL database (history, IOC index, MinHash clusters, clients, IR cases)
  - `/data/pcaps/` — captured sandbox PCAPs
  - `/data/yara/` — drop custom `.yar` / `.yara` rules here
  - `/data/plugins/` — drop custom Python `ToolPlugin` scripts here
