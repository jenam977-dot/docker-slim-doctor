# Docker Slim Doctor 🐳

[![CI](https://github.com/jenam977-dot/docker-slim-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/jenam977-dot/docker-slim-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/docker-slim-doctor.svg)](https://pypi.org/project/docker-slim-doctor/)

**Why is your image 1.2 GB? Why does CI rebuild everything on a one-line change? Is a secret baked into your layers?**

Docker Slim Doctor statically analyzes your `Dockerfile` — no Docker daemon, no build, no network — and gives you a **score, an estimated waste in MB, and a concrete fix for every finding**.

```bash
pip install docker-slim-doctor
docker-slim-doctor scan .
```

Real output on the bundled bad example (`docker-slim-doctor scan examples/bad`, trimmed):

```text
Docker Slim Doctor — examples/bad/Dockerfile
Stages: 1  Layers(RUN/COPY/ADD): 5  .dockerignore: NO
Score: 0/100 (F)  Security: 54/100  Cache: 80/100  Estimated waste: ~1005 MB

[CRITICAL] DS019 Secret baked into image (API_KEY) (line 2, security)
           ENV API_KEY=<value> is readable in image history. Value not shown.
           fix: Use BuildKit --mount=type=secret for build, runtime env/secret store for run.
[CRITICAL] DS012 curl | sh in build (line 8, security)
[HIGH    ] DS021 Runs as root (no USER) (file, security)
[HIGH    ] DS001 Unpinned base image (line 1, hygiene)
[HIGH    ] DS018 Source copied before dependencies (cache bust) (line 4, cache)
```

## What it catches (DS001–DS025)

**Size waste**
- Fat base images (`python`, `node`, `ubuntu` → slim/alpine/distroless) with MB estimates
- `apt` lists kept, recommends installed, `apt upgrade` in build
- pip / npm / yarn / apk caches baked into layers
- Compilers and build tools (`gcc`, `build-essential`, `cargo`…) shipped in the final stage
- Single-stage builds that ship the whole toolchain

**Security**
- Secrets in `ENV`/`ARG` (critical — **values are never printed**, only names)
- `curl | sh` at build time, `ADD` remote URL without checksum
- Running as root / no `USER`, `chmod 777`, `sudo` in the image

**Cache waste**
- `COPY . .` before dependency install (every code change re-runs `pip install`)
- `apt-get update` in its own stale layer, `npm install` instead of `npm ci`
- Missing `.dockerignore` (build context ships `.git`, caches — and maybe `.env`)

**Hygiene**
- Unpinned / `latest` base, shell-form `CMD` (SIGTERM never reaches your app), no `HEALTHCHECK`, layer sprawl

## Scores

Every report carries three 0–100 scores — **overall, security, cache** — plus a grade (A–F) and total estimated waste, so you can gate CI on it:

As a GitHub Action:

```yaml
- uses: actions/checkout@v4
- uses: jenam977-dot/docker-slim-doctor@v0.2.0
  with:
    min-score: "80"
    fail-on: critical
```

Or directly:

```bash
docker-slim-doctor scan . --min-score 80        # exit 1 below 80
docker-slim-doctor scan . --fail-on critical    # exit 1 on critical only
docker-slim-doctor scan . --strict              # exit 1 on any finding
```

Exit codes: `0` clean/pass · `1` findings at/above threshold · `2` error (no Dockerfile).

## Reports

```bash
docker-slim-doctor scan . --format json
docker-slim-doctor scan . --format markdown --output report.md
docker-slim-doctor scan . --format html --output report.html   # shareable, self-contained
```

## Safe auto-fix

```bash
docker-slim-doctor scan . --write-dockerignore
```

Appends safe default entries (`.git`, `node_modules`, `.env`, caches…) to `.dockerignore`. Never overwrites, idempotent. It does **not** rewrite your Dockerfile — fixes are suggested per finding so you stay in control.

## Example

`examples/bad/Dockerfile` scores 0/100 (F) with ~1005 MB estimated waste; `examples/good/Dockerfile` (multi-stage, slim, non-root, exec-form CMD) scores 100/A.

## How it works

A zero-dependency Python parser: joins line continuations, tracks stages (`FROM … AS …`), and applies 25 rules with per-finding fix text and heuristic waste figures. Waste numbers are estimates for prioritization, not a substitute for `docker history` on a built image — the point is catching the waste **before** you build, in CI, in milliseconds.

Requires Python ≥ 3.10. MIT licensed — see [LICENSE](LICENSE).

## Contributing

Issues and pull requests welcome. Good first contributions: a new check/rule with a test, a provider preset, or a docs fix. Run the test suite before opening a PR (see Develop above, where present).
