"""Docker Slim Doctor core: static Dockerfile analysis.

No Docker daemon, no network, zero dependencies. Secret *values* are never
copied into findings — only variable names.
"""
from __future__ import annotations

import html
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
PENALTY = {"critical": 18, "high": 10, "medium": 5, "low": 2, "info": 0}

SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|auth)")
BUILD_TOOLS = ("gcc", "g++", "make", "build-essential", "cmake", "rustc", "cargo", "openjdk", "golang", "maven", "gradle")
DEP_FILES = ("requirements.txt", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
             "pyproject.toml", "poetry.lock", "Pipfile", "go.mod", "go.sum", "Cargo.toml", "Cargo.lock",
             "Gemfile", "composer.json")
LARGE_BASES = {"ubuntu": 78, "debian": 117, "python": 1020, "node": 1100, "golang": 800,
               "openjdk": 470, "ruby": 1000, "php": 500, "centos": 200, "fedora": 170}
SLIM_HINTS = ("slim", "alpine", "distroless", "scratch", "chainguard", "wolfi")


@dataclass
class Instruction:
    keyword: str
    args: str
    line: int
    stage: int


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    line: int | None
    detail: str
    fix: str
    waste_mb: int = 0
    category: str = "size"  # size | security | cache | hygiene


@dataclass
class Stage:
    index: int
    base: str
    name: str | None
    line: int


@dataclass
class Report:
    path: str
    stages: list[Stage] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    layers: int = 0
    score: int = 100
    grade: str = "A"
    security_score: int = 100
    cache_score: int = 100
    estimated_waste_mb: int = 0
    dockerignore_present: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def parse_dockerfile(text: str) -> tuple[list[Instruction], list[Stage]]:
    # Join line continuations, keep starting line number.
    logical: list[tuple[int, str]] = []
    buf, start = "", None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if start is None:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        logical.append((start, buf))
        buf, start = "", None
    if buf.strip():
        logical.append((start or 1, buf))

    instructions: list[Instruction] = []
    stages: list[Stage] = []
    stage = -1
    for lineno, line in logical:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"([A-Za-z]+)\s+(.*)$", s, re.S)
        if not m:
            continue
        kw, args = m.group(1).upper(), m.group(2).strip()
        if kw == "FROM":
            stage += 1
            parts = [p for p in args.split() if not p.startswith("--")]
            base = parts[0] if parts else ""
            name = None
            if len(parts) >= 3 and parts[1].upper() == "AS":
                name = parts[2]
            stages.append(Stage(stage, base, name, lineno))
        instructions.append(Instruction(kw, args, lineno, max(stage, 0)))
    return instructions, stages


def _grade(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def analyze(path: Path) -> Report:
    dockerfile = path / "Dockerfile" if path.is_dir() else path
    root = dockerfile.parent
    text = dockerfile.read_text(encoding="utf-8", errors="replace")
    ins, stages = parse_dockerfile(text)
    rep = Report(path=str(dockerfile), stages=stages,
                 layers=sum(1 for i in ins if i.keyword in ("RUN", "COPY", "ADD")),
                 dockerignore_present=(root / ".dockerignore").exists())
    f: list[Finding] = []
    add = lambda *a, **k: f.append(Finding(*a, **k))  # noqa: E731
    final = len(stages) - 1 if stages else 0
    final_ins = [i for i in ins if i.stage == final]
    all_run = [i for i in ins if i.keyword == "RUN"]

    if not stages:
        add("DS000", "critical", "No FROM instruction", None,
            "File has no base image.", "Start with FROM <image>:<pinned-tag>.", category="hygiene")

    # --- base image -------------------------------------------------------
    for st in stages:
        base = st.base
        if base.lower() == "scratch" or "$" in base or base in {s.name for s in stages if s.name}:
            continue
        image = base.split("@")[0]
        tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else None
        name = image.rsplit("/", 1)[-1].split(":")[0].lower()
        if "@sha256:" not in base and (tag is None or tag == "latest"):
            add("DS001", "high", "Unpinned base image", st.line,
                f"FROM {base} can change under you on every rebuild.",
                "Pin a version tag (better: digest), e.g. python:3.12-slim.", category="hygiene")
        if not any(h in base.lower() for h in SLIM_HINTS) and name in LARGE_BASES:
            waste = max(LARGE_BASES[name] // 2, 40)
            add("DS002", "medium", "Fat base image", st.line,
                f"{base} is a full-size base (~{LARGE_BASES[name]} MB class).",
                f"Use a slim/alpine/distroless variant of {name}, or multi-stage into scratch/distroless.",
                waste_mb=waste)

    # --- .dockerignore ----------------------------------------------------
    if not rep.dockerignore_present:
        add("DS003", "medium", "No .dockerignore", None,
            "Build context ships .git, caches and local junk to the daemon; COPY . . can bake secrets in.",
            "Add .dockerignore (.git, __pycache__, node_modules, .env). Run with --write-dockerignore.",
            waste_mb=25, category="cache")

    # --- RUN-level waste --------------------------------------------------
    for i in all_run:
        a = i.args
        low = a.lower()
        if "apt-get update" in low and "apt-get install" not in low:
            add("DS004", "medium", "apt-get update in its own layer", i.line,
                "Cached package lists go stale and bloat the layer.",
                "Combine: apt-get update && apt-get install -y ... && rm -rf /var/lib/apt/lists/*", waste_mb=40, category="cache")
        if "apt-get install" in low:
            if "rm -rf /var/lib/apt/lists" not in low:
                add("DS005", "medium", "apt lists not cleaned", i.line,
                    "Package index stays in the image (~30-50 MB).",
                    "Append && rm -rf /var/lib/apt/lists/* in the same RUN.", waste_mb=40)
            if "--no-install-recommends" not in low:
                add("DS006", "low", "apt recommends installed", i.line,
                    "Recommended packages add size you rarely need.",
                    "Add --no-install-recommends.", waste_mb=30)
        if "apt-get upgrade" in low or "apt upgrade" in low or "dist-upgrade" in low:
            add("DS007", "medium", "apt upgrade in image build", i.line,
                "Non-reproducible, slow, unpredictable size.",
                "Upgrade by bumping the pinned base image instead.", waste_mb=50, category="hygiene")
        if re.search(r"\bpip3?\s+install\b", low) and "--no-cache-dir" not in low:
            add("DS008", "medium", "pip cache baked into layer", i.line,
                "pip download cache is dead weight in the image.",
                "pip install --no-cache-dir ...", waste_mb=60)
        if re.search(r"\bnpm\s+install\b", low):
            add("DS009", "medium", "npm install instead of npm ci", i.line,
                "npm install can drift from the lockfile and keeps cache.",
                "COPY package*.json first, then npm ci --omit=dev && npm cache clean --force", waste_mb=80, category="cache")
        if "yarn install" in low and "cache clean" not in low:
            add("DS010", "low", "yarn cache kept", i.line, "Yarn cache inflates the layer.",
                "yarn install --frozen-lockfile && yarn cache clean", waste_mb=50)
        if re.search(r"\bapk\s+add\b", low) and "--no-cache" not in low:
            add("DS011", "low", "apk cache kept", i.line, "apk index/cache stays in image.",
                "apk add --no-cache ...", waste_mb=15)
        if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh\b", low):
            add("DS012", "critical", "curl | sh in build", i.line,
                "Unverified remote code executes at build time.",
                "Download a pinned release, verify its checksum/signature, then run it.", category="security")
        if "chmod 777" in low or "chmod -r 777" in low:
            add("DS013", "high", "chmod 777", i.line, "World-writable files in the image.",
                "Grant least privilege to the runtime user only.", category="security")
        if "sudo " in low:
            add("DS014", "low", "sudo in container build", i.line, "sudo is unnecessary weight and risk in images.",
                "Run build steps as root, drop to USER for runtime.", waste_mb=5, category="security")

    # Build tools in final stage
    for i in final_ins:
        if i.keyword == "RUN":
            hits = [t for t in BUILD_TOOLS if re.search(rf"(?<![\w+]){re.escape(t)}(?![\w+])", i.args)]
            if hits:
                add("DS015", "high", "Build tools in final image", i.line,
                    f"Compiler/toolchain ({', '.join(hits)}) ships to production.",
                    "Multi-stage: build in stage 1, COPY --from=builder only the artifact.", waste_mb=300)

    # --- COPY / ADD / cache order ----------------------------------------
    copy_ins = [i for i in ins if i.keyword in ("COPY", "ADD")]
    for i in copy_ins:
        if i.keyword == "ADD" and not re.search(r"https?://|\.tar(\.(gz|bz2|xz))?$", i.args):
            add("DS016", "low", "ADD where COPY suffices", i.line,
                "ADD has surprising auto-extract/remote semantics.",
                "Use COPY for local files.", category="hygiene")
        if re.search(r"https?://", i.args):
            add("DS017", "high", "ADD remote URL without checksum", i.line,
                "Remote file is unpinned and unverified.",
                "Use COPY --from a pinned stage or curl + sha256sum -c.", category="security")

    # Cache busting: broad COPY before dependency install in same stage
    for st in stages:
        stage_ins = [i for i in ins if i.stage == st.index]
        broad = next((i for i in stage_ins if i.keyword in ("COPY", "ADD")
                      and re.match(r"(\.\s|\./\s|\.\s+\.|--chown=\S+\s+\.\s)", i.args + " ")), None)
        dep_copy = next((i for i in stage_ins if i.keyword == "COPY"
                         and any(d in i.args for d in DEP_FILES)), None)
        install = next((i for i in stage_ins if i.keyword == "RUN" and re.search(
            r"(pip3?\s+install|npm\s+(ci|install)|yarn\s+install|bundle\s+install|go\s+mod\s+download|cargo\s+build|composer\s+install)", i.args)), None)
        if broad and install and broad.line < install.line and (not dep_copy or dep_copy.line > broad.line):
            add("DS018", "high", "Source copied before dependencies (cache bust)", broad.line,
                "Every code change re-runs the full dependency install.",
                "COPY only the dependency manifest, install, then COPY the source.", category="cache")
        if install and not dep_copy and broad is None:
            pass  # nothing to infer

    # --- secrets ----------------------------------------------------------
    for i in ins:
        if i.keyword in ("ENV", "ARG"):
            if i.keyword == "ARG" and "=" not in i.args:
                name = i.args.split()[0] if i.args.split() else ""
                if SECRET_NAME.search(name):
                    add("DS020", "medium", f"Secret passed as build ARG ({name})", i.line,
                        "Build args leak via docker history / image metadata.",
                        "Use --mount=type=secret,id=... instead of ARG.", category="security")
            for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\S+)", i.args):
                name, val = m.group(1), m.group(2).strip("\"'")
                if SECRET_NAME.search(name) and val and not val.startswith("$") and val.lower() not in ("changeme", "example", "placeholder"):
                    add("DS019", "critical", f"Secret baked into image ({name})", i.line,
                        f"{i.keyword} {name}=<value> is readable in image history. Value not shown.",
                        "Use BuildKit --mount=type=secret for build, runtime env/secret store for run.",
                        category="security")
                elif SECRET_NAME.search(name) and i.keyword == "ARG" and not val:
                    add("DS020", "medium", f"Secret passed as build ARG ({name})", i.line,
                        "Build args leak via docker history / image metadata.",
                        "Use --mount=type=secret,id=... instead of ARG.", category="security")

    # --- runtime hygiene (final stage) ------------------------------------
    users = [i for i in final_ins if i.keyword == "USER"]
    if not users:
        add("DS021", "high", "Runs as root (no USER)", None,
            "Container process runs as root by default.",
            "Create an app user and add USER app before CMD.", category="security")
    elif users[-1].args.strip() in ("root", "0", "0:0"):
        add("DS021", "high", "Runs as root (USER root)", users[-1].line,
            "Explicit root runtime user.", "Switch to a non-root USER.", category="security")

    if not any(i.keyword == "HEALTHCHECK" for i in final_ins) and stages and stages[final].base.lower() != "scratch":
        add("DS022", "low", "No HEALTHCHECK", None,
            "Orchestrators cannot tell a hung process from a healthy one.",
            "Add HEALTHCHECK CMD curl -f http://localhost:<port>/health || exit 1", category="hygiene")

    for i in final_ins:
        if i.keyword in ("CMD", "ENTRYPOINT") and not i.args.strip().startswith("["):
            add("DS023", "medium", f"{i.keyword} shell form", i.line,
                "Shell form wraps PID 1 in sh; signals (SIGTERM) may not reach your app.",
                f'Use exec form: {i.keyword} ["executable", "arg"].', category="hygiene")

    if len(stages) == 1 and any(i.keyword == "RUN" and re.search(r"\b(go\s+build|cargo\s+build|mvn|gradle|npm\s+run\s+build)\b", i.args) for i in ins):
        add("DS024", "medium", "Single-stage build", None,
            "Build toolchain and sources ship in the runtime image.",
            "Split into builder + runtime stages; COPY --from=builder the artifact only.", waste_mb=200)

    # Layer count
    if rep.layers > 25:
        add("DS025", "low", f"Many layers ({rep.layers})", None,
            "Excess RUN/COPY layers slow pulls and hide waste.",
            "Combine related RUN steps with && and clean caches in the same layer.", waste_mb=20)

    f.sort(key=lambda x: (-SEVERITY_ORDER[x.severity], x.line or 0))
    rep.findings = f
    rep.estimated_waste_mb = sum(x.waste_mb for x in f)
    rep.score = max(0, 100 - sum(PENALTY[x.severity] for x in f))
    rep.security_score = max(0, 100 - sum(PENALTY[x.severity] for x in f if x.category == "security"))
    rep.cache_score = max(0, 100 - sum(PENALTY[x.severity] for x in f if x.category == "cache"))
    rep.grade = _grade(rep.score)
    return rep


DOCKERIGNORE_LINES = [".git", ".github", "__pycache__", "*.pyc", "node_modules", ".venv",
                      ".env", ".env.*", "!.env.example", "*.md", ".DS_Store", "dist", "build"]


def write_dockerignore(root: Path) -> list[str]:
    target = root / ".dockerignore"
    existing = target.read_text(encoding="utf-8").splitlines() if target.exists() else []
    have = {l.strip() for l in existing}
    added = [l for l in DOCKERIGNORE_LINES if l not in have]
    if added:
        with target.open("a", encoding="utf-8") as fh:
            if existing and existing[-1].strip():
                fh.write("\n")
            fh.write("\n".join(added) + "\n")
    return added


def render_table(rep: Report) -> str:
    lines = [f"Docker Slim Doctor — {rep.path}",
             f"Stages: {len(rep.stages)}  Layers(RUN/COPY/ADD): {rep.layers}  "
             f".dockerignore: {'yes' if rep.dockerignore_present else 'NO'}",
             f"Score: {rep.score}/100 ({rep.grade})  Security: {rep.security_score}/100  "
             f"Cache: {rep.cache_score}/100  Estimated waste: ~{rep.estimated_waste_mb} MB", ""]
    if not rep.findings:
        lines.append("Clean — no findings. Slim, pinned, non-root. Nice.")
    for x in rep.findings:
        loc = f"line {x.line}" if x.line else "file"
        waste = f"  (~{x.waste_mb} MB)" if x.waste_mb else ""
        lines.append(f"[{x.severity.upper():8}] {x.code} {x.title} ({loc}, {x.category}){waste}")
        lines.append(f"           {x.detail}")
        lines.append(f"           fix: {x.fix}")
    return "\n".join(lines)


def render_markdown(rep: Report) -> str:
    lines = [f"# Docker Slim Doctor — `{rep.path}`", "",
             f"**Score {rep.score}/100 ({rep.grade})** · Security {rep.security_score}/100 · "
             f"Cache {rep.cache_score}/100 · Estimated waste ~{rep.estimated_waste_mb} MB · "
             f"{len(rep.stages)} stage(s), {rep.layers} layers", "",
             "| Severity | Code | Finding | Line | Waste | Fix |",
             "|---|---|---|---|---|---|"]
    for x in rep.findings:
        lines.append(f"| {x.severity} | {x.code} | {x.title} — {x.detail} | {x.line or '-'} | "
                     f"{x.waste_mb or '-'} MB | {x.fix} |")
    if not rep.findings:
        lines.append("| - | - | Clean, no findings | - | - | - |")
    return "\n".join(lines) + "\n"


def render_html(rep: Report) -> str:
    color = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#6b7280"}
    rows = "".join(
        f"<tr><td><span class='badge' style='background:{color[x.severity]}'>{x.severity}</span></td>"
        f"<td>{x.code}</td><td><b>{html.escape(x.title)}</b><br>{html.escape(x.detail)}<br>"
        f"<i>fix:</i> {html.escape(x.fix)}</td><td>{x.line or '-'}</td><td>{x.category}</td>"
        f"<td>{x.waste_mb or '-'} MB</td></tr>" for x in rep.findings)
    stages = "".join(f"<li>stage {s.index}: <code>{html.escape(s.base)}</code>"
                     f"{' as ' + html.escape(s.name) if s.name else ''} (line {s.line})</li>" for s in rep.stages)
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Docker Slim Doctor report</title><style>
body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#111}}
.score{{font-size:3rem;font-weight:800}} .badge{{color:#fff;padding:.15rem .5rem;border-radius:.5rem;font-size:.8rem}}
table{{border-collapse:collapse;width:100%}} td,th{{border-bottom:1px solid #ddd;padding:.5rem;text-align:left;vertical-align:top}}
code{{background:#f3f4f6;padding:.1rem .3rem;border-radius:.3rem}}</style></head><body>
<h1>Docker Slim Doctor</h1><p><code>{html.escape(rep.path)}</code></p>
<div class="score">{rep.score}/100 <small>({rep.grade})</small></div>
<p>Security {rep.security_score}/100 · Cache {rep.cache_score}/100 ·
Estimated waste ~{rep.estimated_waste_mb} MB · {rep.layers} layers ·
.dockerignore: {'yes' if rep.dockerignore_present else 'NO'}</p>
<h2>Stages</h2><ul>{stages or '<li>none</li>'}</ul>
<h2>Findings ({len(rep.findings)})</h2>
<table><tr><th>Severity</th><th>Code</th><th>Finding</th><th>Line</th><th>Category</th><th>Waste</th></tr>
{rows or '<tr><td colspan="6">Clean — no findings.</td></tr>'}</table>
<p><small>Static analysis only; waste figures are heuristics, secret values are never printed.</small></p>
</body></html>"""


def render(rep: Report, fmt: str) -> str:
    return {"table": render_table, "markdown": render_markdown, "html": render_html,
            "json": lambda r: json.dumps(r.to_dict(), indent=2)}[fmt](rep)
