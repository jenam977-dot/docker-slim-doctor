import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from docker_slim_doctor.cli import main
from docker_slim_doctor.core import analyze, parse_dockerfile, render

BAD = """FROM python
ENV API_KEY=supersecretvalue123
WORKDIR /app
COPY . .
RUN apt-get update
RUN apt-get install -y gcc curl
RUN pip install -r requirements.txt
RUN curl https://example.com/install.sh | bash
CMD python app.py
"""

GOOD = """FROM python:3.12-slim AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
FROM python:3.12-slim
WORKDIR /app
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY app.py .
RUN useradd app
USER app
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "app.py"]
"""


def write(tmp_path, text, dockerignore=True):
    (tmp_path / "Dockerfile").write_text(text)
    if dockerignore:
        (tmp_path / ".dockerignore").write_text(".git\n.env\n")
    return tmp_path


def codes(rep):
    return {f.code for f in rep.findings}


def test_parse_multistage_and_continuations():
    ins, stages = parse_dockerfile("FROM golang:1.22 AS build\nRUN go build \\\n  -o app .\nFROM scratch\nCOPY --from=build /app /app\n")
    assert [s.name for s in stages] == ["build", None]
    assert stages[1].base == "scratch"
    assert any(i.keyword == "RUN" and "-o app" in i.args for i in ins)


def test_bad_dockerfile_findings(tmp_path):
    rep = analyze(write(tmp_path, BAD, dockerignore=False))
    assert {"DS001", "DS002", "DS003", "DS004", "DS005", "DS006", "DS008",
            "DS012", "DS015", "DS018", "DS019", "DS021", "DS023"} <= codes(rep)
    assert rep.score < 40 and rep.grade in "DF"
    assert rep.estimated_waste_mb > 300
    assert rep.security_score < rep.cache_score or rep.security_score < 60


def test_secret_value_never_printed(tmp_path):
    rep = analyze(write(tmp_path, BAD))
    for fmt in ("table", "json", "markdown", "html"):
        assert "supersecretvalue123" not in render(rep, fmt)
    assert "API_KEY" in render(rep, "table")


def test_good_dockerfile_clean(tmp_path):
    rep = analyze(write(tmp_path, GOOD))
    assert rep.findings == []
    assert rep.score == 100 and rep.grade == "A"
    assert len(rep.stages) == 2


def test_cache_order_ok_when_manifest_first(tmp_path):
    text = ("FROM node:20-alpine\nWORKDIR /app\nCOPY package.json package-lock.json ./\n"
            "RUN npm ci --omit=dev && npm cache clean --force\nCOPY . .\nUSER node\n"
            "HEALTHCHECK CMD wget -qO- http://localhost:3000/ || exit 1\nCMD [\"node\", \"index.js\"]\n")
    rep = analyze(write(tmp_path, text))
    assert "DS018" not in codes(rep) and "DS009" not in codes(rep)


def test_arg_secret_and_chmod(tmp_path):
    text = "FROM alpine:3.20\nARG NPM_TOKEN\nRUN chmod 777 /data\nUSER nobody\nCMD [\"sh\"]\n"
    rep = analyze(write(tmp_path, text))
    assert {"DS020", "DS013"} <= codes(rep)


def test_cli_exit_codes_and_json(tmp_path, capsys):
    write(tmp_path, BAD, dockerignore=False)
    assert main(["scan", str(tmp_path)]) == 1
    capsys.readouterr()
    assert main(["scan", str(tmp_path), "--format", "json", "--fail-on", "critical"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["score"] < 40 and data["findings"]
    good = tmp_path / "good"; good.mkdir(); write(good, GOOD)
    assert main(["scan", str(good), "--strict"]) == 0
    assert main(["scan", str(tmp_path / "nope")]) == 2


def test_write_dockerignore(tmp_path, capsys):
    write(tmp_path, GOOD, dockerignore=False)
    assert main(["scan", str(tmp_path), "--write-dockerignore"]) == 0
    content = (tmp_path / ".dockerignore").read_text()
    assert ".git" in content and ".env" in content
    # idempotent
    assert main(["scan", str(tmp_path), "--write-dockerignore"]) == 0
    assert (tmp_path / ".dockerignore").read_text() == content


def test_html_report(tmp_path):
    rep = analyze(write(tmp_path, BAD))
    out = render(rep, "html")
    assert out.startswith("<!DOCTYPE html>") and "DS019" in out and "Score" not in out or "score" in out.lower()


def test_min_score_gate(tmp_path):
    write(tmp_path, BAD)
    assert main(["scan", str(tmp_path), "--fail-on", "critical", "--min-score", "99"]) == 1



def test_gpp_build_tool_detected(tmp_path):
    text = (
        "FROM python:3.12-slim\n"
        "RUN apt-get update && apt-get install -y g++ "
        "&& rm -rf /var/lib/apt/lists/*\n"
        "USER app\n"
    )
    r = analyze(write(tmp_path, text))
    assert any(f.code == "DS015" and "g++" in f.detail for f in r.findings)
