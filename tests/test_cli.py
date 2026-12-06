import json
import os
import re
import subprocess
from pathlib import Path
from stat import S_IFIFO, S_IFSOCK, S_IMODE, S_ISFIFO
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from sentinellog.cli import app
from sentinellog.models import Check, Technique

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def test_seeded_ips_via_console_script():
    result = subprocess.run(
        ["sentinel", "logs", "--file", "samples/auth.log"],
        cwd=ROOT, capture_output=True, text=True, check=False, env={**os.environ, "COLUMNS": "200"},
    )
    assert result.returncode == 2, result.stderr
    brute_rows = [line for line in result.stdout.splitlines() if "SSH brute force" in line]
    assert {re.search(r"(\d+\.\d+\.\d+\.\d+): 5 failures in 300s", row)[1] for row in brute_rows} == {
        "192.0.2.55", "198.51.100.42",
    }
    assert "SSH login after failures" in result.stdout
    assert "Sudo command observed" in result.stdout
    assert "Local user created" in result.stdout


@pytest.mark.parametrize(("flags", "marker"), [
    ("--json", '"findings"'), ("--md", "| Severity |"), ("--html", "<!doctype html>"),
])
def test_report_formats(flags, marker, tmp_path):
    output = tmp_path / "report"
    result = runner.invoke(app, [
        "report", flags, "--file", str(ROOT / "samples/auth.log"), "--output", str(output),
    ])
    assert result.exit_code == 2
    assert S_IMODE(output.stat().st_mode) == 0o600
    data = output.read_text()
    assert marker in data
    if flags == "--html":
        assert 'src="https://cdn.jsdelivr.net/npm/chart.js@4.4.9/dist/chart.umd.min.js"' in data
        assert re.search(r'integrity="sha384-[A-Za-z0-9+/]{64}"', data)
        assert 'crossorigin="anonymous"' in data
    if flags == "--json":
        parsed = json.loads(data)
        assert len(parsed["events"]) == 17
        assert len(parsed["findings"]) == 5
        assert parsed["ignored_lines"] == 0


def test_navigator_report_counts_findings_by_technique(tmp_path):
    output = tmp_path / "layer.json"
    result = runner.invoke(app, [
        "report", "--navigator", "--file", str(ROOT / "samples/auth.log"), "--output", str(output),
    ])
    assert result.exit_code == 2
    assert S_IMODE(output.stat().st_mode) == 0o600
    layer = json.loads(output.read_text())
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    assert {entry["techniqueID"]: entry["score"] for entry in layer["techniques"]} == {
        "T1078": 1, "T1110.001": 2, "T1136.001": 1, "T1548.003": 1,
    }
    brute_force = next(entry for entry in layer["techniques"] if entry["techniqueID"] == "T1110.001")
    assert brute_force["comment"] == "SSH brute force: 2"
    assert brute_force["metadata"] == [{"name": "Findings", "value": "2"}]
    assert layer["gradient"]["maxValue"] == 2
    assert "192.0.2.55" not in output.read_text()


def test_navigator_report_supports_empty_layer_and_excludes_other_formats(tmp_path):
    log = tmp_path / "empty.log"
    log.touch()
    args = ["report", "--navigator", "--file", str(log)]
    result = runner.invoke(app, args)
    assert result.exit_code == 0
    layer = json.loads(result.stdout)
    assert layer["techniques"] == []
    assert layer["gradient"]["maxValue"] > layer["gradient"]["minValue"]
    assert runner.invoke(app, [*args, "--json"]).exit_code == 3


def test_report_restricts_and_replaces_existing_output(tmp_path):
    output = tmp_path / "report.json"
    output.write_text("previous contents" * 1000)
    output.chmod(0o664)
    previous_inode = output.stat().st_ino
    result = runner.invoke(app, [
        "report", "--json", "--file", str(ROOT / "samples/auth.log"), "--output", str(output),
    ])
    assert result.exit_code == 2
    assert output.stat().st_ino != previous_inode
    assert S_IMODE(output.stat().st_mode) == 0o600
    assert json.loads(output.read_text())["ignored_lines"] == 0


def test_report_does_not_skip_missing_path_components(tmp_path, monkeypatch):
    output = tmp_path / "report.json"
    output.write_text("previous contents")
    invalid_path = tmp_path / "missing" / ".." / output.name
    monkeypatch.setattr("sentinellog.cli.run_audit", lambda *_: ([], []))
    result = runner.invoke(app, ["report", "--json", "--output", str(invalid_path)])
    assert result.exit_code == 3
    assert output.read_text() == "previous contents"


def test_report_uses_the_parent_of_a_symlink_target_for_dot_dot(tmp_path, monkeypatch):
    nested = tmp_path / "actual" / "nested"
    nested.mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(nested, target_is_directory=True)
    monkeypatch.setattr("sentinellog.cli.run_audit", lambda *_: ([], []))
    result = runner.invoke(app, ["report", "--json", "--output", str(link / ".." / "report.json")])
    assert result.exit_code == 0
    assert json.loads((nested.parent / "report.json").read_text())["events"] == []
    assert not (tmp_path / "report.json").exists()


def test_report_refuses_to_replace_a_read_only_file(tmp_path, monkeypatch):
    output = tmp_path / "report.json"
    output.write_text("previous contents")
    output.chmod(0o444)
    if os.access(output, os.W_OK, effective_ids=True):
        pytest.skip("Effective user can write read-only files")
    previous_inode = output.stat().st_ino
    monkeypatch.setattr("sentinellog.cli.run_audit", lambda *_: ([], []))
    result = runner.invoke(app, ["report", "--json", "--output", str(output)])
    assert result.exit_code == 3
    assert "Report destination is not writable" in result.stderr
    assert output.stat().st_ino == previous_inode
    assert output.read_text() == "previous contents"


def test_report_writes_to_dev_null():
    result = runner.invoke(app, [
        "report", "--json", "--file", str(ROOT / "samples/auth.log"), "--output", os.devnull,
    ])
    assert result.exit_code == 2


def test_report_writes_to_fifo_without_changing_permissions(tmp_path, monkeypatch):
    output = tmp_path / "report.pipe"
    os.mkfifo(output)
    output.chmod(0o640)
    monkeypatch.setattr("sentinellog.cli.run_audit", lambda *_: ([], []))
    reader = os.open(output, os.O_RDONLY | os.O_NONBLOCK)
    try:
        result = runner.invoke(app, ["report", "--json", "--output", str(output)])
        assert result.exit_code == 0
        assert json.loads(os.read(reader, 4096))["events"] == []
    finally:
        os.close(reader)
    assert S_ISFIFO(output.stat().st_mode)
    assert S_IMODE(output.stat().st_mode) == 0o640


def test_report_writes_to_anonymous_pipe(monkeypatch):
    monkeypatch.setattr("sentinellog.cli.run_audit", lambda *_: ([], []))
    reader, writer = os.pipe()
    try:
        result = runner.invoke(app, ["report", "--json", "--output", f"/proc/self/fd/{writer}"])
        assert result.exit_code == 0
        os.set_blocking(reader, False)
        assert json.loads(os.read(reader, 4096))["events"] == []
    finally:
        os.close(reader)
        os.close(writer)


@pytest.mark.parametrize("stream_type", [S_IFIFO, S_IFSOCK])
def test_report_rejects_streams_owned_by_another_user(tmp_path, monkeypatch, stream_type):
    output = tmp_path / "stream"
    original_stat = Path.stat

    def stat_path(path, *args, **kwargs):
        if path == output:
            return SimpleNamespace(st_mode=stream_type | 0o600, st_uid=os.geteuid() + 1)
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", stat_path)
    monkeypatch.setattr("sentinellog.cli.run_audit", lambda *_: ([], []))
    result = runner.invoke(app, ["report", "--json", "--output", str(output)])
    assert result.exit_code == 3
    assert "Report stream must be owned by the current user" in result.stderr


@pytest.mark.parametrize("args", [["audit"], ["report", "--json"]])
@pytest.mark.parametrize(("status", "strict_exit"), [("skip", 4), ("pass", 0)])
def test_strict_audit_reports_incomplete_checks(monkeypatch, args, status, strict_exit):
    monkeypatch.setattr("sentinellog.cli.run_audit", lambda *_: (
        [Check("sample-check", status, "high", "Example detail", Technique("T1021.004", "SSH"))], [],
    ))
    assert runner.invoke(app, args).exit_code == 0
    result = runner.invoke(app, [*args, "--strict"])
    assert result.exit_code == strict_exit
    assert status in result.stdout


def test_strict_report_requires_an_audit():
    result = runner.invoke(app, [
        "report", "--json", "--file", str(ROOT / "samples/auth.log"), "--strict",
    ])
    assert result.exit_code == 3
    assert "--strict requires an audit" in result.stderr


def test_privileged_audit_examples_use_the_root_owned_install():
    readme = (ROOT / "README.md").read_text()
    invocations = [line for line in readme.splitlines() if line.startswith("sudo ") and " audit" in line]
    assert invocations
    assert all(line.startswith("sudo /opt/sentinellog/bin/sentinel audit") for line in invocations)
    assert (readme.index("\ncd / &&") < readme.index(" -I -m venv ")
            < readme.index(" -I -m pip install "))


def test_html_escapes_untrusted_log_fields(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("2026-01-01T00:00:00Z box sudo: <script>alert(1)</script> : COMMAND=/usr/bin/id\n")
    result = runner.invoke(app, ["report", "--html", "--file", str(log)])
    assert result.exit_code == 0
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in result.stdout
    assert "<script>alert(1)</script>" not in result.stdout


@pytest.mark.parametrize(("source_file", "alias"), [
    ("auth.log", "same"), ("auth.log", "symlink"), ("rules.yaml", "hardlink"),
])
def test_report_cannot_overwrite_its_inputs(source_file, alias, tmp_path):
    log = tmp_path / "auth.log"
    rules = tmp_path / "rules.yaml"
    log.write_bytes((ROOT / "samples/auth.log").read_bytes())
    rules.write_text("sudo: {enabled: false}\n")
    original = [source.read_bytes() for source in (log, rules)]
    source = tmp_path / source_file
    output = source if alias == "same" else tmp_path / "alias"
    if alias == "symlink":
        output.symlink_to(source)
    elif alias == "hardlink":
        output.hardlink_to(source)

    result = runner.invoke(app, [
        "report", "--html", "--file", str(log), "--rules", str(rules), "--output", str(output),
    ])
    assert result.exit_code == 2
    assert "--output must not overwrite the input log or rules file" in result.stderr
    assert [source.read_bytes() for source in (log, rules)] == original


def test_high_finding_and_processing_error_use_different_exit_codes(tmp_path):
    log = tmp_path / "auth.log"
    sample = (ROOT / "samples/auth.log").read_text().splitlines(keepends=True)
    log.write_text("".join(sample[:5]))
    assert runner.invoke(app, ["logs", "--file", str(log)]).exit_code == 1
    assert runner.invoke(app, ["logs", "--file", str(tmp_path / "missing")]).exit_code == 3
    assert runner.invoke(app, ["report", "--json", "--html"]).exit_code == 3
