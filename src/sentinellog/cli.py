import errno
import os
import stat
import sys
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated

import typer
import yaml
from rich.console import Console
from rich.table import Table
from rich.text import Text

from sentinellog.audit import audit as run_audit
from sentinellog.demo import build_demo as render_demo
from sentinellog.detection import detect, load_rules
from sentinellog.models import Check, Event, Finding
from sentinellog.parsers import parse_lines
from sentinellog.reporting import render

app = typer.Typer(help="Analyze Linux security logs and audit host hardening.", no_args_is_help=True)


@app.command("build-demo", hidden=True)
def build_demo(samples: Path, output: Path) -> None:
    render_demo(samples, output)


class LogFormat(StrEnum):
    AUTO = "auto"
    AUTHLOG = "authlog"
    SHORT_ISO = "short-iso"
    JSON = "json"


def _status(findings: list[Finding], strict_checks: Iterable[Check] = ()) -> int:
    if any(check.status == "skip" for check in strict_checks):
        return 4
    if any(finding.severity == "critical" for finding in findings):
        return 2
    return int(any(finding.severity == "high" for finding in findings))


def _analyze(
    file: Path, format: LogFormat, rules: Path | None,
) -> tuple[list[Event], list[Finding], int]:
    try:
        with file.open(encoding="utf-8") as log:
            events, ignored = parse_lines(log, format.value)
        if not events and ignored:
            raise ValueError(f"No recognized events ({ignored} unparsed nonblank lines)")
        return events, detect(events, load_rules(rules)), ignored
    except (OSError, ValueError, yaml.YAMLError) as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(3) from error


def _print_findings(findings: list[Finding]) -> None:
    console = Console()
    if not findings:
        console.print("No findings.")
        return
    table = Table("Severity", "Finding", "MITRE ATT&CK", "Detail")
    for finding in findings:
        table.add_row(
            finding.severity, finding.title,
            f"{finding.technique.id} — {finding.technique.name}", Text(finding.detail),
        )
    console.print(table)


def _print_checks(checks: list[Check]) -> None:
    table = Table("Check", "Status", "Severity", "Detail")
    for check in checks:
        table.add_row(check.id, check.status, check.severity, Text(check.detail))
    Console().print(table)


def _same_path(output: Path, source: Path) -> bool:
    if output.resolve() == source.resolve():
        return True
    try:
        return output.samefile(source)
    except FileNotFoundError:
        return False


def _check_report_stream_owner(info: os.stat_result, output: Path) -> None:
    if ((stat.S_ISFIFO(info.st_mode) or stat.S_ISSOCK(info.st_mode))
            and info.st_uid != os.geteuid()):
        raise PermissionError(errno.EACCES, "Report stream must be owned by the current user", output)


def _write_report(output: Path, content: str) -> None:
    try:
        info = output.stat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(info.st_mode):
            _check_report_stream_owner(info, output)
            with os.fdopen(os.open(output, os.O_WRONLY), "w", encoding="utf-8") as report_file:
                _check_report_stream_owner(os.fstat(report_file.fileno()), output)
                report_file.write(content + "\n")
            return
        if not os.access(output, os.W_OK, effective_ids=True):
            raise PermissionError(errno.EACCES, "Report destination is not writable", output)

    directory = os.path.realpath(os.path.dirname(output) or ".", strict=True)
    report_file = NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False)
    temporary_path = Path(report_file.name)
    try:
        with report_file:
            os.fchmod(report_file.fileno(), 0o600)
            report_file.write(content + "\n")
        os.replace(temporary_path, output)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


@app.command()
def logs(
    file: Annotated[Path, typer.Option(help="Authentication log or journalctl export.")],
    format: Annotated[LogFormat, typer.Option(help="Input log format.")] = LogFormat.AUTO,
    rules: Annotated[Path | None, typer.Option(help="YAML rule overrides.")] = None,
) -> None:
    """Detect suspicious authentication activity and account changes."""
    events, findings, ignored = _analyze(file, format, rules)
    _print_findings(findings)
    typer.echo(f"{len(events)} events, {len(findings)} findings, {ignored} ignored lines")
    raise typer.Exit(_status(findings))


@app.command()
def audit(
    root: Annotated[Path, typer.Option(help="Inspect an alternate filesystem root.")] = Path("/"),
    strict: Annotated[bool, typer.Option("--strict", help="Exit 4 if any check is skipped.")] = False,
) -> None:
    """Run Linux hardening controls without modifying the host."""
    checks, findings = run_audit(root)
    _print_checks(checks)
    _print_findings(findings)
    raise typer.Exit(_status(findings, checks if strict else ()))


@app.command()
def report(
    html: Annotated[bool, typer.Option("--html", help="Generate standalone HTML.")] = False,
    json: Annotated[bool, typer.Option("--json", help="Generate JSON.")] = False,
    md: Annotated[bool, typer.Option("--md", help="Generate Markdown.")] = False,
    navigator: Annotated[
        bool, typer.Option("--navigator", help="Generate a MITRE ATT&CK Navigator layer."),
    ] = False,
    file: Annotated[Path | None, typer.Option(help="Include findings from this log.")] = None,
    format: Annotated[LogFormat, typer.Option(help="Input log format.")] = LogFormat.AUTO,
    rules: Annotated[Path | None, typer.Option(help="YAML rule overrides.")] = None,
    include_audit: Annotated[bool, typer.Option("--audit", help="Include local audit checks.")] = False,
    strict: Annotated[bool, typer.Option("--strict", help="Exit 4 if any audit check is skipped.")] = False,
    output: Annotated[Path | None, typer.Option(help="Write to this path instead of stdout.")] = None,
) -> None:
    """Render a log and/or local audit report; defaults to auditing the local host."""
    formats = [name for name, selected in (
        ("html", html), ("json", json), ("md", md), ("navigator", navigator),
    ) if selected]
    if len(formats) != 1 or (file is None and (rules or format != LogFormat.AUTO)):
        typer.echo(
            "Provide one of --html, --json, --md or --navigator; "
            "--rules and --format require --file.", err=True,
        )
        raise typer.Exit(3)
    if strict and file is not None and not include_audit:
        typer.echo("Error: --strict requires an audit; add --audit with --file.", err=True)
        raise typer.Exit(3)
    if output is not None:
        try:
            overlaps = any(source is not None and _same_path(output, source)
                           for source in (file, rules))
        except (OSError, RuntimeError) as error:
            typer.echo(f"Error: could not verify report output path: {error}", err=True)
            raise typer.Exit(3) from error
        if overlaps:
            typer.echo("Error: --output must not overwrite the input log or rules file.", err=True)
            raise typer.Exit(2)
    events, findings, ignored = _analyze(file, format, rules) if file else ([], [], 0)
    checks = []
    if include_audit or not file:
        checks, audit_findings = run_audit()
        findings.extend(audit_findings)
    content = render(formats[0], events, findings, checks, ignored)
    try:
        if output:
            _write_report(output, content)
        else:
            sys.stdout.write(content + "\n")
    except (OSError, RuntimeError) as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(3) from error
    raise typer.Exit(_status(findings, checks if strict else ()))
