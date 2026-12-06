from pathlib import Path
from shutil import copyfile, copytree
from tempfile import TemporaryDirectory

from sentinellog.audit import audit
from sentinellog.detection import detect, load_rules
from sentinellog.parsers import parse_lines
from sentinellog.reporting import render

_COMMAND_OUTPUT = {
    "sshd": "sshd-effective.txt",
    "nft": "nft-ruleset.json",
    "apt-config": "apt-periodic.txt",
    "dpkg-query": "unattended-upgrades-status.txt",
}
_FILE_MODES = {"etc/shadow": 0o640, "etc/demo-app.conf": 0o666, "usr/bin/demo-helper": 0o4700}


def build_demo(samples: Path, output: Path) -> None:
    with (samples / "auth.log").open(encoding="utf-8") as source:
        events, ignored = parse_lines(source)
    findings = detect(events, load_rules())

    with TemporaryDirectory() as directory:
        root = Path(directory) / "rootfs"
        copytree(samples / "rootfs", root)
        for name, mode in _FILE_MODES.items():
            (root / name).chmod(mode)

        def fixture_runner(command: str, *_args: str) -> str | None:
            if command not in _COMMAND_OUTPUT:
                return None
            path = root / "command-output" / _COMMAND_OUTPUT[command]
            return path.read_text(encoding="utf-8").rstrip("\n")

        checks, audit_findings = audit(
            root, is_root=True, runner=fixture_runner, fixture_shadow_owner=(0, 0),
        )

    content = render(
        "html", events, findings + audit_findings, checks, ignored,
        source_label="Synthetic authentication logs and a staged Ubuntu audit fixture.",
        navigator_preview=True,
    )
    output.write_text(content + "\n", encoding="utf-8")
    output.chmod(0o644)
    layer = output.with_name("navigator-layer.json")
    layer.write_text(render("navigator", events, findings, [], ignored) + "\n", encoding="utf-8")
    layer.chmod(0o644)
    screenshot = output.with_name("navigator.png")
    copyfile(samples.parent / "docs/navigator.png", screenshot)
    screenshot.chmod(0o644)
