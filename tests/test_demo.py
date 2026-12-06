import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from stat import S_IMODE

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("console_script", [True, False])
def test_pages_demo_build_includes_auth_findings_and_all_audit_checks(tmp_path, console_script):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for command in ("sh", "dirname", "mkdir"):
        (bin_dir / command).symlink_to(shutil.which(command))
    if console_script:
        (bin_dir / "sentinel").symlink_to(shutil.which("sentinel"))
    output = tmp_path / "report"
    env = {**os.environ, "PATH": str(bin_dir), "PYTHON": "no-python" if console_script else sys.executable}
    subprocess.run(["sh", "samples/build_demo.sh", str(output)], cwd=ROOT, env=env, check=True)
    report = (output / "index.html").read_text(encoding="utf-8")

    assert S_IMODE((output / "index.html").stat().st_mode) == 0o644
    assert "Synthetic authentication logs and a staged Ubuntu audit fixture." in report
    assert "192.0.2.55: 5 failures in 300s" in report
    assert "198.51.100.42: 5 failures in 300s" in report
    assert re.search(r'<canvas id="audit-status"', report)
    charts = json.loads(report.split("const charts = ", 1)[1].split(";", 1)[0])
    assert charts["audit-status"] == [["Pass", 7], ["Fail", 4], ["Skip", 1]]

    table = report.split('id="hardening-checks"', 1)[1].split("</table>", 1)[0]
    rows = re.findall(r"<tr><td>([^<]+)</td><td class=\"\w+\">(\w+)</td>", table)
    assert dict(rows) == {
        "PermitRootLogin": "pass", "PasswordAuthentication": "fail", "MaxAuthTries": "pass",
        "firewall": "pass", "unattended-upgrades": "pass", "unexpected-suid": "fail",
        "world-writable": "fail", "shadow-permissions": "pass", "extra-uid-zero": "pass",
        "passwordless-accounts": "fail", "tmp-noexec": "skip", "aslr": "pass",
    }
    assert len(rows) == table.count('href="https://attack.mitre.org/techniques/') == 12
    assert "T1021.004</a> · SSH" in table
    assert "Could not query the mount covering /tmp" in table

    assert 'href="navigator-layer.json" download' in report
    assert 'src="navigator.png"' in report
    assert (output / "navigator.png").read_bytes() == (ROOT / "docs/navigator.png").read_bytes()
    layer = json.loads((output / "navigator-layer.json").read_text(encoding="utf-8"))
    assert {item["techniqueID"]: item["score"] for item in layer["techniques"]} == {
        "T1078": 1, "T1110.001": 2, "T1136.001": 1, "T1548.003": 1,
    }
