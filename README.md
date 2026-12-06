# SentinelLog

A local Linux CLI for investigating authentication logs and checking host hardening. It runs on demand and needs no server or database.

**[Live dashboard (synthetic data)](https://g0xlden.github.io/sentinellog/)** · [Maintainer guide (Spanish)](MAINTAINER_GUIDE.md) · [Architecture guide (Spanish)](APRENDIZAJE_Y_ARQUITECTURA.md)

![SentinelLog demo showing authentication findings, all 12 hardening checks, and their pass, fail, and skip counts](docs/dashboard.png)

## Install

SentinelLog requires Python 3.11+ and targets Linux. The audit is designed for Ubuntu 22.04 and 24.04. Install Python 3.11, Git and [pipx](https://pipx.pypa.io/stable/how-to/install-pipx.html) before running:

```bash
git clone https://github.com/g0xlden/sentinellog.git
cd sentinellog
pipx install --python python3.11 .
sentinel --help
```

Use `sentinel logs` to investigate an export, `sentinel audit` to check the local host, or `sentinel report` to create an HTML, JSON, Markdown, or ATT&CK Navigator report.

## Analyze logs

```bash
sentinel logs --file samples/auth.log
sentinel logs --file samples/journal-short-iso.log --format short-iso
sentinel logs --file samples/journal.jsonl --format json
sudo journalctl -u ssh.service -o json --no-pager > ssh.jsonl
sentinel logs --file ssh.jsonl
```

The synthetic authentication log includes the following findings (condensed output):

| Severity | Finding | Detail |
| --- | --- | --- |
| High | SSH brute force | 192.0.2.55: 5 failures in 300s |
| Low | Sudo command observed | operator used sudo on demo |
| High | SSH brute force | 198.51.100.42: 5 failures in 300s |
| Critical | SSH login after failures | analyst on demo from 198.51.100.42 after 5 failures |
| Medium | Local user created | backup-demo created on demo |

The default thresholds are 5 failures per IP in 300 seconds and 3 failures in 300 seconds before an SSH success for the same host, IP and user. Pass `--rules path/to/rules.yaml` to override the [packaged defaults](src/sentinellog/rules.yaml). Traditional syslog has no year or offset: the parser assumes the most recent matching month/day and interprets the time in the local timezone. Use journal exports when the year or offset matters.

## Audit the host

```bash
sentinel audit
sentinel audit --strict
```

The audit is read-only. Elevated privileges allow checks of the effective SSH configuration, firewall, protected directories and local password fields. Without them privileged checks are marked `skip`. If you need an elevated audit, install it separately into a root-owned virtual environment. First build a wheel from a reviewed checkout as your normal user, then install that wheel into the privileged environment:

```bash
python3.11 -m pip wheel --no-deps --wheel-dir dist .
wheel="$PWD/dist/sentinellog-0.1.0-py3-none-any.whl"
cd / &&
sudo /usr/bin/python3.11 -I -m venv /opt/sentinellog &&
sudo /usr/bin/install -o root -g root -m 0644 "$wheel" /opt/sentinellog/ &&
sudo /opt/sentinellog/bin/python -I -m pip install /opt/sentinellog/sentinellog-0.1.0-py3-none-any.whl &&
sudo /opt/sentinellog/bin/sentinel audit --strict
```

Use a new root-owned directory under `/opt` and substitute the actual wheel filename if the version changes. Run the privileged commands outside the checkout, and keep Python in isolated mode (`-I`) during setup. The system Python 3.11 installation must include venv support. Never run a user-owned `pipx` or virtual-environment install as root.

```text
Check                   Status  Severity  Detail
PermitRootLogin         skip    high      Requires root
shadow-permissions      pass    critical  /etc/shadow mode is 0640, UID 0, GID 42 (...)
aslr                    pass    high      kernel.randomize_va_space = 2 (expected 2)
```

Checks are CIS-style indicators, not a compliance certificate. SSH settings represent `sshd -T` defaults, not every `Match` context; an active firewall or acceptable SUID baseline does not prove the host is secure.

## Export reports

```bash
sentinel report --html --file samples/auth.log --output report.html
sentinel report --json --file samples/auth.log --output report.json
sentinel report --md --audit --output audit.md
sentinel report --navigator --file samples/auth.log --output layer.json
```

Open `report.html` directly in a browser. The tables and counts work offline; the charts load Chart.js from a CDN. Without `--file`, it audits the local host; add `--audit` to combine both inputs. JSON reports include raw log lines and may contain sensitive data. The public demo uses only synthetic inputs.

To view `layer.json`, choose **Open Existing Layer → Upload from local** in [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). Each Enterprise ATT&CK technique is scored by its number of findings, not by severity. The layer contains counts and finding titles, not raw logs, usernames, or IP addresses. Audit findings are contextual mappings, not evidence of an attack.

Without `--output`, the report is written to stdout. Regular output files are created or atomically replaced with owner-only permissions (`0600`). Existing destinations such as named pipes and `/dev/null` are written to without changing their permissions. Pipes and sockets must be owned by the user running SentinelLog. Shell redirection is not covered.

| Exit code | Meaning |
| --- | --- |
| 0 | No high or critical findings (low and medium findings are still shown) |
| 1 | At least one high finding, none critical |
| 2 | At least one critical finding for a completed scan |
| 3 | Input, configuration, or output could not be processed |
| 4 | At least one audit check was skipped with `--strict` |

By default, skipped checks do not affect the exit code, so an audit exit of 0 does not mean every check ran. Use `audit --strict` or add `--strict` to a report that includes the audit to detect incomplete audits in scripts. Exit 4 takes precedence over findings severity; the findings and checks are still printed or written.

An invalid CLI invocation can also return 2 with a usage error on stderr. A report from the bundled sample is written successfully and returns 2 because a critical scenario is seeded.

## MITRE ATT&CK mapping

Audit mappings show techniques a weakness can facilitate; they do not assert malicious activity. Sudo use and account creation are also observable behavior, not proof of compromise.

| Finding | MITRE ATT&CK |
| --- | --- |
| SSH brute force; excessive SSH attempts allowed | T1110.001 — Password Guessing |
| SSH success after failures | T1078 — Valid Accounts |
| Sudo command | T1548.003 — Sudo and Sudo Caching |
| Local account creation | T1136.001 — Local Account |
| Root/password SSH settings | T1021.004 — SSH |
| Inactive firewall | T1046 — Network Service Discovery |
| Unattended upgrades or ASLR disabled | T1068 — Exploitation for Privilege Escalation |
| Unexpected SUID | T1548.001 — Setuid and Setgid |
| World-writable files | T1222.002 — Linux and Mac File and Directory Permissions Modification |
| Insecure shadow permissions | T1003.008 — /etc/passwd and /etc/shadow |
| Extra UID 0 or empty password fields | T1078.003 — Local Accounts |
| Executable /tmp mount | T1059.004 — Unix Shell |

## Sigma rules

[Sigma](https://sigmahq.io/) is a YAML format for sharing detection logic independently of a SIEM's query language. The [Sigma rules](sigma/) mirror the four default log detections and their ATT&CK tags; the SentinelLog CLI still uses its Python detectors and packaged thresholds. The Sigma rules expect normalized SentinelLog-style fields (`event_type`, and for SSH, `host`, `src_ip`, and `user`). Normalize or map your ingested fields and values before running the queries; these rules don't match raw syslog or journal JSON directly.

To convert the sudo rule, for example, install [sigma-cli](https://github.com/SigmaHQ/sigma-cli) and its Splunk backend:

```bash
pipx install sigma-cli
sigma plugin install splunk
sigma convert -t splunk sigma/sudo.yml
```

This prints a query for the normalized `event_type` field; it doesn't require a Splunk account. For `sigma/ssh.yml`, choose a backend that supports count and chained ordered correlations. Check its time-window and alert grouping behavior: the portable rules don't guarantee SentinelLog's exact sliding-window deduplication or the failure reset after each success. CI uses pySigma to parse the rules, resolve correlation references, and check their ATT&CK IDs against the sample detections.

## Develop and publish the demo

```bash
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
ruff check .
pytest --cov=sentinellog.parsers --cov-report=term-missing --cov-fail-under=80
sh samples/build_demo.sh
```

Open `site/index.html` to preview the demo. It combines synthetic authentication logs with all 12 checks against the staged [Ubuntu sample root](samples/rootfs), and includes a Navigator screenshot and downloadable layer for the synthetic log findings. The build applies the fixture's file modes to a temporary copy and uses synthetic command outputs for host-dependent checks. It does not audit the runner or need root. The `/tmp` check skips because the fixture has an `fstab` entry but no live mount result.

GitHub Actions runs lint and tests on Ubuntu 22.04 and 24.04, builds a wheel and source distribution, scans Git history with Gitleaks, and analyzes Python with CodeQL. Dependabot checks Python dependencies and Actions references weekly.

For deployment, select **Settings → Pages → Source → GitHub Actions** in the public repository. The Pages workflow builds and deploys this synthetic dashboard after changes reach `main`. GitHub Pages hosts the public static demo at no cost; it does not run the CLI or receive production logs.
