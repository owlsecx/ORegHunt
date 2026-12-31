<h1 align="center">🦉 ORegHunt</h1>

<p align="center"><b>Offline Windows Registry Hive Hunter</b><br/>
regf parser · key tree · values · forensic artifacts · persistence · USB · SAM · ShimCache · UserAssist · MITRE</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ORegHunt/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Analyse only hives from systems you own or are
> explicitly permitted to assess. ORegHunt is strictly **offline and
> read-only** — it parses hive files, it never touches a live registry.

## 📌 Overview

ORegHunt is an **offline Windows registry forensic tool**. Its **pure-stdlib
regf parser** reads raw hive files (`hbin`/`nk`/`vk`/`sk`/`lf`/`lh`/`li`/`ri`/`db`
cells), exposing a **key tree**, typed **value decoding** and a header/cell
scan. On top of the parser sit **forensic artifact extractors** — autoruns,
services, Winlogon, IFEO, AppInit, LSA packages, USB history, network profiles,
UserAssist, ShimCache (AppCompatCache), ShellBags, RecentDocs, typed URLs, RDP,
SAM users and LSA secrets — and a **MITRE ATT&CK-mapped audit rule engine** that
flags persistence and tampering. Results include a **last-write timeline** and
export to **TXT / MD / JSON / CSV / SARIF**.

## 💭 Why I built this

Registry triage on Linux usually means shipping hives to a Windows box or
wrangling heavyweight libraries. I wanted a single-file-grade, pure-stdlib regf
parser that runs anywhere, understands the cell structures, pulls the artifacts
that matter for DFIR (persistence, execution, USB, accounts), maps them to
ATT&CK, and emits a timeline and SARIF — entirely offline and read-only.

## ✨ Features

- **Parser** — pure-stdlib regf reader; key tree, typed values, header/cell and deleted-cell scan
- **Artifacts** — autoruns, services, Winlogon, IFEO, AppInit, LSA, USB, network, UserAssist, ShimCache, ShellBags, RecentDocs, typed URLs, RDP, SAM, LSA secrets
- **Audit** — MITRE ATT&CK-mapped rule engine for persistence and tampering
- **Timeline** — key last-write timeline with date filters
- **Export** — TXT / MD / JSON / CSV / SARIF / HTML, `--fail-on`
- Interactive console TUI, a full CLI, and a synthetic-hive self-test

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/ORegHunt.git
cd ORegHunt
pip install .           # installs the `ORegHunt` command
# or: python3 -m oreghunt
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
ORegHunt --hive NTUSER.DAT --tree --values     # key tree with values
ORegHunt --hive SYSTEM --audit --format sarif -o out.sarif
ORegHunt --hive SYSTEM --audit -o report.html  # page with findings and artifacts
ORegHunt --hive SYSTEM --artifact services     # one artifact extractor
ORegHunt --hive NTUSER.DAT --timeline --since 2023-01-01
ORegHunt --hive SOFTWARE --info                # header / cell scan
ORegHunt --list-artifacts
ORegHunt --list-rules
ORegHunt --demo                                # synthetic-hive self-test
ORegHunt                                        # interactive console
```

Exit codes: 0 fine, 1 error, 2 `--fail-on` reached or wrong option, 3 self-test failed.
Changes that still wait in the `.LOG1` / `.LOG2` files are not applied; the report says so.

## 🗂️ Project layout

A Python package (`oreghunt/`): `identity`, `colours`, `ui`, `config`,
`severity`, `timeutil`, `regtypes`, `regf_parser`, `hive_detect`,
`artifact_helpers`, `artifacts`, `rules`, `hive_builder`, `render`, `htmlkit`, `interrupt`,
`save_export`, `interactive`, `menu`, `demo`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ORegHunt/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
