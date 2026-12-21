from __future__ import annotations

import traceback
from typing import List

from .artifacts import run_all_artifacts
from .hive_builder import make_demo_hive
from .hive_detect import hive_summary
from .regf_parser import load_hive
from .render import findings_summary
from .rules import run_audit
from .severity import SEVERITIES, sev_label
from .ui import err, info, ok, section

def run_demo(verbose: bool = True) -> int:
    """Build a synthetic hive, parse it,."""
    path = make_demo_hive()
    expected_misses: List[str] = []
    try:
        if verbose:
            info(f"Synthetic hive → {path} ({path.stat().st_size:,} bytes)")
        hive = load_hive(str(path))
        if hive.data[:4] != b"regf":
            expected_misses.append("regf-signature")
        summary = hive_summary(hive)
        if verbose:
            ok(f"Parsed OK — type={summary['type']} dirty={summary['dirty']} "
               f"checksum_ok={summary['checksum_ok']}")
        # Tree walk
        nkeys = sum(1 for _ in hive.walk())
        if nkeys < 10:
            expected_misses.append(f"key-count({nkeys}<10)")
        if verbose:
            ok(f"Walked {nkeys} keys")

        # Direct key checks
        run = hive.open(r"Microsoft\Windows\CurrentVersion\Run")
        if run is None or run.value("EvilPersist") is None:
            expected_misses.append("autorun-EvilPersist")
        else:
            val = run.get_str("EvilPersist")
            if "evil.exe" not in val.lower():
                expected_misses.append("autorun-data")
            elif verbose:
                ok(f"Run\\EvilPersist = {val}")

        svc = hive.open(r"ControlSet001\Services\DemoSvc")
        if svc is None:
            expected_misses.append("service-DemoSvc")
        else:
            if svc.get("Start") != 2:
                expected_misses.append("service-Start")
            img = svc.get_str("ImagePath")
            if "demosvc.exe" not in img.lower():
                expected_misses.append("service-ImagePath")
            elif verbose:
                ok(f"Service DemoSvc ImagePath = {img}")

        usb = hive.open(r"ControlSet001\Enum\USBSTOR\Disk&Ven_Demo&Prod_Stick&Rev_1.0\1234567890ABC&0")
        if usb is None or "Demo USB" not in usb.get_str("FriendlyName"):
            expected_misses.append("usbstor-Demo")
        elif verbose:
            ok(f"USBSTOR FriendlyName = {usb.get_str('FriendlyName')}")

        cn = hive.open(r"ControlSet001\Control\ComputerName\ComputerName")
        if cn is None or cn.get_str("ComputerName") != "OREGHUNT-DEMO":
            expected_misses.append("computer-name")
        elif verbose:
            ok(f"ComputerName = {cn.get_str('ComputerName')}")

        # Artifact extractors
        arts = run_all_artifacts(hive)
        if not arts.get("autoruns"):
            expected_misses.append("artifact-autoruns")
        if not any(r.get("name") == "DemoSvc" for r in arts.get("services", [])):
            expected_misses.append("artifact-services")
        if not any(r.get("artifact") == "usbstor" for r in arts.get("usb", [])):
            expected_misses.append("artifact-usb")
        if not arts.get("network"):
            expected_misses.append("artifact-network")
        if not any("Demo App" in str(r.get("name", "")) for r in arts.get("software", [])):
            pass

        findings = run_audit(hive, arts, min_severity="info")
        if verbose:
            counts = findings_summary(findings)
            ok(f"Audit produced {len(findings)} finding(s): " +
               ", ".join(f"{s}={counts[s]}" for s in SEVERITIES if counts[s]))

        if not any("evil.exe" in (f.get("data", "") + f.get("detail", "")).lower()
                   for f in findings):
            expected_misses.append("finding-autorun-evil")
        # Must have a service finding for DemoSvc / demosvc.exe
        if not any("demosvc" in (f.get("data", "") + f.get("detail", "") + f.get("title", "")).lower()
                   for f in findings):
            expected_misses.append("finding-service-demo")
        # USB finding
        if not any(f.get("rule", "").startswith("USB") for f in findings):
            expected_misses.append("finding-usb")

        if expected_misses:
            if verbose:
                for m in expected_misses:
                    err(f"Missing expected detection: {m}")
            return 3
        if verbose:
            section("Sample findings")
            for f in findings[:8]:
                print(f"  {sev_label(f['severity'])} {f['rule']:<8} {f['title']}")
        return 0
    except Exception as e:
        if verbose:
            err(f"Demo crashed: {e}")
            traceback.print_exc()
        return 3
    finally:
        try:
            path.unlink(missing_ok=True)
            if verbose:
                info(f"Removed temp hive {path}")
        except OSError:
            pass
