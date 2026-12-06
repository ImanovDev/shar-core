#!/usr/bin/env python3
"""Diff XTLS/libXray and XTLS/Xray-core releases mapped to SharCore crates.

Usage:
  python3 scripts/libxray-diff.py --list-tags
  python3 scripts/libxray-diff.py --from v26.10.31 --to v26.11.9
  python3 scripts/libxray-diff.py --to latest
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIBXRAY_REPO = "https://github.com/XTLS/libXray.git"
XRAY_CORE_REPO = "https://github.com/XTLS/Xray-core.git"

SUBSYSTEM_MAP = [
    ("proxy/vless", "sc-proto (vless + vision + xudp)"),
    ("proxy/hysteria", "sc-proto (hysteria2)"),
    ("proxy/trojan", "sc-proto (trojan)"),
    ("proxy/shadowsocks", "sc-proto (shadowsocks)"),
    ("proxy/shadowsocks_2022", "sc-proto (shadowsocks)"),
    ("proxy/freedom", "sc-proto (direct)"),
    ("proxy/blackhole", "sc-proto (blackhole / filter)"),
    ("proxy/socks", "sc-tun (socks5 inbound)"),
    ("proxy/tun", "sc-tun (utun stack)"),
    ("transport/internet/reality", "sc-transport (reality)"),
    ("transport/internet/tls", "sc-transport (boring utls)"),
    ("transport/internet/splithttp", "sc-transport (xhttp / splithttp)"),
    ("transport/internet/grpc", "sc-transport (grpc gun)"),
    ("transport/internet/websocket", "sc-transport (websocket)"),
    ("transport/internet/finalmask", "sc-transport (finalmask: salamander/udphop/fragment/header-custom)"),
    ("transport/internet/hysteria", "sc-proto (hysteria2 transport)"),
    ("app/dns", "sc-router (dns / DoH / hosts)"),
    ("app/router", "sc-router (rules / balancers / geo)"),
    ("app/observatory", "sc-router (observatory / burstObservatory)"),
    ("common/protocol/tls", "sc-router (tls sniffer)"),
    ("common/protocol/http", "sc-router (http sniffer)"),
    ("common/protocol/quic", "sc-router (quic sniffer)"),
    ("infra/conf", "sc-types (JSON config schema)"),
]


def run(cmd, cwd=None):
    return subprocess.check_output(cmd, cwd=cwd, text=True, stderr=subprocess.PIPE).strip()


def baseline_tag() -> str:
    ffi_lib = ROOT / "crates" / "sc-ffi" / "src" / "lib.rs"
    if ffi_lib.exists():
        m = re.search(r'ENGINE_COMPAT_VERSION:\s*&str\s*=\s*"([^"]+)"', ffi_lib.read_text())
        if m:
            ver = m.group(1)
            return ver if ver.startswith("v") else f"v{ver}"
    return "v26.11.9"


def list_remote_tags(repo: str) -> list[str]:
    out = run(["git", "ls-remote", "--tags", "--refs", repo])
    tags = []
    for line in out.splitlines():
        parts = line.split("\trefs/tags/")
        if len(parts) == 2:
            tags.append(parts[1])

    def key_fn(t: str):
        return [int(x) for x in re.findall(r"\d+", t)]

    return sorted(tags, key=key_fn)


def parse_xray_core_rev(gomod_text: str) -> str | None:
    m = re.search(r"github\.com/xtls/xray-core\s+(\S+)", gomod_text)
    if not m:
        return None
    ver = m.group(1)
    pseudo = re.search(r"-([0-9a-f]{12})$", ver)
    if pseudo:
        return pseudo.group(1)
    return ver


def classify_path(path: str) -> str | None:
    for prefix, crate in SUBSYSTEM_MAP:
        if path.startswith(prefix + "/") or path == prefix:
            return crate
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list-tags", action="store_true", help="List recent XTLS/libXray tags")
    ap.add_argument("--from", dest="from_tag", default=None, help="Baseline libXray tag")
    ap.add_argument("--to", dest="to_tag", default="latest", help="Target libXray tag or 'latest'")
    ap.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON summary")
    args = ap.parse_args()

    tags = list_remote_tags(LIBXRAY_REPO)
    if args.list_tags:
        for t in tags[-20:]:
            print(t)
        return 0

    from_tag = args.from_tag or baseline_tag()
    to_tag = tags[-1] if args.to_tag == "latest" else args.to_tag

    with tempfile.TemporaryDirectory(prefix="libxray-diff-") as tmp:
        lx_dir = Path(tmp) / "libXray"
        run(["git", "init", "-q", str(lx_dir)])
        run(["git", "remote", "add", "origin", LIBXRAY_REPO], cwd=lx_dir)
        run(["git", "fetch", "-q", "--depth=50", "origin", f"refs/tags/{from_tag}:refs/tags/{from_tag}", f"refs/tags/{to_tag}:refs/tags/{to_tag}"], cwd=lx_dir)

        lx_commits = run(["git", "log", "--oneline", f"{from_tag}..{to_tag}"], cwd=lx_dir)
        lx_files = run(["git", "diff", "--name-status", from_tag, to_tag], cwd=lx_dir)
        gomod_old = run(["git", "show", f"{from_tag}:go.mod"], cwd=lx_dir)
        gomod_new = run(["git", "show", f"{to_tag}:go.mod"], cwd=lx_dir)

        xc_old = parse_xray_core_rev(gomod_old)
        xc_new = parse_xray_core_rev(gomod_new)

        xc_grouped: dict[str, list[str]] = {}
        xc_ignored = 0
        xc_commits = []

        if xc_old and xc_new and xc_old != xc_new:
            xc_dir = Path(tmp) / "xray-core"
            run(["git", "init", "-q", str(xc_dir)])
            run(["git", "remote", "add", "origin", XRAY_CORE_REPO], cwd=xc_dir)
            run(["git", "fetch", "-q", "--filter=blob:none", "origin"], cwd=xc_dir)
            xc_commits = run(["git", "log", "--oneline", f"{xc_old}..{xc_new}"], cwd=xc_dir).splitlines()
            diff_lines = run(["git", "diff", "--name-status", xc_old, xc_new], cwd=xc_dir).splitlines()
            for ln in diff_lines:
                parts = ln.split("\t")
                path = parts[-1]
                crate = classify_path(path)
                if crate:
                    xc_grouped.setdefault(crate, []).append(ln)
                else:
                    xc_ignored += 1

        summary = {
            "fromTag": from_tag,
            "toTag": to_tag,
            "xrayCoreOld": xc_old,
            "xrayCoreNew": xc_new,
            "libXrayCommits": lx_commits.splitlines() if lx_commits else [],
            "libXrayFiles": lx_files.splitlines() if lx_files else [],
            "xrayCoreCommitCount": len(xc_commits),
            "xrayCoreCommitsSample": xc_commits[:40],
            "clientRelevantChanges": xc_grouped,
            "ignoredNonClientFiles": xc_ignored,
        }

        if args.as_json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
            return 0

        print(f"=== libXray diff: {from_tag} -> {to_tag} ===")
        print(f"Xray-core: {xc_old} -> {xc_new} ({len(xc_commits)} commits)")
        if summary["libXrayFiles"]:
            print("\n[libXray wrapper changes]")
            for f in summary["libXrayFiles"]:
                print(f"  {f}")
        else:
            print("\n[libXray wrapper changes] none")

        print(f"\n[Xray-core client-relevant changes mapped to SharCore] (ignored {xc_ignored} server/unrelated files)")
        if not xc_grouped:
            print("  No client-relevant files changed.")
        else:
            for crate, files in sorted(xc_grouped.items()):
                print(f"  * {crate} ({len(files)} files):")
                for f in files[:15]:
                    print(f"      {f}")
                if len(files) > 15:
                    print(f"      ... +{len(files) - 15} more")

        if xc_commits:
            print("\n[Recent Xray-core commits]")
            for c in xc_commits[:25]:
                print(f"  {c}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
