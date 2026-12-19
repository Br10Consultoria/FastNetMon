#!/usr/bin/env python3
"""Exporta diagnostico CGNAT/C2 sem segredos, sessoes ou registros de assinantes.

Nao e configuracao de producao e nunca realiza consulta de atribuicao.
Util para comparar instalacoes A10, NETMAP e outras com um unico modelo.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import stat
import subprocess
import sys


def read_json(path):
    try:
        content = json.loads(Path(path).read_text(encoding="utf-8"))
        return content if isinstance(content, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def path_status(path, kind="directory"):
    p = Path(path)
    try:
        if kind == "socket":
            return "socket" if stat.S_ISSOCK(p.stat().st_mode) else "not_socket"
        return "present" if p.is_dir() else "missing"
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unavailable"


def service_state(unit):
    try:
        result = subprocess.run(["systemctl", "is-active", unit], timeout=3,
                                capture_output=True, text=True, check=False)
        state = result.stdout.strip()
        return state if state in {"active", "inactive", "failed", "activating", "deactivating"} else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def summarize(config_path, vendor, *, include_prefixes=False,
              log_dir="/var/log/orbymon/a10nat",
              huawei_dir="/var/lib/orbymon/flows/huawei",
              raw_a10_dir="/var/log/orbymon/a10"):
    cfg = read_json(config_path)
    profile = read_json(cfg.get("cgnat_profile_path")) if cfg and isinstance(cfg.get("cgnat_profile_path"), str) else None
    private = profile.get("inside_private_cidrs", []) if profile else []
    public = profile.get("cgnat_pools", []) if profile else []
    if not isinstance(private, list):
        private = []
    if not isinstance(public, list):
        public = []
    socket_path = cfg.get("nat_socket") if cfg else None
    indexes = cfg.get("observation_ifindexes") if cfg else None
    result = {
        "schema_version": 1,
        "kind": "orbyflow_cgnat_readiness_only",
        "not_production_config": True,
        "vendor_operator_declared": vendor,
        "flow_source": cfg.get("source") if cfg else None,
        "config_readable_json": cfg is not None,
        "profile_readable_json": profile is not None,
        "private_prefix_count": len(private),
        "public_pool_count": len(public),
        "observation_ifindexes": indexes if isinstance(indexes, dict) else None,
        "nat_socket_status": path_status(socket_path, "socket") if isinstance(socket_path, str) and socket_path else "not_configured",
        "a10_nat_event_dir": path_status(log_dir),
        "a10_raw_syslog_dir": path_status(raw_a10_dir),
        "huawei_nfcapd_dir": path_status(huawei_dir),
        "services": {
            "a10_receiver": service_state("orbymon-a10-nat.service"),
            "huawei_rollup_timer": service_state("orbymon-flow-rollup-huawei.timer"),
            "threat_intel_timer": service_state("orbymon-threat-intel.timer"),
        },
        "limits": "Presence and configuration metadata only; not evidence of complete NAT attribution.",
    }
    if include_prefixes:
        result["private_prefixes"] = private
        result["public_pools"] = public
        result["notice"] = "Contains provider network prefixes; do not commit this export to public GitHub."
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/etc/orbymon/bidir.json")
    parser.add_argument("--vendor", choices=("a10", "netmap", "other", "unknown"), default="unknown")
    parser.add_argument("--include-prefixes", action="store_true",
                        help="Print network prefixes for private review only; do not commit the output")
    args = parser.parse_args(argv)
    data = summarize(args.config, args.vendor, include_prefixes=args.include_prefixes)
    print(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if data["config_readable_json"] and data["profile_readable_json"] else 1


if __name__ == "__main__":
    sys.exit(main())
