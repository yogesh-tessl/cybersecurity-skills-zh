#!/usr/bin/env python3
"""OT补丁管理代理 - 跟踪ICS/SCADA补丁状态和风险评估。"""

import json
import argparse
import logging
from collections import defaultdict
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

OT_PATCH_SLA = {"critical": 30, "high": 60, "medium": 120, "low": 365}


def load_data(filepath):
    with open(filepath) as f:
        return json.load(f)


def assess_patch_risk(patch, asset):
    risk_factors = []
    if asset.get("type", "").lower() in ("plc", "rtu", "safety_controller"):
        risk_factors.append({"factor": "安全关键设备", "impact": "high"})
    if asset.get("requires_downtime"):
        risk_factors.append({"factor": "需要过程停机", "impact": "high"})
    if not asset.get("test_environment_available"):
        risk_factors.append({"factor": "无测试环境", "impact": "medium"})
    if not patch.get("vendor_validated"):
        risk_factors.append({"factor": "未经供应商验证", "impact": "high"})
    score = sum(3 if r["impact"] == "high" else 1 for r in risk_factors)
    return {"patch_id": patch.get("id"), "asset": asset.get("name"), "risk_score": score,
            "risk_level": "high" if score >= 6 else "medium" if score >= 3 else "low"}


def check_compliance(assets, patches):
    now = datetime.utcnow()
    results = []
    for asset in assets:
        for patch in patches:
            if patch.get("asset_id") == asset.get("id") and patch.get("status") == "missing":
                severity = patch.get("severity", "medium").lower()
                published = datetime.fromisoformat(patch["published_date"].replace("Z", "+00:00")).replace(tzinfo=None)
                age = (now - published).days
                sla = OT_PATCH_SLA.get(severity, 120)
                results.append({
                    "asset": asset.get("name"), "patch_id": patch.get("id"),
                    "severity": severity, "age_days": age, "sla_days": sla,
                    "sla_status": "within_sla" if age <= sla else "sla_breached",
                    "vendor_validated": patch.get("vendor_validated", False),
                })
    return results


def generate_report(compliance, assets):
    breached = [c for c in compliance if c["sla_status"] == "sla_breached"]
    return {
        "timestamp": datetime.utcnow().isoformat(), "total_assets": len(assets),
        "missing_patches": len(compliance), "sla_breaches": len(breached),
        "compliance_rate": round((1 - len(breached) / max(len(compliance), 1)) * 100, 1),
        "sla_thresholds": OT_PATCH_SLA,
        "top_overdue": sorted(breached, key=lambda x: x["age_days"], reverse=True)[:15],
    }


def main():
    parser = argparse.ArgumentParser(description="OT补丁管理代理")
    parser.add_argument("--assets", required=True, help="OT资产清单JSON文件")
    parser.add_argument("--patches", required=True, help="补丁数据JSON文件")
    parser.add_argument("--output", default="ot_patch_report.json")
    args = parser.parse_args()
    assets = load_data(args.assets)
    patches = load_data(args.patches)
    compliance = check_compliance(assets, patches)
    report = generate_report(compliance, assets)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    logger.info("OT补丁: %d个缺失, %d次违规, %.1f%%合规",
                report["missing_patches"], report["sla_breaches"], report["compliance_rate"])
    print(json.dumps(report, indent=2, default=str))

if __name__ == "__main__":
    main()
