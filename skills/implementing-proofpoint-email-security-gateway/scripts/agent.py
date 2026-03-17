#!/usr/bin/env python3
"""Proofpoint 邮件安全网关审计 agent。"""
import argparse, json, sys
from datetime import datetime, timezone
try:
    import requests
except ImportError:
    requests = None

def audit_config(target, token):
    """审计 Proofpoint 邮件安全网关配置。"""
    findings = []
    if not requests: return [{"error": "需要安装 requests 库"}]
    headers = {"Authorization": f"Bearer {token}"}
    try:
        resp = requests.get(f"{target}/api/v1/status", headers=headers, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            if not data.get("enabled", True):
                findings.append({"check": "服务状态", "status": "DISABLED", "severity": "CRITICAL"})
        elif resp.status_code == 401:
            findings.append({"check": "认证", "status": "UNAUTHORIZED", "severity": "HIGH"})
    except requests.RequestException as e:
        findings.append({"error": str(e)})
    return findings

def check_compliance(target, token):
    """检查 Proofpoint 合规配置项。"""
    findings = []
    if not requests: return []
    headers = {"Authorization": f"Bearer {token}"}
    try:
        resp = requests.get(f"{target}/api/v1/compliance", headers=headers, timeout=10)
        if resp.status_code == 200:
            for item in resp.json().get("checks", []):
                if item.get("status") != "PASS":
                    findings.append({"check": item.get("name"), "status": item.get("status"),
                                     "severity": item.get("severity", "MEDIUM")})
    except requests.RequestException:
        pass
    return findings

def main():
    p = argparse.ArgumentParser(description="Proofpoint 邮件安全网关审计")
    p.add_argument("--target", required=True, help="目标 URL")
    p.add_argument("--token", required=True, help="API Token")
    p.add_argument("--output", "-o", help="输出 JSON 报告路径")
    p.add_argument("--verbose", "-v", action="store_true")
    a = p.parse_args()
    print("[*] Proofpoint 邮件安全网关审计")
    report = {"timestamp": datetime.now(timezone.utc).isoformat(), "findings": []}
    report["findings"].extend(audit_config(a.target, a.token))
    report["findings"].extend(check_compliance(a.target, a.token))
    high = sum(1 for f in report["findings"] if f.get("severity") in ("HIGH", "CRITICAL"))
    report["risk_level"] = "HIGH" if high else "MEDIUM" if report["findings"] else "LOW"
    print(f"[*] {len(report['findings'])} 项发现，风险等级：{report['risk_level']}")
    if a.output:
        with open(a.output, "w") as f: json.dump(report, f, indent=2)
    else:
        print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
