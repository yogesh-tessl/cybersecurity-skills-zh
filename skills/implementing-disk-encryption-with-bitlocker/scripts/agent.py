#!/usr/bin/env python3
"""审计和管理端点 BitLocker 磁盘加密的代理。"""

import json
import argparse
import subprocess
import re
from datetime import datetime
from pathlib import Path


def get_bitlocker_status():
    """通过 manage-bde 获取本机 BitLocker 状态。"""
    try:
        result = subprocess.run(
            ["manage-bde", "-status"], capture_output=True, text=True, timeout=30)
        volumes = []
        current = {}
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("Volume"):
                if current:
                    volumes.append(current)
                current = {"volume": line}
            elif ":" in line:
                key, _, value = line.partition(":")
                current[key.strip()] = value.strip()
        if current:
            volumes.append(current)
        return volumes
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []


def parse_bitlocker_report(report_path):
    """解析 BitLocker 合规报告（CSV 或 JSON 格式）。"""
    entries = []
    if report_path.endswith(".json"):
        with open(report_path) as f:
            entries = json.load(f)
    else:
        import csv
        with open(report_path, newline="", encoding="utf-8-sig") as f:
            entries = list(csv.DictReader(f))
    return entries


def audit_bitlocker_compliance(devices):
    """审计设备群中的 BitLocker 合规性。"""
    findings = []
    for device in devices:
        hostname = device.get("hostname", device.get("ComputerName", ""))
        protection = device.get("protection_status", device.get("ProtectionStatus", ""))
        encryption = device.get("encryption_method", device.get("EncryptionMethod", ""))
        key_protector = device.get("key_protector", device.get("KeyProtector", ""))
        recovery_key = device.get("recovery_key_escrowed",
                                  device.get("RecoveryKeyEscrowed", ""))
        if "off" in str(protection).lower() or protection == "0":
            findings.append({
                "hostname": hostname, "issue": "bitlocker_已禁用",
                "severity": "CRITICAL",
            })
        if encryption and "aes" not in str(encryption).lower():
            findings.append({
                "hostname": hostname, "issue": "弱加密方法",
                "value": encryption, "severity": "HIGH",
            })
        if "128" in str(encryption):
            findings.append({
                "hostname": hostname, "issue": "使用了 AES-128 而非 AES-256",
                "severity": "MEDIUM",
                "recommendation": "升级到 AES-256",
            })
        if not key_protector or "tpm" not in str(key_protector).lower():
            findings.append({
                "hostname": hostname, "issue": "无 TPM 保护程序",
                "severity": "HIGH",
            })
        if str(recovery_key).lower() in ("no", "false", "0", ""):
            findings.append({
                "hostname": hostname, "issue": "恢复密钥未托管",
                "severity": "HIGH",
                "recommendation": "将恢复密钥托管到 Active Directory",
            })
    return findings


def generate_gpo_recommendations():
    """生成 BitLocker 的组策略建议。"""
    return {
        "计算机配置": {
            "path": "管理模板 > Windows 组件 > BitLocker 驱动器加密",
            "settings": [
                {"name": "选择驱动器加密方法（操作系统）",
                 "value": "AES-256", "policy": "已启用"},
                {"name": "启动时要求其他身份验证",
                 "value": "无兼容 TPM 时允许 BitLocker：已禁用",
                 "policy": "已启用"},
                {"name": "选择如何恢复受 BitLocker 保护的操作系统驱动器",
                 "value": "保存到 AD DS，在存储前不启用",
                 "policy": "已启用"},
                {"name": "对操作系统驱动器强制使用驱动器加密类型",
                 "value": "完全加密", "policy": "已启用"},
            ],
        },
    }


def calculate_compliance_metrics(devices, findings):
    """计算设备群加密合规指标。"""
    total = len(devices)
    encrypted = total - sum(1 for f in findings if f["issue"] == "bitlocker_已禁用")
    strong_enc = encrypted - sum(1 for f in findings if f["issue"] in
                                  ("弱加密方法", "使用了 AES-128 而非 AES-256"))
    escrowed = total - sum(1 for f in findings if f["issue"] == "恢复密钥未托管")
    return {
        "total_devices": total,
        "encrypted": encrypted,
        "encryption_rate": round(encrypted / total * 100, 1) if total else 0,
        "strong_encryption": strong_enc,
        "recovery_keys_escrowed": escrowed,
        "escrow_rate": round(escrowed / total * 100, 1) if total else 0,
    }


def main():
    parser = argparse.ArgumentParser(description="BitLocker 磁盘加密代理")
    parser.add_argument("--report", help="BitLocker 报告 CSV/JSON 文件")
    parser.add_argument("--local", action="store_true", help="检查本机")
    parser.add_argument("--output", default="bitlocker_audit_report.json")
    parser.add_argument("--action", choices=["audit", "local", "gpo", "full"], default="full")
    args = parser.parse_args()

    report = {"generated_at": datetime.utcnow().isoformat(), "findings": {}}

    if args.action in ("local", "full") and args.local:
        status = get_bitlocker_status()
        report["findings"]["local_status"] = status
        print(f"[+] 本机卷数量：{len(status)}")

    if args.action in ("audit", "full") and args.report:
        devices = parse_bitlocker_report(args.report)
        findings = audit_bitlocker_compliance(devices)
        metrics = calculate_compliance_metrics(devices, findings)
        report["findings"]["compliance_audit"] = findings
        report["findings"]["metrics"] = metrics
        print(f"[+] 设备数量：{metrics['total_devices']}，已加密：{metrics['encryption_rate']}%")

    if args.action in ("gpo", "full"):
        gpo = generate_gpo_recommendations()
        report["findings"]["gpo_recommendations"] = gpo
        print("[+] GPO 建议已生成")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
