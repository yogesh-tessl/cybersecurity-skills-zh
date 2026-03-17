#!/usr/bin/env python3
"""使用 Frida 和 objection 进行移动应用渗透测试的代理。"""

import json
import sys
import argparse
import subprocess
from datetime import datetime


def run_apktool_decompile(apk_path):
    """反编译 Android APK 进行静态分析。"""
    cmd = ["apktool", "d", apk_path, "-o", f"{apk_path}_decompiled", "-f"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return {"status": "completed", "output_dir": f"{apk_path}_decompiled"}
    except FileNotFoundError:
        return {"status": "error", "message": "apktool 未安装"}


def check_android_manifest(manifest_path):
    """分析 AndroidManifest.xml 的安全问题。"""
    findings = []
    try:
        with open(manifest_path, "r") as f:
            content = f.read()
        checks = [
            ("android:debuggable=\"true\"", "应用可调试", "HIGH"),
            ("android:allowBackup=\"true\"", "应用允许备份提取", "MEDIUM"),
            ("android:exported=\"true\"", "发现导出组件", "MEDIUM"),
            ("android:usesCleartextTraffic=\"true\"", "允许明文流量", "HIGH"),
            ("android.permission.WRITE_EXTERNAL_STORAGE", "外部存储写入权限", "LOW"),
            ("android.permission.READ_PHONE_STATE", "手机状态访问权限", "MEDIUM"),
        ]
        for pattern, desc, severity in checks:
            if pattern.lower() in content.lower():
                findings.append({"finding": desc, "pattern": pattern, "severity": severity})
    except FileNotFoundError:
        findings.append({"error": f"Manifest 未找到：{manifest_path}"})
    return findings


def scan_hardcoded_secrets(source_dir):
    """扫描反编译源码中的硬编码 Secret。"""
    import re
    patterns = {
        "API Key": re.compile(r'["\'](?:api[_-]?key|apikey)["\']?\s*[:=]\s*["\']([^"\']{20,})["\']', re.I),
        "AWS Key": re.compile(r'AKIA[0-9A-Z]{16}'),
        "Private Key": re.compile(r'-----BEGIN (?:RSA )?PRIVATE KEY-----'),
        "Password": re.compile(r'["\'](?:password|passwd|pwd)["\']?\s*[:=]\s*["\']([^"\']+)["\']', re.I),
        "Firebase URL": re.compile(r'https://[a-z0-9-]+\.firebaseio\.com'),
    }
    findings = []
    import os
    for root, _, files in os.walk(source_dir):
        for fname in files:
            if fname.endswith((".smali", ".java", ".xml", ".json", ".properties")):
                fpath = os.path.join(root, fname)
                try:
                    with open(fpath, "r", errors="ignore") as f:
                        content = f.read()
                    for secret_type, pattern in patterns.items():
                        matches = pattern.findall(content)
                        for match in matches:
                            findings.append({
                                "type": secret_type,
                                "file": os.path.relpath(fpath, source_dir),
                                "severity": "CRITICAL" if "key" in secret_type.lower() else "HIGH",
                            })
                except OSError:
                    pass
    return findings


def check_ssl_pinning(package_name):
    """检查 SSL 固定实现情况。"""
    cmd = ["objection", "-g", package_name, "run", "android", "sslpinning", "disable"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return {"ssl_pinning": "enabled" if "error" not in result.stdout.lower() else "not_detected"}
    except FileNotFoundError:
        return {"status": "error", "message": "objection 未安装：pip install objection"}


def run_pentest(apk_path):
    """执行移动应用渗透测试。"""
    print(f"\n{'='*60}")
    print(f"  移动应用渗透测试")
    print(f"  APK: {apk_path}")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    decomp = run_apktool_decompile(apk_path)
    print(f"--- 反编译 ---")
    print(f"  状态：{decomp['status']}")

    if decomp["status"] == "completed":
        manifest = check_android_manifest(f"{decomp['output_dir']}/AndroidManifest.xml")
        print(f"\n--- Manifest 分析（{len(manifest)} 个发现结果）---")
        for f in manifest:
            if "error" not in f:
                print(f"  [{f['severity']}] {f['finding']}")

        secrets = scan_hardcoded_secrets(decomp["output_dir"])
        print(f"\n--- 硬编码 Secret（{len(secrets)} 个发现结果）---")
        for s in secrets[:10]:
            print(f"  [{s['severity']}] {s['type']}，位于 {s['file']}")

        return {"decompilation": decomp, "manifest": manifest, "secrets": secrets}
    return {"decompilation": decomp}


def main():
    parser = argparse.ArgumentParser(description="移动应用渗透测试代理")
    parser.add_argument("--apk", required=True, help="APK 文件路径")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_pentest(args.apk)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
