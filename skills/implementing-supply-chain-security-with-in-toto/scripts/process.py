#!/usr/bin/env python3
"""
in-toto 供应链验证工具

通过检查 in-toto 链接元数据（link metadata）与已定义的布局策略，
验证容器镜像供应链（supply chain）完整性。
"""

import json
import subprocess
import sys
import argparse
import hashlib
from pathlib import Path
from datetime import datetime


def compute_file_hash(file_path: str, algorithm: str = "sha256") -> str:
    """计算文件的哈希值。"""
    h = hashlib.new(algorithm)
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def find_link_files(link_dir: str) -> list[dict]:
    """查找并解析所有 in-toto 链接元数据文件。"""
    link_path = Path(link_dir)
    if not link_path.exists():
        print(f"[ERROR] 未找到链接目录: {link_dir}")
        return []

    links = []
    for link_file in link_path.glob("*.link"):
        try:
            with open(link_file) as f:
                data = json.load(f)
            links.append({
                "file": str(link_file),
                "step_name": data.get("signed", {}).get("name", "unknown"),
                "materials": data.get("signed", {}).get("materials", {}),
                "products": data.get("signed", {}).get("products", {}),
                "command": data.get("signed", {}).get("command", []),
                "byproducts": data.get("signed", {}).get("byproducts", {}),
                "signatures": data.get("signatures", []),
            })
        except (json.JSONDecodeError, KeyError) as e:
            print(f"[WARN] 解析 {link_file} 失败: {e}")

    return links


def verify_artifact_chain(links: list[dict]) -> list[dict]:
    """验证制品哈希在各步骤之间是否正确链接。"""
    findings = []
    products_by_step = {}

    for link in sorted(links, key=lambda x: x["step_name"]):
        products_by_step[link["step_name"]] = link["products"]

    for link in links:
        for material_path, material_hashes in link["materials"].items():
            found = False
            for step_name, products in products_by_step.items():
                if step_name == link["step_name"]:
                    continue
                if material_path in products:
                    product_hashes = products[material_path]
                    for algo, expected_hash in material_hashes.items():
                        actual_hash = product_hashes.get(algo, "")
                        if actual_hash and actual_hash != expected_hash:
                            findings.append({
                                "severity": "CRITICAL",
                                "type": "hash_mismatch",
                                "step": link["step_name"],
                                "artifact": material_path,
                                "expected": expected_hash[:16] + "...",
                                "actual": actual_hash[:16] + "...",
                                "description": f"步骤间制品 {material_path} 哈希不匹配"
                            })
                        elif actual_hash:
                            found = True
            if not found and link["materials"]:
                findings.append({
                    "severity": "WARNING",
                    "type": "untracked_material",
                    "step": link["step_name"],
                    "artifact": material_path,
                    "description": f"材料 {material_path} 未在任何前序步骤产物中找到"
                })

    return findings


def verify_signatures(links: list[dict], trusted_keys: list[str]) -> list[dict]:
    """验证所有链接签名是否来自受信任的密钥。"""
    findings = []
    for link in links:
        if not link["signatures"]:
            findings.append({
                "severity": "CRITICAL",
                "type": "missing_signature",
                "step": link["step_name"],
                "description": f"步骤 {link['step_name']} 没有签名"
            })
            continue

        for sig in link["signatures"]:
            keyid = sig.get("keyid", "")
            if trusted_keys and keyid not in trusted_keys:
                findings.append({
                    "severity": "HIGH",
                    "type": "untrusted_key",
                    "step": link["step_name"],
                    "keyid": keyid[:16] + "...",
                    "description": f"步骤 {link['step_name']} 由不受信任的密钥签名"
                })

    return findings


def check_required_steps(links: list[dict], required_steps: list[str]) -> list[dict]:
    """检查所有必要的流水线步骤是否都有链接元数据。"""
    findings = []
    observed_steps = {link["step_name"] for link in links}

    for step in required_steps:
        if step not in observed_steps:
            findings.append({
                "severity": "CRITICAL",
                "type": "missing_step",
                "step": step,
                "description": f"必要步骤 '{step}' 没有链接元数据"
            })

    return findings


def run_in_toto_verify(layout_path: str, layout_key: str, link_dir: str) -> dict:
    """运行官方 in-toto-verify 命令。"""
    try:
        result = subprocess.run(
            [
                "in-toto-verify",
                "--layout", layout_path,
                "--layout-key", layout_key,
                "--link-dir", link_dir,
            ],
            capture_output=True, text=True, timeout=60
        )
        return {
            "success": result.returncode == 0,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
            "returncode": result.returncode
        }
    except FileNotFoundError:
        return {"success": False, "error": "未在 PATH 中找到 in-toto-verify"}
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "验证超时"}


def generate_report(links: list[dict], chain_findings: list[dict],
                    sig_findings: list[dict], step_findings: list[dict],
                    verify_result: dict, output_format: str = "text") -> str:
    """生成综合验证报告。"""
    all_findings = chain_findings + sig_findings + step_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "CRITICAL")
    high_count = sum(1 for f in all_findings if f["severity"] == "HIGH")

    if output_format == "json":
        report = {
            "timestamp": datetime.utcnow().isoformat(),
            "verification_passed": verify_result.get("success", False) and critical_count == 0,
            "steps_found": len(links),
            "findings": {
                "critical": critical_count,
                "high": high_count,
                "total": len(all_findings),
                "details": all_findings
            },
            "in_toto_verify": verify_result,
            "steps": [{"name": l["step_name"], "command": l["command"],
                       "materials": len(l["materials"]), "products": len(l["products"])}
                      for l in links]
        }
        return json.dumps(report, indent=2)

    lines = []
    lines.append("=" * 70)
    lines.append("IN-TOTO 供应链验证报告")
    lines.append(f"生成时间: {datetime.utcnow().isoformat()}")
    lines.append("=" * 70)

    passed = verify_result.get("success", False) and critical_count == 0
    lines.append(f"\n验证结果: {'通过' if passed else '失败'}")
    lines.append(f"发现步骤数: {len(links)}")

    lines.append("\n## 流水线步骤")
    for link in sorted(links, key=lambda x: x["step_name"]):
        lines.append(f"  步骤: {link['step_name']}")
        lines.append(f"    命令: {' '.join(link['command'])}")
        lines.append(f"    材料: {len(link['materials'])} | 产物: {len(link['products'])}")
        lines.append(f"    签名: {len(link['signatures'])}")

    if all_findings:
        lines.append(f"\n## 发现问题（共 {len(all_findings)} 个）")
        for f in sorted(all_findings, key=lambda x: x["severity"]):
            lines.append(f"  [{f['severity']}] {f['description']}")

    if verify_result.get("error"):
        lines.append(f"\n## in-toto-verify 错误")
        lines.append(f"  {verify_result['error']}")

    lines.append("\n" + "=" * 70)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="in-toto 供应链验证工具")
    parser.add_argument("--layout", help="in-toto 布局文件路径")
    parser.add_argument("--layout-key", help="布局签名公钥路径")
    parser.add_argument("--link-dir", required=True, help="包含链接元数据的目录")
    parser.add_argument("--required-steps", nargs="+", default=["checkout", "build", "scan"],
                        help="必要的流水线步骤")
    parser.add_argument("--trusted-keys", nargs="+", default=[], help="受信任的密钥 ID")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args()

    links = find_link_files(args.link_dir)
    if not links:
        print("[ERROR] 未找到链接元数据")
        sys.exit(1)

    chain_findings = verify_artifact_chain(links)
    sig_findings = verify_signatures(links, args.trusted_keys)
    step_findings = check_required_steps(links, args.required_steps)

    verify_result = {}
    if args.layout and args.layout_key:
        verify_result = run_in_toto_verify(args.layout, args.layout_key, args.link_dir)
    else:
        verify_result = {"success": None, "note": "布局验证已跳过（未提供 --layout）"}

    report = generate_report(links, chain_findings, sig_findings, step_findings, verify_result, args.format)
    print(report)

    critical_count = sum(1 for f in chain_findings + sig_findings + step_findings if f["severity"] == "CRITICAL")
    sys.exit(1 if critical_count > 0 else 0)


if __name__ == "__main__":
    main()
