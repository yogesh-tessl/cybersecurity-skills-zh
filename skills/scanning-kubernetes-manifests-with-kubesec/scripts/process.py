#!/usr/bin/env python3
"""
Kubesec 清单扫描器自动化（Kubesec Manifest Scanner Automation）

使用 Kubesec 扫描 Kubernetes 清单，汇总结果，
并生成包含修复建议的安全态势报告。
"""

import json
import subprocess
import sys
import argparse
from pathlib import Path
from collections import defaultdict


MINIMUM_SCORE_THRESHOLD = 0
RECOMMENDED_SCORE_THRESHOLD = 5


def scan_manifest_with_kubesec(file_path: str, kubesec_url: str = "") -> list[dict]:
    """使用 kubesec 扫描单个清单文件。"""
    path = Path(file_path)
    if not path.exists():
        print(f"[错误] 文件未找到: {file_path}")
        return []

    try:
        if kubesec_url:
            result = subprocess.run(
                ["curl", "-sSX", "POST", "--data-binary", f"@{file_path}", f"{kubesec_url}/scan"],
                capture_output=True, text=True, timeout=30
            )
        else:
            result = subprocess.run(
                ["kubesec", "scan", file_path],
                capture_output=True, text=True, timeout=30
            )

        if result.returncode != 0:
            print(f"[错误] 扫描失败 {file_path}: {result.stderr.strip()}")
            return []

        return json.loads(result.stdout)
    except FileNotFoundError:
        print("[错误] 未找到 kubesec 二进制文件。请从 https://github.com/controlplaneio/kubesec 安装")
        return []
    except json.JSONDecodeError:
        print(f"[错误] kubesec 对 {file_path} 输出的 JSON 格式无效")
        return []
    except subprocess.TimeoutExpired:
        print(f"[错误] 扫描 {file_path} 超时")
        return []


def scan_directory(directory: str, kubesec_url: str = "") -> list[dict]:
    """扫描目录中所有 YAML/JSON 文件。"""
    dir_path = Path(directory)
    if not dir_path.is_dir():
        print(f"[错误] 目录未找到: {directory}")
        return []

    all_results = []
    yaml_files = list(dir_path.glob("**/*.yaml")) + list(dir_path.glob("**/*.yml")) + list(dir_path.glob("**/*.json"))

    for manifest_file in sorted(yaml_files):
        print(f"[信息] 正在扫描 {manifest_file}...")
        results = scan_manifest_with_kubesec(str(manifest_file), kubesec_url)
        for r in results:
            r["source_file"] = str(manifest_file)
        all_results.extend(results)

    return all_results


def categorize_findings(results: list[dict]) -> dict:
    """按严重性对扫描发现进行分类。"""
    categories = {
        "critical": [],
        "warning": [],
        "info": [],
        "passed": []
    }

    for result in results:
        score = result.get("score", 0)
        obj = result.get("object", "unknown")
        source = result.get("source_file", "unknown")
        scoring = result.get("scoring", {})

        entry = {
            "object": obj,
            "source_file": source,
            "score": score,
            "critical": scoring.get("critical", []),
            "advise": scoring.get("advise", []),
            "passed": scoring.get("passed", [])
        }

        if score < 0:
            categories["critical"].append(entry)
        elif score < RECOMMENDED_SCORE_THRESHOLD:
            categories["warning"].append(entry)
        else:
            categories["passed"].append(entry)

    return categories


def generate_remediation(result: dict) -> list[str]:
    """为扫描结果生成修复建议。"""
    remediations = []
    scoring = result.get("scoring", {})

    for critical in scoring.get("critical", []):
        check_id = critical.get("id", "")
        selector = critical.get("selector", "")
        reason = critical.get("reason", "")
        remediations.append(f"[严重] {check_id}: {reason} (修复: {selector})")

    for advise in scoring.get("advise", []):
        check_id = advise.get("id", "")
        reason = advise.get("reason", "")
        points = advise.get("points", 0)
        remediations.append(f"[建议 +{points}分] {check_id}: {reason}")

    return remediations


def generate_report(results: list[dict], output_format: str = "text") -> str:
    """生成综合扫描报告。"""
    categories = categorize_findings(results)

    if output_format == "json":
        report = {
            "total_resources_scanned": len(results),
            "critical_count": len(categories["critical"]),
            "warning_count": len(categories["warning"]),
            "passed_count": len(categories["passed"]),
            "results": results,
            "categories": categories
        }
        return json.dumps(report, indent=2)

    lines = []
    lines.append("=" * 70)
    lines.append("KUBESEC 清单安全扫描报告（KUBESEC MANIFEST SECURITY SCAN REPORT）")
    lines.append("=" * 70)

    lines.append(f"\n已扫描资源总数: {len(results)}")
    lines.append(f"  严重（分数 < 0）: {len(categories['critical'])}")
    lines.append(f"  警告（分数 < {RECOMMENDED_SCORE_THRESHOLD}）: {len(categories['warning'])}")
    lines.append(f"  通过（分数 >= {RECOMMENDED_SCORE_THRESHOLD}）: {len(categories['passed'])}")

    if results:
        scores = [r.get("score", 0) for r in results]
        lines.append(f"\n分数统计:")
        lines.append(f"  平均: {sum(scores) / len(scores):.1f}")
        lines.append(f"  最低: {min(scores)}")
        lines.append(f"  最高: {max(scores)}")

    if categories["critical"]:
        lines.append(f"\n{'=' * 50}")
        lines.append("严重发现（CRITICAL FINDINGS）")
        lines.append(f"{'=' * 50}")
        for item in categories["critical"]:
            lines.append(f"\n  资源: {item['object']}")
            lines.append(f"  文件: {item['source_file']}")
            lines.append(f"  分数: {item['score']}")
            for crit in item["critical"]:
                lines.append(f"    [严重] {crit.get('id', '')}: {crit.get('reason', '')}")

    if categories["warning"]:
        lines.append(f"\n{'=' * 50}")
        lines.append("警告（WARNINGS）")
        lines.append(f"{'=' * 50}")
        for item in categories["warning"]:
            lines.append(f"\n  资源: {item['object']}")
            lines.append(f"  文件: {item['source_file']}")
            lines.append(f"  分数: {item['score']}")
            for adv in item["advise"][:5]:
                lines.append(f"    [建议 +{adv.get('points', 0)}] {adv.get('id', '')}: {adv.get('reason', '')}")

    lines.append(f"\n{'=' * 50}")
    lines.append("修复摘要（REMEDIATION SUMMARY）")
    lines.append(f"{'=' * 50}")

    advise_counts = defaultdict(int)
    for result in results:
        for adv in result.get("scoring", {}).get("advise", []):
            advise_counts[adv.get("id", "")] += 1

    lines.append("\n最常缺失的控制项:")
    for check, count in sorted(advise_counts.items(), key=lambda x: -x[1])[:10]:
        lines.append(f"  {check}: 在 {count}/{len(results)} 个资源中缺失")

    gate_pass = all(r.get("score", 0) >= MINIMUM_SCORE_THRESHOLD for r in results)
    lines.append(f"\n{'=' * 50}")
    lines.append(f"门控结果（GATE RESULT）: {'通过（PASS）' if gate_pass else '失败（FAIL）'}")
    lines.append(f"{'=' * 50}")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Kubesec 清单扫描器自动化")
    parser.add_argument("--file", help="待扫描的单个清单文件")
    parser.add_argument("--directory", help="包含待扫描清单的目录")
    parser.add_argument("--url", default="", help="Kubesec API URL（可选，未设置时使用本地二进制文件）")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="输出格式")
    parser.add_argument("--threshold", type=int, default=0, help="最低通过分数（默认: 0）")
    args = parser.parse_args()

    global MINIMUM_SCORE_THRESHOLD
    MINIMUM_SCORE_THRESHOLD = args.threshold

    if not args.file and not args.directory:
        print("[错误] 请指定 --file 或 --directory")
        sys.exit(1)

    results = []
    if args.file:
        results = scan_manifest_with_kubesec(args.file, args.url)
        for r in results:
            r["source_file"] = args.file
    elif args.directory:
        results = scan_directory(args.directory, args.url)

    if not results:
        print("[警告] 未生成扫描结果")
        sys.exit(1)

    report = generate_report(results, args.format)
    print(report)

    has_critical = any(r.get("score", 0) < MINIMUM_SCORE_THRESHOLD for r in results)
    sys.exit(1 if has_critical else 0)


if __name__ == "__main__":
    main()
