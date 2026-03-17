#!/usr/bin/env python3
"""
云基础设施渗透测试 — 自动化流程

自动化 AWS/Azure/GCP 枚举和安全评估。

用法：
    python process.py --provider aws --profile testuser --output ./results
"""

import subprocess
import json
import argparse
import datetime
from pathlib import Path


def run_command(cmd: list[str], timeout: int = 300) -> tuple[str, str, int]:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return "", str(e), -1


def aws_enumerate(profile: str, output_dir: Path) -> dict:
    """枚举 AWS 资源。"""
    print("[*] 正在枚举 AWS 资源...")
    results = {}

    checks = {
        "identity": ["aws", "sts", "get-caller-identity", "--profile", profile],
        "s3_buckets": ["aws", "s3api", "list-buckets", "--profile", profile],
        "ec2_instances": ["aws", "ec2", "describe-instances", "--profile", profile],
        "lambda_functions": ["aws", "lambda", "list-functions", "--profile", profile],
        "iam_users": ["aws", "iam", "list-users", "--profile", profile],
        "rds_instances": ["aws", "rds", "describe-db-instances", "--profile", profile],
    }

    for name, cmd in checks.items():
        stdout, stderr, rc = run_command(cmd)
        if rc == 0:
            try:
                results[name] = json.loads(stdout)
            except json.JSONDecodeError:
                results[name] = {"raw": stdout}
        else:
            results[name] = {"error": stderr[:200]}

    with open(output_dir / "aws_enum.json", "w") as f:
        json.dump(results, f, indent=2, default=str)

    return results


def check_public_s3(buckets: list[str], profile: str) -> list[dict]:
    """检查 S3 存储桶的公开访问情况。"""
    findings = []
    for bucket in buckets:
        stdout, stderr, rc = run_command(
            ["aws", "s3api", "get-bucket-acl", "--bucket", bucket, "--profile", profile]
        )
        if rc == 0:
            acl = json.loads(stdout)
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                if grantee.get("URI", "").endswith("AllUsers") or \
                   grantee.get("URI", "").endswith("AuthenticatedUsers"):
                    findings.append({
                        "bucket": bucket,
                        "grantee": grantee.get("URI"),
                        "permission": grant.get("Permission"),
                        "severity": "Critical"
                    })
    return findings


def generate_report(provider: str, enum_results: dict, findings: list[dict],
                     output_dir: Path) -> str:
    """生成云渗透测试报告。"""
    report_file = output_dir / f"{provider}_pentest_report.md"
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    with open(report_file, "w") as f:
        f.write(f"# {provider.upper()} 云渗透测试报告\n\n")
        f.write(f"**生成时间：** {timestamp}\n\n---\n\n")

        f.write("## 资源清单\n\n")
        for resource, data in enum_results.items():
            f.write(f"### {resource}\n")
            if isinstance(data, dict) and "error" in data:
                f.write(f"访问被拒绝：{data['error'][:100]}\n\n")
            else:
                f.write(f"```json\n{json.dumps(data, indent=2, default=str)[:500]}\n```\n\n")

        if findings:
            f.write("## 安全发现结果\n\n")
            for finding in findings:
                f.write(f"### [{finding['severity']}] {finding.get('bucket', finding.get('resource', 'Unknown'))}\n")
                f.write(f"- 问题：{finding.get('grantee', finding.get('issue', ''))}\n")
                f.write(f"- 权限：{finding.get('permission', '')}\n\n")

        f.write("## 修复建议\n\n")
        f.write("1. 在账号级别启用 S3 阻止公共访问\n")
        f.write("2. 实施最小权限 IAM 策略\n")
        f.write("3. 在所有 EC2 实例上强制使用 IMDSv2\n")
        f.write("4. 在所有区域启用 CloudTrail 日志记录\n")
        f.write("5. 使用 AWS Organizations SCP 设置护栏\n")

    print(f"[+] 报告：{report_file}")
    return str(report_file)


def main():
    parser = argparse.ArgumentParser(description="云渗透测试自动化")
    parser.add_argument("--provider", choices=["aws", "azure", "gcp"], default="aws")
    parser.add_argument("--profile", default="default")
    parser.add_argument("--output", default="./results")
    args = parser.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.provider == "aws":
        results = aws_enumerate(args.profile, output_dir)
        buckets = [b["Name"] for b in results.get("s3_buckets", {}).get("Buckets", [])]
        findings = check_public_s3(buckets[:20], args.profile)
        generate_report("aws", results, findings, output_dir)

    print(f"\n[+] {args.provider} 云渗透测试自动化完成")


if __name__ == "__main__":
    main()
