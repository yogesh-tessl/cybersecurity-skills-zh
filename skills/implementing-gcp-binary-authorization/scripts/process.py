#!/usr/bin/env python3
"""
GCP 二进制授权管理脚本（GCP Binary Authorization Management Script）

自动化证明者（Attestor）管理、策略配置，以及
容器镜像供应链安全的证明（Attestation）创建。
"""

import json
import subprocess
import sys


def run_gcloud(args):
    """执行 gcloud 命令并返回解析后的输出。"""
    cmd = ["gcloud"] + args + ["--format=json"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return None, result.stderr
    try:
        return json.loads(result.stdout) if result.stdout.strip() else {}, None
    except json.JSONDecodeError:
        return result.stdout, None


def check_binauthz_status(project_id):
    """检查 Binary Authorization 配置状态。"""
    print(f"[*] 正在检查项目 {project_id} 的 Binary Authorization 状态")

    policy, err = run_gcloud([
        "container", "binauthz", "policy", "export",
        f"--project={project_id}"
    ])

    if err:
        print(f"[!] 获取策略时出错：{err}")
        return None

    print(f"[+] 当前策略已获取")
    return policy


def list_attestors(project_id):
    """列出所有已配置的证明者（Attestor）。"""
    attestors, err = run_gcloud([
        "container", "binauthz", "attestors", "list",
        f"--project={project_id}"
    ])

    if err:
        print(f"[!] 列出证明者时出错：{err}")
        return []

    if isinstance(attestors, list):
        print(f"[+] 找到 {len(attestors)} 个证明者：")
        for a in attestors:
            print(f"  - {a.get('name', 'unknown')}")
    return attestors or []


def verify_attestation(project_id, image_url, attestor):
    """验证镜像是否具有有效的证明（Attestation）。"""
    print(f"[*] 正在验证镜像的证明：{image_url}")

    attestations, err = run_gcloud([
        "container", "binauthz", "attestations", "list",
        f"--attestor={attestor}",
        f"--attestor-project={project_id}",
        f"--artifact-url={image_url}"
    ])

    if err:
        print(f"[!] 错误：{err}")
        return False

    if isinstance(attestations, list) and len(attestations) > 0:
        print(f"[+] 镜像具有 {len(attestations)} 个证明")
        return True
    else:
        print(f"[!] 未找到该镜像的证明")
        return False


def create_attestation(project_id, image_url, attestor, key_info):
    """为容器镜像创建证明（Attestation）。"""
    print(f"[*] 正在为镜像创建证明：{image_url}")

    _, err = run_gcloud([
        "container", "binauthz", "attestations", "sign-and-create",
        f"--artifact-url={image_url}",
        f"--attestor={attestor}",
        f"--attestor-project={project_id}",
        f"--keyversion-project={key_info['project']}",
        f"--keyversion-location={key_info['location']}",
        f"--keyversion-keyring={key_info['keyring']}",
        f"--keyversion-key={key_info['key']}",
        f"--keyversion={key_info['version']}"
    ])

    if err:
        print(f"[!] 创建证明时出错：{err}")
        return False

    print(f"[+] 证明已成功创建")
    return True


def audit_policy_compliance(project_id):
    """审计 Binary Authorization 策略的安全合规性。"""
    policy, err = run_gcloud([
        "container", "binauthz", "policy", "export",
        f"--project={project_id}"
    ])

    if not policy:
        print("[!] 无法获取策略")
        return

    findings = []

    if isinstance(policy, str):
        import yaml
        policy = yaml.safe_load(policy)

    default_rule = policy.get("defaultAdmissionRule", {})
    if default_rule.get("evaluationMode") == "ALWAYS_ALLOW":
        findings.append({
            "severity": "HIGH",
            "finding": "默认准入规则允许所有镜像",
            "recommendation": "设置为 REQUIRE_ATTESTATION 或 ALWAYS_DENY"
        })

    if default_rule.get("enforcementMode") == "DRYRUN_AUDIT_LOG_ONLY":
        findings.append({
            "severity": "MEDIUM",
            "finding": "默认规则处于试运行模式（未强制执行）",
            "recommendation": "切换为 ENFORCED_BLOCK_AND_AUDIT_LOG"
        })

    if not policy.get("globalPolicyEvaluationMode") == "ENABLE":
        findings.append({
            "severity": "LOW",
            "finding": "未明确启用全局策略评估模式",
            "recommendation": "启用 globalPolicyEvaluationMode"
        })

    whitelist = policy.get("admissionWhitelistPatterns", [])
    for pattern in whitelist:
        name = pattern.get("namePattern", "")
        if name == "*" or name == "**":
            findings.append({
                "severity": "CRITICAL",
                "finding": f"通配符白名单模式：{name}",
                "recommendation": "移除过于宽泛的白名单模式"
            })

    print(f"\n[*] 策略合规审计结果：")
    if findings:
        for f in findings:
            print(f"  [{f['severity']}] {f['finding']}")
            print(f"    建议：{f['recommendation']}")
    else:
        print("  [OK] 未发现问题")

    return findings


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="GCP Binary Authorization 管理")
    parser.add_argument("--project", required=True, help="GCP 项目 ID")
    parser.add_argument("--status", action="store_true", help="检查策略状态")
    parser.add_argument("--list-attestors", action="store_true", help="列出证明者")
    parser.add_argument("--verify", type=str, help="验证镜像 URL 的证明")
    parser.add_argument("--attestor", type=str, help="证明者名称")
    parser.add_argument("--audit", action="store_true", help="审计策略合规性")
    args = parser.parse_args()

    if args.status:
        check_binauthz_status(args.project)
    if args.list_attestors:
        list_attestors(args.project)
    if args.verify and args.attestor:
        verify_attestation(args.project, args.verify, args.attestor)
    if args.audit:
        audit_policy_compliance(args.project)
