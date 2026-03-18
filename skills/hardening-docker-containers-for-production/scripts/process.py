#!/usr/bin/env python3
"""
Docker 容器（Container）加固评估工具

根据 CIS Docker Benchmark v1.8.0 加固要求，
审计 Docker 守护进程配置、运行中的容器及镜像。
"""

import subprocess
import json
import sys
import os
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    status: str    # PASS, FAIL, WARN, INFO
    details: str
    remediation: str


@dataclass
class HardeningReport:
    findings: list = field(default_factory=list)
    total_pass: int = 0
    total_fail: int = 0
    total_warn: int = 0

    def add(self, finding: Finding):
        self.findings.append(finding)
        if finding.status == "PASS":
            self.total_pass += 1
        elif finding.status == "FAIL":
            self.total_fail += 1
        elif finding.status == "WARN":
            self.total_warn += 1


def run_command(cmd: list, timeout: int = 30) -> tuple:
    """执行 Shell 命令，返回 (returncode, stdout, stderr)。"""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, "", "命令超时"
    except FileNotFoundError:
        return -1, "", f"命令未找到: {cmd[0]}"


def check_docker_available() -> bool:
    """检查 Docker 是否已安装且可访问。"""
    rc, out, _ = run_command(["docker", "version", "--format", "{{.Server.Version}}"])
    if rc == 0:
        print(f"[*] Docker 版本: {out}")
        return True
    print("[!] Docker 不可用或未运行")
    return False


def check_daemon_config(report: HardeningReport):
    """根据 CIS Benchmark 检查 Docker daemon.json 配置。"""
    daemon_config_path = "/etc/docker/daemon.json"

    if not os.path.exists(daemon_config_path):
        report.add(Finding(
            check_id="2.0",
            title="Docker 守护进程配置文件存在",
            severity="HIGH",
            status="FAIL",
            details="daemon.json 未在 /etc/docker/daemon.json 找到",
            remediation="创建 /etc/docker/daemon.json 并配置安全加固参数"
        ))
        return

    with open(daemon_config_path, "r") as f:
        try:
            config = json.load(f)
        except json.JSONDecodeError:
            report.add(Finding(
                check_id="2.0",
                title="Docker 守护进程配置为有效 JSON",
                severity="HIGH",
                status="FAIL",
                details="daemon.json 包含无效的 JSON",
                remediation="修复 /etc/docker/daemon.json 中的 JSON 语法错误"
            ))
            return

    # 检查 2.2：容器间通信
    icc = config.get("icc", True)
    report.add(Finding(
        check_id="2.2",
        title="容器间网络流量受限",
        severity="HIGH",
        status="PASS" if icc is False else "FAIL",
        details=f"icc 设置为 {icc}",
        remediation='在 daemon.json 中设置 "icc": false 以限制容器间通信'
    ))

    # 检查 2.7：TLS 认证
    tls_verify = config.get("tlsverify", False)
    report.add(Finding(
        check_id="2.7",
        title="Docker 守护进程启用 TLS 认证",
        severity="CRITICAL",
        status="PASS" if tls_verify else "FAIL",
        details=f"tlsverify 为 {tls_verify}",
        remediation='启用 TLS: 在 daemon.json 中设置 "tls": true, "tlsverify": true 及证书路径'
    ))

    # 检查 2.13：实时恢复
    live_restore = config.get("live-restore", False)
    report.add(Finding(
        check_id="2.13",
        title="已启用实时恢复（live restore）",
        severity="MEDIUM",
        status="PASS" if live_restore else "WARN",
        details=f"live-restore 为 {live_restore}",
        remediation='在 daemon.json 中设置 "live-restore": true'
    ))

    # 检查 2.14：禁用用户态代理
    userland_proxy = config.get("userland-proxy", True)
    report.add(Finding(
        check_id="2.14",
        title="用户态代理（Userland Proxy）已禁用",
        severity="MEDIUM",
        status="PASS" if userland_proxy is False else "WARN",
        details=f"userland-proxy 为 {userland_proxy}",
        remediation='在 daemon.json 中设置 "userland-proxy": false'
    ))

    # 检查 2.17：禁止获取新权限
    no_new_privs = config.get("no-new-privileges", False)
    report.add(Finding(
        check_id="2.17",
        title="容器被限制获取新权限",
        severity="HIGH",
        status="PASS" if no_new_privs else "FAIL",
        details=f"no-new-privileges 为 {no_new_privs}",
        remediation='在 daemon.json 中设置 "no-new-privileges": true'
    ))

    # 检查日志配置
    log_driver = config.get("log-driver", "json-file")
    log_opts = config.get("log-opts", {})
    has_log_limits = "max-size" in log_opts and "max-file" in log_opts
    report.add(Finding(
        check_id="2.12",
        title="日志已正确配置并启用轮转",
        severity="MEDIUM",
        status="PASS" if has_log_limits else "WARN",
        details=f"log-driver={log_driver}, max-size={log_opts.get('max-size', '未设置')}, max-file={log_opts.get('max-file', '未设置')}",
        remediation='在 daemon.json 中为 log-opts 配置 max-size 和 max-file'
    ))


def check_running_containers(report: HardeningReport):
    """根据 CIS 运行时检查项审计正在运行的容器。"""
    rc, out, _ = run_command([
        "docker", "ps", "-q"
    ])
    if rc != 0 or not out:
        report.add(Finding(
            check_id="5.0",
            title="发现运行中的容器",
            severity="INFO",
            status="INFO",
            details="未发现运行中的容器可供审计",
            remediation="N/A"
        ))
        return

    container_ids = out.split("\n")
    print(f"[*] 正在审计 {len(container_ids)} 个运行中的容器")

    for cid in container_ids:
        rc, inspect_out, _ = run_command([
            "docker", "inspect", cid
        ])
        if rc != 0:
            continue

        try:
            container = json.loads(inspect_out)[0]
        except (json.JSONDecodeError, IndexError):
            continue

        name = container.get("Name", cid).lstrip("/")
        host_config = container.get("HostConfig", {})
        config = container.get("Config", {})

        # 检查 5.4：特权模式
        privileged = host_config.get("Privileged", False)
        report.add(Finding(
            check_id="5.4",
            title=f"[{name}] 未以特权模式运行",
            severity="CRITICAL",
            status="PASS" if not privileged else "FAIL",
            details=f"Privileged={privileged}",
            remediation="移除 --privileged 标志，改用特定的 --cap-add。"
        ))

        # 检查 5.3：能力（Capabilities）
        cap_add = host_config.get("CapAdd") or []
        cap_drop = host_config.get("CapDrop") or []
        all_dropped = "ALL" in [c.upper() for c in cap_drop] if cap_drop else False
        report.add(Finding(
            check_id="5.3",
            title=f"[{name}] Linux 能力已受限",
            severity="HIGH",
            status="PASS" if all_dropped else "FAIL",
            details=f"CapDrop={cap_drop}, CapAdd={cap_add}",
            remediation="使用 --cap-drop ALL 并仅通过 --cap-add 添加所需的特定能力"
        ))

        # 检查 5.12：只读根文件系统
        read_only = host_config.get("ReadonlyRootfs", False)
        report.add(Finding(
            check_id="5.12",
            title=f"[{name}] 根文件系统为只读",
            severity="HIGH",
            status="PASS" if read_only else "FAIL",
            details=f"ReadonlyRootfs={read_only}",
            remediation="使用 --read-only 运行并通过 --tmpfs 挂载可写目录"
        ))

        # 检查 4.1：非 root 用户
        user = config.get("User", "")
        report.add(Finding(
            check_id="4.1",
            title=f"[{name}] 以非 root 用户运行",
            severity="HIGH",
            status="PASS" if user and user != "0" and user != "root" else "FAIL",
            details=f"User={user if user else 'root（默认）'}",
            remediation="在 Dockerfile 中设置 USER 或在运行时使用 --user 标志"
        ))

        # 检查 5.10：内存限制
        memory = host_config.get("Memory", 0)
        report.add(Finding(
            check_id="5.10",
            title=f"[{name}] 内存使用已受限",
            severity="MEDIUM",
            status="PASS" if memory > 0 else "FAIL",
            details=f"内存限制={memory} 字节" if memory > 0 else "未设置内存限制",
            remediation="设置 --memory 标志以限制容器内存使用量"
        ))

        # 检查 5.25：禁止获取新权限
        security_opts = host_config.get("SecurityOpt") or []
        no_new_privs = any("no-new-privileges" in opt for opt in security_opts)
        report.add(Finding(
            check_id="5.25",
            title=f"[{name}] 已限制获取新权限",
            severity="HIGH",
            status="PASS" if no_new_privs else "FAIL",
            details=f"SecurityOpt={security_opts}",
            remediation="使用 --security-opt no-new-privileges:true"
        ))

        # 检查 5.28：PID 限制
        pids_limit = host_config.get("PidsLimit", 0)
        report.add(Finding(
            check_id="5.28",
            title=f"[{name}] 已设置 PIDs 限制",
            severity="MEDIUM",
            status="PASS" if pids_limit and pids_limit > 0 else "WARN",
            details=f"PidsLimit={pids_limit}",
            remediation="设置 --pids-limit 以防止 fork 炸弹攻击"
        ))

        # 检查健康检查
        healthcheck = config.get("Healthcheck", {})
        has_healthcheck = bool(healthcheck and healthcheck.get("Test"))
        report.add(Finding(
            check_id="4.6",
            title=f"[{name}] 已配置健康检查",
            severity="LOW",
            status="PASS" if has_healthcheck else "WARN",
            details=f"已配置健康检查: {has_healthcheck}",
            remediation="在 Dockerfile 中添加 HEALTHCHECK 指令"
        ))


def check_docker_socket(report: HardeningReport):
    """检查是否有容器挂载了 Docker Socket。"""
    rc, out, _ = run_command([
        "docker", "ps", "-q"
    ])
    if rc != 0 or not out:
        return

    for cid in out.split("\n"):
        rc, inspect_out, _ = run_command(["docker", "inspect", cid])
        if rc != 0:
            continue

        try:
            container = json.loads(inspect_out)[0]
        except (json.JSONDecodeError, IndexError):
            continue

        name = container.get("Name", cid).lstrip("/")
        mounts = container.get("Mounts", [])

        for mount in mounts:
            source = mount.get("Source", "")
            if "docker.sock" in source:
                report.add(Finding(
                    check_id="5.31",
                    title=f"[{name}] Docker Socket 已挂载",
                    severity="CRITICAL",
                    status="FAIL",
                    details=f"Docker Socket 从 {source} 挂载",
                    remediation="移除 Docker Socket 挂载，改用带访问限制的 Docker API 代理。"
                ))
                break


def check_content_trust(report: HardeningReport):
    """检查是否启用了 Docker Content Trust。"""
    dct = os.environ.get("DOCKER_CONTENT_TRUST", "0")
    report.add(Finding(
        check_id="4.5",
        title="已启用 Docker Content Trust",
        severity="HIGH",
        status="PASS" if dct == "1" else "FAIL",
        details=f"DOCKER_CONTENT_TRUST={dct}",
        remediation="设置环境变量 DOCKER_CONTENT_TRUST=1"
    ))


def generate_report(report: HardeningReport) -> dict:
    """从发现结果生成 JSON 报告。"""
    score = (report.total_pass / max(len(report.findings), 1)) * 100

    output = {
        "tool": "Docker 加固评估",
        "framework": "CIS Docker Benchmark v1.8.0",
        "summary": {
            "total_checks": len(report.findings),
            "passed": report.total_pass,
            "failed": report.total_fail,
            "warnings": report.total_warn,
            "score_percent": round(score, 1)
        },
        "findings": []
    }

    for f in report.findings:
        output["findings"].append({
            "check_id": f.check_id,
            "title": f.title,
            "severity": f.severity,
            "status": f.status,
            "details": f.details,
            "remediation": f.remediation
        })

    return output


def print_summary(report_data: dict):
    """打印人类可读的摘要信息。"""
    summary = report_data["summary"]
    print("\n" + "=" * 70)
    print("DOCKER 加固评估报告")
    print(f"框架: {report_data['framework']}")
    print("=" * 70)
    print(f"检查总数:  {summary['total_checks']}")
    print(f"通过:      {summary['passed']}")
    print(f"失败:      {summary['failed']}")
    print(f"警告:      {summary['warnings']}")
    print(f"评分:      {summary['score_percent']}%")
    print("=" * 70)

    # 打印失败项
    failures = [f for f in report_data["findings"] if f["status"] == "FAIL"]
    if failures:
        print("\n失败的检查项:")
        print("-" * 70)
        for f in sorted(failures, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(x["severity"], 4)):
            print(f"  [{f['severity']}] {f['check_id']}: {f['title']}")
            print(f"    详情: {f['details']}")
            print(f"    修复: {f['remediation']}")
            print()


def main():
    print("[*] Docker 容器加固评估工具")
    print("[*] 基于 CIS Docker Benchmark v1.8.0\n")

    if not check_docker_available():
        sys.exit(1)

    report = HardeningReport()

    print("[*] 检查守护进程配置...")
    check_daemon_config(report)

    print("[*] 检查 Docker Content Trust...")
    check_content_trust(report)

    print("[*] 审计运行中的容器...")
    check_running_containers(report)

    print("[*] 检查 Docker Socket 暴露情况...")
    check_docker_socket(report)

    report_data = generate_report(report)
    print_summary(report_data)

    # 保存 JSON 报告
    output_file = "docker_hardening_report.json"
    with open(output_file, "w") as f:
        json.dump(report_data, f, indent=2)
    print(f"\n[*] 完整报告已保存至 {output_file}")

    # 如有 CRITICAL/HIGH 失败项则以非零状态退出
    critical_high_failures = [
        f for f in report_data["findings"]
        if f["status"] == "FAIL" and f["severity"] in ("CRITICAL", "HIGH")
    ]
    if critical_high_failures:
        print(f"\n[!] 发现 {len(critical_high_failures)} 个 CRITICAL/HIGH 失败项")
        sys.exit(1)

    print("\n[+] 评估完成")


if __name__ == "__main__":
    main()
