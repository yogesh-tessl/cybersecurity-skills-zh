#!/usr/bin/env python3
"""
Docker 守护进程（Daemon）加固审计工具 - 根据 CIS Docker Benchmark
建议检查 Docker 守护进程配置，并生成修复建议。
"""

import json
import subprocess
import sys
import argparse
from pathlib import Path

HARDENING_CHECKS = {
    "icc_disabled": {
        "description": "已禁用容器间通信（CIS 2.2）",
        "check_key": "icc",
        "expected": False,
        "severity": "HIGH",
    },
    "userns_remap": {
        "description": "已启用用户命名空间重映射（CIS 2.9）",
        "check_key": "userns-remap",
        "expected_not_empty": True,
        "severity": "HIGH",
    },
    "no_new_privileges": {
        "description": "已设置禁止获取新权限标志（CIS 2.14）",
        "check_key": "no-new-privileges",
        "expected": True,
        "severity": "HIGH",
    },
    "live_restore": {
        "description": "已启用实时恢复（CIS 2.15）",
        "check_key": "live-restore",
        "expected": True,
        "severity": "MEDIUM",
    },
    "userland_proxy_disabled": {
        "description": "已禁用用户态代理（CIS 2.16）",
        "check_key": "userland-proxy",
        "expected": False,
        "severity": "MEDIUM",
    },
    "log_driver": {
        "description": "已配置日志驱动（CIS 2.13）",
        "check_key": "log-driver",
        "expected_not_empty": True,
        "severity": "MEDIUM",
    },
    "storage_driver": {
        "description": "存储驱动已设置为 overlay2（CIS 2.6）",
        "check_key": "storage-driver",
        "expected_value": "overlay2",
        "severity": "LOW",
    },
    "experimental_disabled": {
        "description": "实验性功能已禁用",
        "check_key": "experimental",
        "expected": False,
        "severity": "LOW",
    },
}

RECOMMENDED_CONFIG = {
    "icc": False,
    "userns-remap": "default",
    "no-new-privileges": True,
    "log-driver": "json-file",
    "log-opts": {"max-size": "10m", "max-file": "5"},
    "storage-driver": "overlay2",
    "live-restore": True,
    "userland-proxy": False,
    "default-ulimits": {
        "nofile": {"Name": "nofile", "Hard": 65536, "Soft": 32768},
        "nproc": {"Name": "nproc", "Hard": 4096, "Soft": 2048},
    },
    "experimental": False,
    "metrics-addr": "127.0.0.1:9323",
}


def load_daemon_config(config_path: str = "/etc/docker/daemon.json") -> dict:
    """加载 Docker daemon.json 配置。"""
    path = Path(config_path)
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError as e:
        print(f"解析 {config_path} 时出错: {e}", file=sys.stderr)
        return {}


def get_docker_info() -> dict:
    """获取 Docker 系统信息。"""
    result = subprocess.run(["docker", "info", "--format", "{{json .}}"],
                          capture_output=True, text=True)
    if result.returncode != 0:
        print(f"运行 docker info 时出错: {result.stderr}", file=sys.stderr)
        return {}
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {}


def audit_config(config: dict) -> list:
    """根据加固检查项审计 daemon.json。"""
    results = []
    for check_id, check in HARDENING_CHECKS.items():
        key = check["check_key"]
        value = config.get(key)
        passed = False
        actual = value

        if "expected" in check:
            passed = value == check["expected"]
        elif "expected_not_empty" in check:
            passed = value is not None and value != ""
        elif "expected_value" in check:
            passed = value == check["expected_value"]

        results.append({
            "id": check_id,
            "description": check["description"],
            "severity": check["severity"],
            "passed": passed,
            "expected": check.get("expected", check.get("expected_value", "非空")),
            "actual": actual,
        })
    return results


def check_tls_config(config: dict) -> dict:
    """检查 TLS 配置。"""
    tls_enabled = config.get("tls", False)
    tls_verify = config.get("tlsverify", False)
    has_ca = bool(config.get("tlscacert"))
    has_cert = bool(config.get("tlscert"))
    has_key = bool(config.get("tlskey"))

    return {
        "tls_enabled": tls_enabled,
        "tls_verify": tls_verify,
        "has_ca_cert": has_ca,
        "has_server_cert": has_cert,
        "has_server_key": has_key,
        "fully_configured": all([tls_enabled, tls_verify, has_ca, has_cert, has_key]),
    }


def check_socket_permissions() -> dict:
    """检查 Docker Socket 文件权限。"""
    import os
    import stat
    socket_path = "/var/run/docker.sock"
    if not os.path.exists(socket_path):
        return {"exists": False}

    st = os.stat(socket_path)
    mode = stat.filemode(st.st_mode)
    owner_uid = st.st_uid
    group_gid = st.st_gid

    world_readable = bool(st.st_mode & stat.S_IROTH)
    world_writable = bool(st.st_mode & stat.S_IWOTH)

    return {
        "exists": True,
        "permissions": mode,
        "owner_uid": owner_uid,
        "group_gid": group_gid,
        "world_readable": world_readable,
        "world_writable": world_writable,
        "secure": not world_readable and not world_writable,
    }


def generate_report(audit_results: list, tls_info: dict, config_path: str) -> str:
    """生成 Markdown 格式的审计报告。"""
    passed = sum(1 for r in audit_results if r["passed"])
    total = len(audit_results)
    score = (passed / total * 100) if total > 0 else 0

    report = f"""# Docker 守护进程加固审计报告

**配置文件:** `{config_path}`
**评分:** {passed}/{total} 项检查通过 ({score:.0f}%)

## 审计结果

| 状态 | 严重性 | 检查项 | 期望值 | 实际值 |
|------|--------|--------|--------|--------|
"""
    for r in sorted(audit_results, key=lambda x: (0 if not x["passed"] else 1, x["severity"])):
        status = "PASS" if r["passed"] else "FAIL"
        report += f"| {status} | {r['severity']} | {r['description']} | {r['expected']} | {r['actual']} |\n"

    report += f"""
## TLS 配置

| 设置项 | 值 |
|--------|----|
| TLS 已启用 | {tls_info.get('tls_enabled', False)} |
| TLS 验证 | {tls_info.get('tls_verify', False)} |
| CA 证书 | {tls_info.get('has_ca_cert', False)} |
| 服务器证书 | {tls_info.get('has_server_cert', False)} |
| 服务器密钥 | {tls_info.get('has_server_key', False)} |
| 完整配置 | {tls_info.get('fully_configured', False)} |

## 修复建议

失败的检查项需要更新 `/etc/docker/daemon.json` 并重启 Docker 守护进程：
```bash
sudo systemctl restart docker
```
"""
    return report


def generate_hardened_config(existing: dict) -> dict:
    """将推荐配置与现有配置合并。"""
    merged = existing.copy()
    merged.update(RECOMMENDED_CONFIG)
    return merged


def main():
    parser = argparse.ArgumentParser(description="Docker 守护进程加固审计工具")
    parser.add_argument("--config", default="/etc/docker/daemon.json",
                       help="daemon.json 路径")
    parser.add_argument("--audit", action="store_true", help="执行加固审计")
    parser.add_argument("--generate", action="store_true",
                       help="生成加固版 daemon.json")
    parser.add_argument("--report", help="将审计报告保存到文件")
    parser.add_argument("--output", help="生成配置的输出路径")

    args = parser.parse_args()

    if args.generate:
        existing = load_daemon_config(args.config)
        hardened = generate_hardened_config(existing)
        output = json.dumps(hardened, indent=2)
        if args.output:
            Path(args.output).write_text(output)
            print(f"加固配置已写入 {args.output}")
        else:
            print(output)
        return

    if args.audit:
        config = load_daemon_config(args.config)
        if not config:
            print(f"警告: 未在 {args.config} 找到配置文件，将对空配置进行审计")

        audit_results = audit_config(config)
        tls_info = check_tls_config(config)
        report = generate_report(audit_results, tls_info, args.config)

        if args.report:
            Path(args.report).write_text(report)
            print(f"报告已写入 {args.report}")
        else:
            print(report)

        failed = sum(1 for r in audit_results if not r["passed"])
        sys.exit(1 if failed > 0 else 0)

    parser.print_help()


if __name__ == "__main__":
    main()
