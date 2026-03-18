#!/usr/bin/env python3
"""
容器逃逸（Container Escape）检测扫描器

分析正在运行的容器，识别逃逸风险因素，包括
特权模式、危险权限（capability）、敏感挂载点
及 Docker Socket 暴露。
"""

import subprocess
import json
import sys
from dataclasses import dataclass, field


DANGEROUS_CAPABILITIES = {
    "SYS_ADMIN": 10,
    "SYS_PTRACE": 9,
    "SYS_MODULE": 10,
    "SYS_RAWIO": 8,
    "NET_ADMIN": 7,
    "DAC_OVERRIDE": 6,
    "DAC_READ_SEARCH": 5,
    "MKNOD": 4,
    "NET_RAW": 4,
    "SYS_CHROOT": 3,
}

SENSITIVE_MOUNT_PATHS = [
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/proc/sysrq-trigger",
    "/proc/kcore",
    "/proc/kmsg",
    "/proc/kallsyms",
    "/sys/kernel",
    "/sys/fs/cgroup",
    "/dev",
    "/etc/shadow",
    "/etc/passwd",
    "/root",
]


@dataclass
class EscapeRisk:
    container_name: str
    container_id: str
    image: str
    risk_score: int = 0
    risk_factors: list = field(default_factory=list)

    @property
    def risk_level(self) -> str:
        if self.risk_score >= 8:
            return "CRITICAL"
        elif self.risk_score >= 5:
            return "HIGH"
        elif self.risk_score >= 3:
            return "MEDIUM"
        return "LOW"


def run_command(cmd: list, timeout: int = 30) -> tuple:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return -1, "", str(e)


def get_running_containers() -> list:
    """获取正在运行的容器 ID 列表。"""
    rc, out, _ = run_command(["docker", "ps", "-q"])
    if rc != 0 or not out:
        return []
    return out.split("\n")


def inspect_container(container_id: str) -> dict:
    """获取容器检查数据。"""
    rc, out, _ = run_command(["docker", "inspect", container_id])
    if rc != 0:
        return {}
    try:
        return json.loads(out)[0]
    except (json.JSONDecodeError, IndexError):
        return {}


def assess_escape_risk(container_data: dict) -> EscapeRisk:
    """基于配置评估容器逃逸风险。"""
    name = container_data.get("Name", "unknown").lstrip("/")
    cid = container_data.get("Id", "")[:12]
    image = container_data.get("Config", {}).get("Image", "unknown")

    risk = EscapeRisk(container_name=name, container_id=cid, image=image)
    host_config = container_data.get("HostConfig", {})
    config = container_data.get("Config", {})
    mounts = container_data.get("Mounts", [])

    # 检查特权模式
    if host_config.get("Privileged", False):
        risk.risk_score += 10
        risk.risk_factors.append({
            "factor": "已启用特权模式",
            "severity": "CRITICAL",
            "score": 10,
            "description": "容器拥有主机完全访问权限，可轻易实现逃逸",
            "remediation": "移除 --privileged 标志，改用特定的 --cap-add"
        })

    # 检查权限（capability）
    cap_add = host_config.get("CapAdd") or []
    cap_drop = host_config.get("CapDrop") or []
    all_dropped = "ALL" in [c.upper() for c in cap_drop]

    for cap in cap_add:
        cap_upper = cap.upper()
        if cap_upper in DANGEROUS_CAPABILITIES:
            score = DANGEROUS_CAPABILITIES[cap_upper]
            risk.risk_score += score
            risk.risk_factors.append({
                "factor": f"危险权限：{cap_upper}",
                "severity": "CRITICAL" if score >= 8 else "HIGH",
                "score": score,
                "description": f"CAP_{cap_upper} 可用于容器逃逸",
                "remediation": f"除非绝对必要，否则移除 CAP_{cap_upper}"
            })

    if not all_dropped and not host_config.get("Privileged", False):
        risk.risk_score += 2
        risk.risk_factors.append({
            "factor": "未丢弃默认权限",
            "severity": "MEDIUM",
            "score": 2,
            "description": "容器保留了默认的 Linux 权限",
            "remediation": "使用 --cap-drop ALL 并仅添加所需权限"
        })

    # 检查主机命名空间
    for ns in ["NetworkMode", "PidMode", "IpcMode"]:
        value = host_config.get(ns, "")
        if value == "host":
            risk.risk_score += 7
            risk.risk_factors.append({
                "factor": f"主机命名空间：{ns}={value}",
                "severity": "CRITICAL",
                "score": 7,
                "description": f"容器共享主机 {ns}，可能导致逃逸",
                "remediation": f"移除主机 {ns} 配置"
            })

    # 检查敏感挂载点
    for mount in mounts:
        source = mount.get("Source", "")
        for sensitive_path in SENSITIVE_MOUNT_PATHS:
            if source == sensitive_path or source.startswith(sensitive_path):
                score = 9 if "docker.sock" in source else 6
                risk.risk_score += score
                risk.risk_factors.append({
                    "factor": f"敏感挂载：{source}",
                    "severity": "CRITICAL" if score >= 8 else "HIGH",
                    "score": score,
                    "description": f"容器可访问 {source}",
                    "remediation": f"移除 {source} 的挂载，改用其他访问方式"
                })
                break

    # 检查用户
    user = config.get("User", "")
    if not user or user == "0" or user == "root":
        risk.risk_score += 3
        risk.risk_factors.append({
            "factor": "以 root 运行",
            "severity": "HIGH",
            "score": 3,
            "description": "容器进程以 root 身份运行（UID 0）",
            "remediation": "在 Dockerfile 中设置 USER 或使用 --user 标志"
        })

    # 检查安全选项
    security_opts = host_config.get("SecurityOpt") or []
    has_seccomp = any("seccomp" in opt for opt in security_opts)
    has_apparmor = any("apparmor" in opt for opt in security_opts)
    no_new_privs = any("no-new-privileges" in opt for opt in security_opts)

    if not has_seccomp:
        risk.risk_score += 2
        risk.risk_factors.append({
            "factor": "无自定义 seccomp 配置文件",
            "severity": "MEDIUM",
            "score": 2,
            "description": "容器使用默认 seccomp 配置或无配置",
            "remediation": "应用限制性的自定义 seccomp 配置文件"
        })

    if not no_new_privs:
        risk.risk_score += 2
        risk.risk_factors.append({
            "factor": "缺少 no-new-privileges 限制",
            "severity": "MEDIUM",
            "score": 2,
            "description": "容器可通过 setuid 二进制文件获取新权限",
            "remediation": "添加 --security-opt no-new-privileges:true"
        })

    # 检查只读文件系统
    if not host_config.get("ReadonlyRootfs", False):
        risk.risk_score += 1
        risk.risk_factors.append({
            "factor": "可写根文件系统",
            "severity": "LOW",
            "score": 1,
            "description": "容器文件系统可写，允许下载工具",
            "remediation": "使用 --read-only 并配合 --tmpfs 设置可写目录"
        })

    # 风险评分上限为 10
    risk.risk_score = min(risk.risk_score, 10)
    return risk


def scan_kubernetes_pods() -> list:
    """扫描 Kubernetes Pod 的逃逸风险。"""
    rc, out, _ = run_command(["kubectl", "get", "pods", "-A", "-o", "json"])
    if rc != 0:
        return []

    risks = []
    try:
        pods = json.loads(out)
    except json.JSONDecodeError:
        return []

    for pod in pods.get("items", []):
        pod_name = pod["metadata"]["name"]
        namespace = pod["metadata"]["namespace"]
        spec = pod.get("spec", {})

        risk = EscapeRisk(
            container_name=f"{namespace}/{pod_name}",
            container_id="k8s",
            image=spec.get("containers", [{}])[0].get("image", "unknown")
        )

        # 检查主机命名空间
        if spec.get("hostNetwork", False):
            risk.risk_score += 7
            risk.risk_factors.append({
                "factor": "已启用 hostNetwork",
                "severity": "CRITICAL",
                "score": 7,
                "description": "Pod 共享主机网络命名空间",
                "remediation": "设置 hostNetwork: false"
            })

        if spec.get("hostPID", False):
            risk.risk_score += 7
            risk.risk_factors.append({
                "factor": "已启用 hostPID",
                "severity": "CRITICAL",
                "score": 7,
                "description": "Pod 共享主机 PID 命名空间",
                "remediation": "设置 hostPID: false"
            })

        # 检查容器
        for container in spec.get("containers", []):
            sc = container.get("securityContext", {})
            if sc.get("privileged", False):
                risk.risk_score += 10
                risk.risk_factors.append({
                    "factor": f"特权容器：{container.get('name')}",
                    "severity": "CRITICAL",
                    "score": 10,
                    "description": "容器在特权模式下运行",
                    "remediation": "设置 privileged: false"
                })

        # 检查卷
        for vol in spec.get("volumes", []):
            if "hostPath" in vol:
                path = vol["hostPath"].get("path", "")
                if any(path.startswith(p) for p in SENSITIVE_MOUNT_PATHS):
                    risk.risk_score += 8
                    risk.risk_factors.append({
                        "factor": f"敏感 hostPath：{path}",
                        "severity": "CRITICAL",
                        "score": 8,
                        "description": f"Pod 挂载了敏感主机路径：{path}",
                        "remediation": "移除 hostPath 卷"
                    })

        risk.risk_score = min(risk.risk_score, 10)
        if risk.risk_factors:
            risks.append(risk)

    return risks


def main():
    print("[*] 容器逃逸风险扫描器")
    print("=" * 70)

    risks = []

    # 扫描 Docker 容器
    containers = get_running_containers()
    if containers:
        print(f"[*] 正在扫描 {len(containers)} 个 Docker 容器...")
        for cid in containers:
            data = inspect_container(cid)
            if data:
                risk = assess_escape_risk(data)
                risks.append(risk)
    else:
        print("[*] 未发现 Docker 容器，正在检查 Kubernetes...")
        k8s_risks = scan_kubernetes_pods()
        risks.extend(k8s_risks)

    if not risks:
        print("[+] 未找到可扫描的容器")
        sys.exit(0)

    # 按风险评分排序
    risks.sort(key=lambda r: r.risk_score, reverse=True)

    # 打印结果
    print(f"\n{'=' * 70}")
    print("容器逃逸风险评估")
    print(f"{'=' * 70}")

    for risk in risks:
        print(f"\n[{risk.risk_level}] {risk.container_name}（评分：{risk.risk_score}/10）")
        print(f"  镜像：{risk.image}")
        for factor in risk.risk_factors:
            print(f"  - [{factor['severity']}] {factor['factor']}")
            print(f"    修复：{factor['remediation']}")

    # 摘要
    critical = sum(1 for r in risks if r.risk_level == "CRITICAL")
    high = sum(1 for r in risks if r.risk_level == "HIGH")
    medium = sum(1 for r in risks if r.risk_level == "MEDIUM")
    low = sum(1 for r in risks if r.risk_level == "LOW")

    print(f"\n{'=' * 70}")
    print(f"摘要：已扫描 {len(risks)} 个容器")
    print(f"  严重：{critical}  高危：{high}  中危：{medium}  低危：{low}")

    # 保存报告
    report = {
        "scan_type": "container_escape_risk",
        "containers_scanned": len(risks),
        "results": [
            {
                "container": r.container_name,
                "image": r.image,
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "factors": r.risk_factors
            }
            for r in risks
        ]
    }

    with open("escape_risk_report.json", "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[*] 报告已保存到 escape_risk_report.json")

    if critical > 0:
        print(f"\n[!] {critical} 个容器存在严重逃逸风险！")
        sys.exit(1)


if __name__ == "__main__":
    main()
