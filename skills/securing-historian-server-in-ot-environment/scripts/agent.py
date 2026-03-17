#!/usr/bin/env python3
"""在OT环境中保护历史数据服务器的代理。

审计过程历史数据服务器（OSIsoft PI、AVEVA、Honeywell PHD）
的网络暴露、认证配置、数据完整性保护和DMZ复制架构。
"""

import json
import socket
import sys
from pathlib import Path
from datetime import datetime


HISTORIAN_PORTS = {
    5450: ("PI Data Archive", "PI SDK/API连接"),
    5457: ("PI AF Server", "PI资产框架"),
    5459: ("PI Notifications", "通知服务"),
    443: ("HTTPS", "Web API / PI Vision"),
    80: ("HTTP", "未加密Web界面"),
    1433: ("MS SQL Server", "直接数据库访问"),
    5432: ("PostgreSQL", "直接数据库访问"),
    3389: ("RDP", "远程桌面"),
    135: ("RPC", "Windows RPC"),
    445: ("SMB", "Windows文件共享"),
    8080: ("HTTP Alt", "备用Web界面"),
    502: ("Modbus", "工业协议"),
}

UNNECESSARY_PORTS = {80, 135, 445, 3389, 8080}


class HistorianSecurityAgent:
    """审计OT历史数据服务器安全配置。"""

    def __init__(self, historian_ip, historian_type="PI",
                 output_dir="./historian_audit"):
        self.ip = historian_ip
        self.hist_type = historian_type
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []

    def check_network_exposure(self):
        """扫描历史数据服务器暴露的网络服务。"""
        exposed = []
        for port, (service, desc) in HISTORIAN_PORTS.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                result = sock.connect_ex((self.ip, port))
                sock.close()
                if result == 0:
                    exposed.append({
                        "port": port, "service": service, "description": desc,
                        "unnecessary": port in UNNECESSARY_PORTS,
                    })
            except (socket.error, OSError):
                pass

        for svc in exposed:
            if svc["unnecessary"]:
                self.findings.append({
                    "severity": "high",
                    "category": "网络暴露",
                    "title": f"不必要的服务: {svc['service']}（端口 {svc['port']}）",
                    "remediation": f"禁用 {svc['service']} 或通过防火墙限制访问",
                })
        if any(s["port"] == 80 for s in exposed):
            self.findings.append({
                "severity": "high",
                "category": "加密",
                "title": "HTTP（未加密）Web界面已暴露",
                "remediation": "将HTTP重定向到HTTPS并禁用端口80",
            })
        return exposed

    def check_authentication(self):
        """评估历史数据服务器认证配置风险。"""
        checks = [
            {
                "check": "PI Trust认证",
                "severity": "critical",
                "risk": "基于IP的认证，无需凭据",
                "remediation": "迁移到Windows集成安全",
            },
            {
                "check": "默认piadmin账户",
                "severity": "critical",
                "risk": "默认管理员可能使用弱密码",
                "remediation": "禁用piadmin，使用命名Windows账户",
            },
            {
                "check": "匿名SDK访问",
                "severity": "high",
                "risk": "未认证的PI SDK连接",
                "remediation": "要求所有连接进行认证",
            },
            {
                "check": "共享服务账户",
                "severity": "medium",
                "risk": "对历史数据服务器数据的不可归因访问",
                "remediation": "使用带PI映射的个人命名账户",
            },
        ]
        for c in checks:
            self.findings.append({
                "severity": c["severity"],
                "category": "认证",
                "title": f"审查: {c['check']}",
                "detail": c["risk"],
                "remediation": c["remediation"],
            })
        return checks

    def check_data_integrity(self):
        """评估数据完整性保护。"""
        checks = [
            {
                "check": "数据修改审计跟踪",
                "severity": "high",
                "detail": "历史数据编辑必须记录修改前后的值",
                "remediation": "为所有修改启用PI审计跟踪",
            },
            {
                "check": "备份完整性验证",
                "severity": "medium",
                "detail": "应定期测试备份以验证可恢复性",
                "remediation": "每季度实施自动备份验证",
            },
            {
                "check": "标签安全执行",
                "severity": "high",
                "detail": "每标签访问控制必须限制写入访问",
                "remediation": "为关键过程点配置标签级安全",
            },
        ]
        for c in checks:
            self.findings.append({
                "severity": c["severity"],
                "category": "数据完整性",
                "title": c["check"],
                "detail": c["detail"],
                "remediation": c["remediation"],
            })
        return checks

    def check_dmz_architecture(self):
        """评估历史数据服务器DMZ复制架构。"""
        checks = [
            {
                "check": "数据二极管或单向网关",
                "severity": "high",
                "detail": "OT到IT的复制应使用硬件强制的单向流",
                "remediation": "在OT和DMZ之间部署Waterfall或等效的数据二极管",
            },
            {
                "check": "企业对OT历史数据服务器的直接访问",
                "severity": "critical",
                "detail": "企业用户绝不能直接连接到OT历史数据服务器",
                "remediation": "所有访问通过DMZ历史数据服务器副本路由",
            },
        ]
        for c in checks:
            self.findings.append({
                "severity": c["severity"],
                "category": "DMZ架构",
                "title": c["check"],
                "detail": c["detail"],
                "remediation": c["remediation"],
            })
        return checks

    def generate_report(self):
        exposed = self.check_network_exposure()
        auth = self.check_authentication()
        integrity = self.check_data_integrity()
        dmz = self.check_dmz_architecture()

        severity_counts = {}
        for f in self.findings:
            sev = f["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "historian_ip": self.ip,
            "historian_type": self.hist_type,
            "exposed_services": exposed,
            "severity_summary": severity_counts,
            "total_findings": len(self.findings),
            "findings": self.findings,
        }
        out = self.output_dir / "historian_audit_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    if len(sys.argv) < 2:
        print("用法: agent.py <historian_ip> [--type PI|AVEVA|PHD]")
        sys.exit(1)
    ip = sys.argv[1]
    hist_type = "PI"
    if "--type" in sys.argv:
        hist_type = sys.argv[sys.argv.index("--type") + 1]
    agent = HistorianSecurityAgent(ip, hist_type)
    agent.generate_report()


if __name__ == "__main__":
    main()
