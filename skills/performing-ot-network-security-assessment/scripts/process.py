#!/usr/bin/env python3
"""OT 网络安全评估 - 自动化发现与分析。

本脚本从 pcap 捕获中执行被动式 OT 网络发现，
按 Purdue 模型层级对资产进行分类，映射工业协议使用情况，
并识别安全发现项。

用法:
    python process.py --pcap <capture.pcap> [--firewall-rules <rules.csv>]
    python process.py --live-capture --interface <iface> --duration <seconds>
"""

import argparse
import csv
import json
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from ipaddress import ip_address, ip_network
from typing import Optional

try:
    from scapy.all import rdpcap, sniff, IP, TCP, UDP, Ether, ARP
except ImportError:
    print("[ERROR] 需要 scapy: pip install scapy")
    sys.exit(1)


# ── 工业协议定义 ──────────────────────────────────────────

OT_PROTOCOLS = {
    502:   {"name": "Modbus/TCP", "vendor": "Open", "risk": "high", "auth": False},
    102:   {"name": "S7comm", "vendor": "Siemens", "risk": "high", "auth": False},
    44818: {"name": "EtherNet/IP", "vendor": "ODVA/Rockwell", "risk": "high", "auth": False},
    2222:  {"name": "EtherNet/IP Implicit", "vendor": "ODVA", "risk": "medium", "auth": False},
    4840:  {"name": "OPC UA", "vendor": "OPC Foundation", "risk": "low", "auth": True},
    20000: {"name": "DNP3", "vendor": "IEEE", "risk": "high", "auth": False},
    47808: {"name": "BACnet/IP", "vendor": "ASHRAE", "risk": "high", "auth": False},
    1911:  {"name": "Niagara Fox", "vendor": "Tridium", "risk": "high", "auth": False},
    2404:  {"name": "IEC 60870-5-104", "vendor": "IEC", "risk": "high", "auth": False},
    18245: {"name": "GE SRTP", "vendor": "GE", "risk": "high", "auth": False},
    5094:  {"name": "HART-IP", "vendor": "FieldComm", "risk": "medium", "auth": False},
    789:   {"name": "Crimson v3", "vendor": "Red Lion", "risk": "high", "auth": False},
    1089:  {"name": "FF HSE", "vendor": "Fieldbus Foundation", "risk": "medium", "auth": False},
    9600:  {"name": "OMRON FINS", "vendor": "OMRON", "risk": "high", "auth": False},
    5007:  {"name": "Mitsubishi MELSEC", "vendor": "Mitsubishi", "risk": "high", "auth": False},
}

# Modbus 功能码（具有写能力）
MODBUS_WRITE_FUNCS = {5, 6, 15, 16, 22, 23}
MODBUS_DIAGNOSTIC_FUNCS = {8, 17, 43}


# ── Purdue 层级分类 ──────────────────────────────────────

@dataclass
class PurdueConfig:
    """Purdue 模型层级子网映射配置。"""
    level_0_1: list = field(default_factory=lambda: ["10.10.0.0/16", "192.168.10.0/24"])
    level_2: list = field(default_factory=lambda: ["10.20.0.0/16", "192.168.20.0/24"])
    level_3: list = field(default_factory=lambda: ["10.30.0.0/16", "192.168.30.0/24"])
    level_3_5: list = field(default_factory=lambda: ["172.16.0.0/16"])
    level_4: list = field(default_factory=lambda: ["10.0.0.0/8"])


def classify_purdue_level(ip_str, config=None):
    """根据子网映射将 IP 归类到 Purdue 层级。"""
    if config is None:
        config = PurdueConfig()

    try:
        addr = ip_address(ip_str)
    except ValueError:
        return "Unknown"

    level_map = [
        ("Level 0-1", config.level_0_1),
        ("Level 2", config.level_2),
        ("Level 3", config.level_3),
        ("Level 3.5", config.level_3_5),
        ("Level 4", config.level_4),
    ]

    for level_name, subnets in level_map:
        for subnet in subnets:
            if addr in ip_network(subnet, strict=False):
                return level_name
    return "Unknown"


# ── 资产与发现项模型 ──────────────────────────────────────

@dataclass
class OTAsset:
    ip: str
    mac: str = ""
    purdue_level: str = ""
    protocols: list = field(default_factory=list)
    roles: list = field(default_factory=list)
    vendor_hint: str = ""
    first_seen: str = ""
    last_seen: str = ""
    ports_open: list = field(default_factory=list)


@dataclass
class Finding:
    finding_id: str
    severity: str  # critical, high, medium, low
    title: str
    description: str
    affected_assets: list = field(default_factory=list)
    iec_62443_ref: str = ""
    nist_800_82_ref: str = ""
    remediation: str = ""


# ── 被动发现引擎 ──────────────────────────────────────────

class OTNetworkDiscovery:
    """被动式 OT 网络发现与分析引擎。"""

    def __init__(self, purdue_config=None):
        self.config = purdue_config or PurdueConfig()
        self.assets = {}
        self.connections = defaultdict(lambda: {
            "count": 0, "protocols": set(), "ports": set(),
            "first_seen": None, "last_seen": None
        })
        self.protocol_stats = defaultdict(int)
        self.findings = []
        self.modbus_writes = []
        self.cross_zone_flows = []

    def process_packet(self, pkt):
        """处理单个数据包以进行 OT 资产和协议发现。"""
        if not pkt.haslayer(IP):
            return

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        timestamp = str(datetime.fromtimestamp(float(pkt.time)))

        # 发现或更新资产
        for ip_addr in (src_ip, dst_ip):
            if ip_addr not in self.assets:
                mac = ""
                if pkt.haslayer(Ether):
                    mac = pkt[Ether].src if ip_addr == src_ip else pkt[Ether].dst
                self.assets[ip_addr] = OTAsset(
                    ip=ip_addr,
                    mac=mac,
                    purdue_level=classify_purdue_level(ip_addr, self.config),
                    first_seen=timestamp,
                    last_seen=timestamp,
                )
            self.assets[ip_addr].last_seen = timestamp

        # 提取端口信息
        dst_port = src_port = None
        if pkt.haslayer(TCP):
            dst_port = pkt[TCP].dport
            src_port = pkt[TCP].sport
        elif pkt.haslayer(UDP):
            dst_port = pkt[UDP].dport
            src_port = pkt[UDP].sport

        # 识别 OT 协议
        if dst_port in OT_PROTOCOLS:
            proto_info = OT_PROTOCOLS[dst_port]
            proto_name = proto_info["name"]
            self.protocol_stats[proto_name] += 1

            asset_src = self.assets[src_ip]
            asset_dst = self.assets[dst_ip]

            if proto_name not in asset_src.protocols:
                asset_src.protocols.append(proto_name)
            if proto_name not in asset_dst.protocols:
                asset_dst.protocols.append(proto_name)

            if "master/client" not in asset_src.roles:
                asset_src.roles.append("master/client")
            if "slave/server" not in asset_dst.roles:
                asset_dst.roles.append("slave/server")

            if dst_port not in asset_dst.ports_open:
                asset_dst.ports_open.append(dst_port)

            if proto_info["vendor"] != "Open":
                asset_dst.vendor_hint = proto_info["vendor"]

        # 追踪 Modbus 写操作
        if dst_port == 502 and pkt.haslayer(TCP):
            payload = bytes(pkt[TCP].payload)
            if len(payload) > 7:
                func_code = payload[7]
                if func_code in MODBUS_WRITE_FUNCS:
                    self.modbus_writes.append({
                        "timestamp": timestamp,
                        "src": src_ip,
                        "dst": dst_ip,
                        "function_code": func_code,
                    })

        # 追踪连接
        conn_key = f"{src_ip}->{dst_ip}"
        conn = self.connections[conn_key]
        conn["count"] += 1
        if conn["first_seen"] is None:
            conn["first_seen"] = timestamp
        conn["last_seen"] = timestamp
        if dst_port:
            conn["ports"].add(dst_port)
            if dst_port in OT_PROTOCOLS:
                conn["protocols"].add(OT_PROTOCOLS[dst_port]["name"])

        # 检测跨区域通信
        src_level = self.assets[src_ip].purdue_level
        dst_level = self.assets[dst_ip].purdue_level
        if src_level != dst_level and "Unknown" not in (src_level, dst_level):
            self.cross_zone_flows.append({
                "src": src_ip, "src_level": src_level,
                "dst": dst_ip, "dst_level": dst_level,
                "port": dst_port,
                "protocol": OT_PROTOCOLS.get(dst_port, {}).get("name", f"port/{dst_port}"),
                "timestamp": timestamp,
            })

    def analyze_pcap(self, pcap_file):
        """分析 pcap 文件以进行 OT 网络发现。"""
        print(f"[*] 正在加载 pcap: {pcap_file}")
        packets = rdpcap(pcap_file)
        print(f"[*] 正在处理 {len(packets)} 个数据包...")
        for pkt in packets:
            self.process_packet(pkt)
        print(f"[*] 发现完成: 共发现 {len(self.assets)} 个资产")

    def live_capture(self, interface, duration):
        """在网络接口上执行实时被动捕获。"""
        print(f"[*] 开始在 {interface} 上进行 {duration} 秒实时捕获...")
        sniff(iface=interface, timeout=duration, prn=self.process_packet, store=0)
        print(f"[*] 捕获完成: 共发现 {len(self.assets)} 个资产")

    def generate_findings(self):
        """分析已发现数据并生成安全发现项。"""
        finding_counter = 1

        # 发现项：企业层直接与现场设备通信
        for flow in self.cross_zone_flows:
            if "Level 4" in flow["src_level"] and "Level 0-1" in flow["dst_level"]:
                self.findings.append(Finding(
                    finding_id=f"OT-{finding_counter:03d}",
                    severity="critical",
                    title="企业层直接与现场设备通信",
                    description=(
                        f"观察到从 {flow['src']} ({flow['src_level']}) "
                        f"到 {flow['dst']} ({flow['dst_level']}) 经由 {flow['protocol']} 的流量。"
                        "此路径绕过了所有中间安全区域。"
                    ),
                    affected_assets=[flow["src"], flow["dst"]],
                    iec_62443_ref="IEC 62443-3-3 SR 5.1 - 网络分段",
                    nist_800_82_ref="NIST SP 800-82r3 第 5.3 节 - 网络架构",
                    remediation="阻止 L4 到 L0/1 的直接流量。通过 DMZ 和 OT 防火墙进行路由。",
                ))
                finding_counter += 1

        # 发现项：企业层绕过 DMZ 直达控制层
        for flow in self.cross_zone_flows:
            if "Level 4" in flow["src_level"] and "Level 2" in flow["dst_level"]:
                self.findings.append(Finding(
                    finding_id=f"OT-{finding_counter:03d}",
                    severity="critical",
                    title="企业层绕过 DMZ 直达控制层",
                    description=(
                        f"来自 {flow['src']} ({flow['src_level']}) 的流量"
                        f"在未经过 DMZ 的情况下到达 {flow['dst']} ({flow['dst_level']})。"
                    ),
                    affected_assets=[flow["src"], flow["dst"]],
                    iec_62443_ref="IEC 62443-3-3 SR 5.2 - 区域边界保护",
                    nist_800_82_ref="NIST SP 800-82r3 第 5.4 节 - DMZ 架构",
                    remediation="在企业区域和控制区域之间部署具有双向防火墙的 DMZ。",
                ))
                finding_counter += 1

        # 发现项：未经认证的 Modbus 写操作
        if self.modbus_writes:
            unique_targets = set(w["dst"] for w in self.modbus_writes)
            self.findings.append(Finding(
                finding_id=f"OT-{finding_counter:03d}",
                severity="critical",
                title="检测到未经认证的 Modbus/TCP 写命令",
                description=(
                    f"观察到 {len(self.modbus_writes)} 次 Modbus 写操作，"
                    f"目标涉及 {len(unique_targets)} 台设备。Modbus/TCP 无原生认证机制；"
                    "任何网络可达设备均可修改寄存器。"
                ),
                affected_assets=list(unique_targets),
                iec_62443_ref="IEC 62443-3-3 SR 1.1 - 用户身份识别与认证",
                nist_800_82_ref="NIST SP 800-82r3 第 6.2 节 - 访问控制",
                remediation=(
                    "部署具备 Modbus 感知能力的防火墙（如 Tofino、Claroty Edge），"
                    "限制可执行写操作的源地址。对 Modbus 功能码实施白名单机制。"
                ),
            ))
            finding_counter += 1

        # 发现项：未经认证的工业协议
        for port, info in OT_PROTOCOLS.items():
            if not info["auth"] and info["name"] in self.protocol_stats:
                exposed_assets = [
                    ip for ip, asset in self.assets.items()
                    if port in asset.ports_open
                ]
                if exposed_assets:
                    self.findings.append(Finding(
                        finding_id=f"OT-{finding_counter:03d}",
                        severity="high",
                        title=f"使用了未经认证的 {info['name']} 协议",
                        description=(
                            f"{len(exposed_assets)} 台设备暴露了 {info['name']} (端口 {port})，"
                            f"该协议缺少原生认证。厂商: {info['vendor']}。"
                        ),
                        affected_assets=exposed_assets,
                        iec_62443_ref="IEC 62443-3-3 SR 1.2 - 软件进程标识",
                        nist_800_82_ref="NIST SP 800-82r3 第 6.2.1 节 - 协议安全",
                        remediation=f"为 {info['name']} 流量部署具备协议感知能力的防火墙进行流量检测。",
                    ))
                    finding_counter += 1

        return self.findings

    def export_report(self, output_file):
        """将完整评估结果导出为 JSON。"""
        report = {
            "assessment_date": datetime.now().isoformat(),
            "summary": {
                "total_assets": len(self.assets),
                "total_connections": len(self.connections),
                "protocols_detected": dict(self.protocol_stats),
                "cross_zone_flows": len(self.cross_zone_flows),
                "modbus_write_operations": len(self.modbus_writes),
                "findings_critical": sum(1 for f in self.findings if f.severity == "critical"),
                "findings_high": sum(1 for f in self.findings if f.severity == "high"),
                "findings_medium": sum(1 for f in self.findings if f.severity == "medium"),
                "findings_low": sum(1 for f in self.findings if f.severity == "low"),
            },
            "assets": {ip: asdict(asset) for ip, asset in self.assets.items()},
            "findings": [asdict(f) for f in self.findings],
            "cross_zone_flows": self.cross_zone_flows[:100],
        }

        with open(output_file, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"[*] 报告已保存至: {output_file}")

    def print_summary(self):
        """将评估摘要打印到控制台。"""
        print("\n" + "=" * 70)
        print("OT 网络安全评估 - 摘要")
        print("=" * 70)

        print(f"\n已发现资产: {len(self.assets)}")
        level_counts = defaultdict(int)
        for asset in self.assets.values():
            level_counts[asset.purdue_level] += 1
        for level in sorted(level_counts.keys()):
            print(f"  {level}: {level_counts[level]} 台设备")

        print(f"\n协议分布:")
        for proto, count in sorted(self.protocol_stats.items(), key=lambda x: -x[1]):
            print(f"  {proto}: {count} 个数据包")

        print(f"\n跨区域流量: {len(self.cross_zone_flows)}")
        print(f"Modbus 写操作: {len(self.modbus_writes)}")

        print(f"\n发现项:")
        severity_counts = defaultdict(int)
        for f in self.findings:
            severity_counts[f.severity] += 1
        for sev in ["critical", "high", "medium", "low"]:
            if severity_counts[sev]:
                print(f"  {sev.upper()}: {severity_counts[sev]}")

        if self.findings:
            print(f"\n主要发现项:")
            for f in self.findings[:10]:
                print(f"  [{f.finding_id}] [{f.severity.upper()}] {f.title}")


def main():
    parser = argparse.ArgumentParser(description="OT 网络安全评估工具")
    parser.add_argument("--pcap", help="用于分析的 pcap 文件路径")
    parser.add_argument("--live-capture", action="store_true", help="执行实时捕获")
    parser.add_argument("--interface", help="实时捕获的网络接口")
    parser.add_argument("--duration", type=int, default=300, help="捕获持续时间（秒）")
    parser.add_argument("--output", default="ot_assessment_report.json", help="输出报告文件")
    args = parser.parse_args()

    discovery = OTNetworkDiscovery()

    if args.pcap:
        discovery.analyze_pcap(args.pcap)
    elif args.live_capture and args.interface:
        discovery.live_capture(args.interface, args.duration)
    else:
        parser.print_help()
        sys.exit(1)

    discovery.generate_findings()
    discovery.print_summary()
    discovery.export_report(args.output)


if __name__ == "__main__":
    main()
