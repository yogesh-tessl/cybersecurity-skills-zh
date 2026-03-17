#!/usr/bin/env python3
"""S7comm协议安全分析代理——使用pyshark从PCAP文件分析西门子S7协议
流量，检测未授权PLC访问、密码暴力破解和危险写操作。"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

try:
    import pyshark
except ImportError:
    print("请安装pyshark: pip install pyshark", file=sys.stderr)
    sys.exit(1)


S7_PORT = 102
S7_FUNCTION_CODES = {
    "0x04": "read_var",
    "0x05": "write_var",
    "0x00": "cpu_services",
    "0x28": "setup_communication",
    "0x29": "run",
    "0x1a": "stop",
    "0xf0": "userdata",
}

DANGEROUS_FUNCTIONS = {"write_var", "run", "stop"}


def load_pcap(pcap_path: str, display_filter: str = "s7comm") -> list:
    """从PCAP文件加载S7comm数据包。"""
    cap = pyshark.FileCapture(pcap_path, display_filter=display_filter)
    packets = []
    for pkt in cap:
        try:
            s7_layer = pkt.s7comm
            packets.append({
                "timestamp": str(pkt.sniff_time),
                "src_ip": str(pkt.ip.src),
                "dst_ip": str(pkt.ip.dst),
                "src_port": str(pkt.tcp.srcport),
                "dst_port": str(pkt.tcp.dstport),
                "rosctr": getattr(s7_layer, "rosctr", "unknown"),
                "function": getattr(s7_layer, "param_func", "unknown"),
                "error_class": getattr(s7_layer, "error_class", "0"),
                "error_code": getattr(s7_layer, "error_code", "0"),
            })
        except AttributeError:
            continue
    cap.close()
    return packets


def detect_unauthorized_access(packets: list) -> list[dict]:
    """检测对PLC的潜在未授权访问。"""
    findings = []
    plc_connections = defaultdict(set)
    for pkt in packets:
        plc_connections[pkt["dst_ip"]].add(pkt["src_ip"])

    for plc_ip, sources in plc_connections.items():
        if len(sources) > 3:
            findings.append({
                "type": "multiple_sources_to_plc",
                "severity": "high",
                "plc_ip": plc_ip,
                "source_count": len(sources),
                "sources": sorted(sources),
                "detail": f"PLC {plc_ip} 被 {len(sources)} 个唯一源访问",
            })
    return findings


def detect_dangerous_operations(packets: list) -> list[dict]:
    """标记PLC上的写入、运行和停止操作。"""
    findings = []
    for pkt in packets:
        func_code = pkt.get("function", "unknown")
        func_name = S7_FUNCTION_CODES.get(func_code, func_code)
        if func_name in DANGEROUS_FUNCTIONS:
            findings.append({
                "type": f"dangerous_operation_{func_name}",
                "severity": "critical" if func_name in ("stop", "run") else "high",
                "src_ip": pkt["src_ip"],
                "dst_ip": pkt["dst_ip"],
                "timestamp": pkt["timestamp"],
                "function": func_name,
                "detail": f"来自 {pkt['src_ip']} 向PLC {pkt['dst_ip']} 的 {func_name} 操作",
            })
    return findings


def detect_brute_force(packets: list, threshold: int = 10) -> list[dict]:
    """通过重复的setup_communication错误检测认证暴力破解。"""
    findings = []
    error_counts = Counter()
    for pkt in packets:
        if pkt.get("error_class", "0") != "0" or pkt.get("error_code", "0") != "0":
            key = (pkt["src_ip"], pkt["dst_ip"])
            error_counts[key] += 1

    for (src, dst), count in error_counts.items():
        if count >= threshold:
            findings.append({
                "type": "potential_brute_force",
                "severity": "critical",
                "src_ip": src,
                "dst_ip": dst,
                "error_count": count,
                "detail": f"PLC {dst} 向 {src} 返回 {count} 个错误响应 — 可能是暴力破解",
            })
    return findings


def analyze_traffic_patterns(packets: list) -> dict:
    """计算流量统计数据。"""
    func_counts = Counter()
    src_counts = Counter()
    dst_counts = Counter()
    for pkt in packets:
        func_code = pkt.get("function", "unknown")
        func_name = S7_FUNCTION_CODES.get(func_code, func_code)
        func_counts[func_name] += 1
        src_counts[pkt["src_ip"]] += 1
        dst_counts[pkt["dst_ip"]] += 1

    return {
        "total_packets": len(packets),
        "function_distribution": dict(func_counts.most_common(20)),
        "top_sources": dict(src_counts.most_common(10)),
        "top_destinations": dict(dst_counts.most_common(10)),
    }


def generate_report(pcap_path: str, brute_threshold: int) -> dict:
    """运行所有分析并生成合并的JSON报告。"""
    packets = load_pcap(pcap_path)
    findings = []
    findings.extend(detect_unauthorized_access(packets))
    findings.extend(detect_dangerous_operations(packets))
    findings.extend(detect_brute_force(packets, brute_threshold))
    traffic = analyze_traffic_patterns(packets)

    severity_counts = Counter(f["severity"] for f in findings)
    return {
        "report": "s7comm_protocol_security_analysis",
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "pcap_file": pcap_path,
        "total_s7_packets": len(packets),
        "total_findings": len(findings),
        "severity_summary": dict(severity_counts),
        "traffic_patterns": traffic,
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description="S7comm协议安全分析代理")
    parser.add_argument("--pcap", required=True, help="S7comm流量PCAP文件路径")
    parser.add_argument("--brute-threshold", type=int, default=10, help="暴力破解的错误计数阈值（默认: 10）")
    parser.add_argument("--output", help="输出JSON文件路径")
    args = parser.parse_args()

    report = generate_report(args.pcap, args.brute_threshold)
    output = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"报告已写入 {args.output}")
    else:
        print(output)


if __name__ == "__main__":
    main()
