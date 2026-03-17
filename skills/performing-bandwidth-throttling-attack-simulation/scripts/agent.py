#!/usr/bin/env python3
"""
带宽限速攻击模拟代理 — 仅限授权测试使用
使用 Scapy 和 tc（流量控制）模拟带宽降级攻击，
测试 QoS 控制和网络监控检测能力。

警告：仅在隔离测试网络上，持有明确书面授权时使用。
"""

import json
import subprocess
import sys
import time
from datetime import datetime, timezone

from scapy.all import IP, TCP, UDP, Raw, send, RandShort


def run_cmd(cmd: list[str]) -> dict:
    """执行 shell 命令并返回输出。"""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return {"success": result.returncode == 0, "stdout": result.stdout, "stderr": result.stderr}
    except Exception as e:
        return {"success": False, "stdout": "", "stderr": str(e)}


def setup_tc_throttle(interface: str, rate: str = "100kbit", latency: str = "200ms") -> dict:
    """配置 tc（流量控制）以对网络接口进行带宽限速。"""
    clear = run_cmd(["tc", "qdisc", "del", "dev", interface, "root"])
    result = run_cmd([
        "tc", "qdisc", "add", "dev", interface, "root", "netem",
        "rate", rate, "delay", latency, "loss", "5%",
    ])
    return {
        "interface": interface,
        "rate_limit": rate,
        "added_latency": latency,
        "packet_loss": "5%",
        "applied": result["success"],
        "error": result["stderr"] if not result["success"] else "",
    }


def remove_tc_throttle(interface: str) -> dict:
    """移除接口上的 tc 限速规则。"""
    result = run_cmd(["tc", "qdisc", "del", "dev", interface, "root"])
    return {"removed": result["success"], "error": result["stderr"] if not result["success"] else ""}


def generate_bandwidth_flood(target_ip: str, target_port: int, packet_count: int = 100,
                              packet_size: int = 1400) -> dict:
    """使用 Scapy 生成受控的带宽消耗流量。"""
    payload = Raw(load=b"X" * packet_size)
    packets_sent = 0
    start = datetime.now(timezone.utc)

    for _ in range(packet_count):
        pkt = IP(dst=target_ip) / UDP(sport=RandShort(), dport=target_port) / payload
        send(pkt, verbose=False)
        packets_sent += 1

    end = datetime.now(timezone.utc)
    duration = (end - start).total_seconds()
    total_bytes = packets_sent * (packet_size + 42)

    return {
        "target": f"{target_ip}:{target_port}",
        "packets_sent": packets_sent,
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 2),
        "duration_seconds": round(duration, 2),
        "rate_mbps": round((total_bytes * 8) / (duration * 1_000_000), 2) if duration > 0 else 0,
    }


def measure_baseline(target_ip: str, port: int = 5201) -> dict:
    """使用 iperf3 客户端测量基线带宽。"""
    result = run_cmd(["iperf3", "-c", target_ip, "-p", str(port), "-t", "5", "-J"])
    if result["success"]:
        data = json.loads(result["stdout"])
        end = data.get("end", {}).get("sum_sent", {})
        return {
            "bandwidth_bps": end.get("bits_per_second", 0),
            "bandwidth_mbps": round(end.get("bits_per_second", 0) / 1_000_000, 2),
            "bytes_transferred": end.get("bytes", 0),
            "duration": end.get("seconds", 0),
        }
    return {"error": result["stderr"], "bandwidth_mbps": 0}


def generate_report(baseline: dict, throttle: dict, flood: dict, post_baseline: dict) -> str:
    """生成带宽限速模拟报告。"""
    lines = [
        "带宽限速攻击模拟报告 — 仅限授权测试使用",
        "=" * 70,
        f"日期：{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "基线测量：",
        f"  带宽：{baseline.get('bandwidth_mbps', 'N/A')} Mbps",
        "",
        "限速配置：",
        f"  接口：{throttle.get('interface', 'N/A')}",
        f"  速率限制：{throttle.get('rate_limit', 'N/A')}",
        f"  附加延迟：{throttle.get('added_latency', 'N/A')}",
        f"  已应用：{throttle.get('applied', False)}",
        "",
        "泛洪结果：",
        f"  目标：{flood.get('target', 'N/A')}",
        f"  发送数据量：{flood.get('total_mb', 0)} MB",
        f"  发送速率：{flood.get('rate_mbps', 0)} Mbps",
        "",
        "攻击后测量：",
        f"  带宽：{post_baseline.get('bandwidth_mbps', 'N/A')} Mbps",
        "",
        "影响评估：",
    ]

    if baseline.get("bandwidth_mbps") and post_baseline.get("bandwidth_mbps"):
        degradation = baseline["bandwidth_mbps"] - post_baseline["bandwidth_mbps"]
        pct = round(degradation / baseline["bandwidth_mbps"] * 100, 1) if baseline["bandwidth_mbps"] > 0 else 0
        lines.append(f"  带宽降级：{degradation:.2f} Mbps（降低 {pct}%）")

    return "\n".join(lines)


if __name__ == "__main__":
    print("[!] 带宽限速模拟 — 仅限授权测试使用\n")

    if len(sys.argv) < 3:
        print(f"用法：{sys.argv[0]} <target_ip> <interface> [packet_count]")
        sys.exit(1)

    target_ip = sys.argv[1]
    interface = sys.argv[2]
    pkt_count = int(sys.argv[3]) if len(sys.argv) > 3 else 100

    print("[*] 正在测量基线带宽...")
    baseline = measure_baseline(target_ip)

    print("[*] 正在应用限速规则...")
    throttle = setup_tc_throttle(interface)

    print(f"[*] 正在发送 {pkt_count} 个泛洪数据包...")
    flood = generate_bandwidth_flood(target_ip, 9999, packet_count=pkt_count)

    print("[*] 正在测量攻击后带宽...")
    post_baseline = measure_baseline(target_ip)

    print("[*] 正在移除限速规则...")
    remove_tc_throttle(interface)

    report = generate_report(baseline, throttle, flood, post_baseline)
    print(report)
