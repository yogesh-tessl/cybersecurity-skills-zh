#!/usr/bin/env python3
"""SCADA系统攻击检测代理。"""

import json
import sys
import argparse
import socket
import struct
from datetime import datetime

try:
    from pymodbus.client import ModbusTcpClient
except ImportError:
    ModbusTcpClient = None

try:
    import requests
except ImportError:
    print("安装依赖: pip install requests")
    sys.exit(1)


SCADA_PORTS = {
    502: ("Modbus TCP", "CRITICAL"),
    102: ("Siemens S7comm", "CRITICAL"),
    44818: ("EtherNet/IP CIP", "CRITICAL"),
    20000: ("DNP3", "CRITICAL"),
    4840: ("OPC-UA", "HIGH"),
    47808: ("BACnet", "HIGH"),
    2222: ("EtherNet/IP implicit", "HIGH"),
    1089: ("Foundation Fieldbus HSE", "MEDIUM"),
    34962: ("PROFINET RT", "HIGH"),
}


def scan_scada_services(host):
    """扫描暴露的SCADA协议端口。"""
    results = []
    for port, (proto, severity) in SCADA_PORTS.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            if sock.connect_ex((host, port)) == 0:
                results.append({
                    "host": host, "port": port, "protocol": proto,
                    "accessible": True, "severity": severity,
                    "finding": f"{proto}服务暴露在端口 {port}",
                })
            sock.close()
        except socket.error:
            pass
    return results


def detect_modbus_anomalies(host, port=502, unit_id=1):
    """检测表明攻击的Modbus协议异常。"""
    if ModbusTcpClient is None:
        return {"error": "Install pymodbus: pip install pymodbus"}

    client = ModbusTcpClient(host, port=port, timeout=10)
    findings = []
    try:
        if not client.connect():
            return {"error": "连接失败"}

        rr = client.read_holding_registers(0, count=10, slave=unit_id)
        if not rr.isError():
            findings.append({
                "check": "读取保持寄存器",
                "status": "可访问",
                "severity": "HIGH" if unit_id == 0 else "MEDIUM",
                "detail": f"寄存器0-9可读: {rr.registers}",
            })

        for test_unit in [0, 255]:
            rr = client.read_holding_registers(0, count=1, slave=test_unit)
            if not rr.isError():
                findings.append({
                    "check": f"广播单元ID {test_unit}",
                    "status": "可访问",
                    "severity": "CRITICAL",
                    "detail": f"单元ID {test_unit} 响应 — 广播地址可访问",
                })

        rr = client.read_coils(0, count=100, slave=unit_id)
        if not rr.isError():
            findings.append({
                "check": "批量线圈读取",
                "status": "可访问",
                "severity": "MEDIUM",
                "detail": f"从地址0可读取100个线圈",
            })

    except Exception as e:
        findings.append({"check": "error", "detail": str(e)})
    finally:
        client.close()

    return {"host": host, "findings": findings}


def detect_s7comm_access(host, port=102):
    """测试西门子S7comm可访问性（基本连接测试）。"""
    result = {"host": host, "port": port, "protocol": "S7comm"}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((host, port))
        cotp_cr = bytes([
            0x03, 0x00, 0x00, 0x16,
            0x11, 0xe0, 0x00, 0x00,
            0x00, 0x01, 0x00, 0xc0,
            0x01, 0x0a, 0xc1, 0x02,
            0x01, 0x00, 0xc2, 0x02,
            0x01, 0x02,
        ])
        sock.send(cotp_cr)
        resp = sock.recv(1024)
        sock.close()
        if len(resp) > 0:
            result["accessible"] = True
            result["finding"] = "S7comm COTP连接已接受 — PLC可访问"
            result["severity"] = "CRITICAL"
        else:
            result["accessible"] = False
    except Exception as e:
        result["accessible"] = False
        result["error"] = str(e)
    return result


def query_scada_siem(siem_url, api_key, hours=24):
    """查询SIEM以获取SCADA相关安全事件。"""
    headers = {"Authorization": f"Bearer {api_key}"}
    try:
        resp = requests.get(f"{siem_url}/api/v1/events", headers=headers,
                            params={"category": "scada", "hours": hours}, timeout=15)
        resp.raise_for_status()
        events = resp.json().get("events", [])
        findings = []
        for evt in events:
            if evt.get("severity", 0) >= 7:
                findings.append({
                    "event_id": evt.get("id", ""),
                    "source": evt.get("source_ip", ""),
                    "target": evt.get("dest_ip", ""),
                    "description": evt.get("description", ""),
                    "severity": "CRITICAL" if evt["severity"] >= 9 else "HIGH",
                })
        return findings
    except Exception as e:
        return [{"error": str(e)}]


def run_audit(args):
    """执行SCADA攻击检测审计。"""
    print(f"\n{'='*60}")
    print(f"  SCADA系统攻击检测")
    print(f"  生成时间: {datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    report = {}

    if args.host:
        services = scan_scada_services(args.host)
        report["scada_services"] = services
        print(f"--- SCADA服务扫描 ({args.host}) ---")
        if services:
            for s in services:
                print(f"  [{s['severity']}] {s['protocol']} 在端口 {s['port']}")
        else:
            print("  未检测到SCADA端口（分段良好）")

    if args.modbus_host:
        modbus = detect_modbus_anomalies(args.modbus_host, args.modbus_port or 502)
        report["modbus_audit"] = modbus
        print(f"\n--- MODBUS异常检测 ---")
        for f in modbus.get("findings", []):
            print(f"  [{f.get('severity','')}] {f['check']}: {f.get('detail','')[:80]}")

    if args.s7_host:
        s7 = detect_s7comm_access(args.s7_host)
        report["s7comm_check"] = s7
        print(f"\n--- S7COMM访问检查 ---")
        print(f"  可访问: {s7.get('accessible', False)}")
        if s7.get("finding"):
            print(f"  [{s7['severity']}] {s7['finding']}")

    return report


def main():
    parser = argparse.ArgumentParser(description="SCADA攻击检测代理")
    parser.add_argument("--host", help="要扫描服务的SCADA主机")
    parser.add_argument("--modbus-host", help="要审计的Modbus设备")
    parser.add_argument("--modbus-port", type=int, default=502)
    parser.add_argument("--s7-host", help="要检查的西门子S7 PLC")
    parser.add_argument("--siem-url", help="SCADA事件的SIEM API URL")
    parser.add_argument("--siem-key", help="SIEM API密钥")
    parser.add_argument("--output", help="将报告保存为JSON文件")
    args = parser.parse_args()

    report = run_audit(args)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
