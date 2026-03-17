#!/usr/bin/env python3
"""数据包注入测试 Agent。

使用 Scapy 在授权安全评估中构造并发送测试数据包，
验证 IDS 规则、防火墙配置和反欺骗控制。
"""

from scapy.all import (
    IP, TCP, UDP, ICMP, DNS, DNSQR, Raw,
    sr1, send, fragment, conf,
)
import json
import sys
from datetime import datetime


class PacketInjectionAgent:
    """使用 Scapy 执行授权数据包注入测试。"""

    def __init__(self, target_ip, interface=None):
        self.target_ip = target_ip
        if interface:
            conf.iface = interface
        self.results = []

    def _record_result(self, test_name, technique, sent, response_info):
        """记录测试结果。"""
        result = {
            "test": test_name,
            "technique": technique,
            "target": self.target_ip,
            "timestamp": datetime.utcnow().isoformat(),
            "response": response_info,
        }
        self.results.append(result)
        return result

    def test_tcp_syn(self, port=80):
        """发送 TCP SYN 数据包测试端口状态。"""
        pkt = IP(dst=self.target_ip) / TCP(dport=port, flags="S", seq=1000)
        resp = sr1(pkt, timeout=3, verbose=0)
        if resp and resp.haslayer(TCP):
            flags = resp[TCP].flags
            state = "open" if flags == "SA" else "closed" if flags == "RA" else str(flags)
            return self._record_result("TCP SYN", "port_scan", True, {"port": port, "state": state})
        return self._record_result("TCP SYN", "port_scan", True, {"port": port, "state": "filtered"})

    def test_xmas_scan(self, port=80):
        """发送 XMAS 数据包（FIN+PSH+URG 标志）测试 IDS 检测。"""
        pkt = IP(dst=self.target_ip) / TCP(dport=port, flags="FPU")
        send(pkt, verbose=0)
        return self._record_result("XMAS 扫描", "T1046", True,
                                   {"flags": "FPU", "expected_ids": "XMAS 扫描检测"})

    def test_null_scan(self, port=80):
        """发送 NULL 数据包（无标志位）测试 IDS 检测。"""
        pkt = IP(dst=self.target_ip) / TCP(dport=port, flags="")
        send(pkt, verbose=0)
        return self._record_result("NULL 扫描", "T1046", True,
                                   {"flags": "none", "expected_ids": "NULL 扫描检测"})

    def test_invalid_flags(self, port=80):
        """发送带无效 TCP 标志位组合的数据包。"""
        results = []
        flag_combos = [("SYN+FIN", "SF"), ("SYN+RST", "SR"), ("ALL", "FSRPAUEC")]
        for name, flags in flag_combos:
            pkt = IP(dst=self.target_ip) / TCP(dport=port, flags=flags)
            send(pkt, verbose=0)
            results.append(self._record_result(
                f"无效标志位：{name}", "protocol_anomaly", True,
                {"flags": flags, "expected_ids": f"无效 TCP 标志位：{name}"}
            ))
        return results

    def test_spoofed_source(self, spoofed_ip="192.0.2.100", port=80):
        """发送伪造源 IP 数据包测试反欺骗控制。"""
        pkt = IP(src=spoofed_ip, dst=self.target_ip) / TCP(dport=port, flags="S")
        send(pkt, verbose=0)
        return self._record_result("IP 欺骗", "anti_spoofing", True,
                                   {"spoofed_src": spoofed_ip, "expected": "被 BCP38/uRPF 拦截"})

    def test_land_attack(self, port=80):
        """发送 Land 攻击数据包（src==dst）测试防护。"""
        pkt = IP(src=self.target_ip, dst=self.target_ip) / TCP(sport=port, dport=port, flags="S")
        send(pkt, verbose=0)
        return self._record_result("Land 攻击", "land_attack", True,
                                   {"src_eq_dst": True, "expected": "被 OS/防火墙丢弃"})

    def test_fragmentation_overlap(self, port=80):
        """发送重叠 IP 分片测试重组处理。"""
        frag1 = IP(dst=self.target_ip, flags="MF", frag=0) / TCP(dport=port, flags="S") / Raw(load="A" * 24)
        frag2 = IP(dst=self.target_ip, frag=2) / Raw(load="B" * 24)
        send(frag1, verbose=0)
        send(frag2, verbose=0)
        return self._record_result("分片重叠", "fragmentation", True,
                                   {"fragments": 2, "expected_ids": "分片重叠检测"})

    def test_icmp_payload(self):
        """发送带自定义载荷的 ICMP 数据包测试内容检测。"""
        pkt = IP(dst=self.target_ip) / ICMP(type=8) / Raw(load="SECURITY_TEST_PAYLOAD")
        resp = sr1(pkt, timeout=3, verbose=0)
        return self._record_result("ICMP 自定义载荷", "icmp_test", True,
                                   {"response": "echo_reply" if resp else "no_response"})

    def test_dns_query(self, domain="test.example.com"):
        """发送 DNS 查询测试 DNS 过滤。"""
        pkt = IP(dst=self.target_ip) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))
        resp = sr1(pkt, timeout=3, verbose=0)
        return self._record_result("DNS 查询", "dns_test", True,
                                   {"domain": domain, "response": "received" if resp else "blocked"})

    def test_low_ttl_evasion(self, ttl=3, port=80):
        """发送低 TTL 数据包测试 IDS 规避检测。"""
        pkt = IP(dst=self.target_ip, ttl=ttl) / TCP(dport=port, flags="S")
        send(pkt, verbose=0)
        return self._record_result("低 TTL 规避", "ttl_evasion", True,
                                   {"ttl": ttl, "expected": "数据包在到达目标前过期"})

    def run_full_test_suite(self):
        """运行所有数据包注入测试。"""
        self.test_tcp_syn()
        self.test_xmas_scan()
        self.test_null_scan()
        self.test_invalid_flags()
        self.test_spoofed_source()
        self.test_land_attack()
        self.test_fragmentation_overlap()
        self.test_icmp_payload()
        self.test_low_ttl_evasion()

        report = {
            "target": self.target_ip,
            "test_date": datetime.utcnow().isoformat(),
            "total_tests": len(self.results),
            "results": self.results,
        }
        return report


def main():
    if len(sys.argv) < 2:
        print("用法：agent.py <target_ip> [interface] [test]")
        print("测试类型：syn, xmas, null, flags, spoof, land, frag, icmp, all")
        sys.exit(1)

    target_ip = sys.argv[1]
    interface = sys.argv[2] if len(sys.argv) > 2 else None
    test = sys.argv[3] if len(sys.argv) > 3 else "all"

    agent = PacketInjectionAgent(target_ip, interface)

    if test == "all":
        report = agent.run_full_test_suite()
    elif test == "syn":
        agent.test_tcp_syn()
        report = {"results": agent.results}
    elif test == "xmas":
        agent.test_xmas_scan()
        report = {"results": agent.results}
    else:
        report = agent.run_full_test_suite()

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
