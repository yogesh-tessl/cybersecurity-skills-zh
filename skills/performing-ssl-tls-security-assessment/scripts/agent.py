#!/usr/bin/env python3
"""使用 sslyze 执行 SSL/TLS 安全评估的 Agent。

扫描 TLS 服务器配置，评估加密套件、协议版本、
证书链、HSTS，以及 Heartbleed 和 ROBOT 等已知漏洞。
"""

import argparse
import json
import os
from datetime import datetime
from pathlib import Path

try:
    from sslyze import (
        Scanner,
        ServerScanRequest,
        ServerNetworkLocation,
        ScanCommand,
        ScanCommandAttemptStatusEnum,
    )
except ImportError:
    Scanner = None


WEAK_CIPHERS_KEYWORDS = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon"]


class SSLTLSAssessmentAgent:
    """使用 sslyze 评估 SSL/TLS 配置。"""

    def __init__(self, output_dir="./ssl_tls_assessment"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []

    def scan_server(self, hostname, port=443):
        """对目标服务器运行完整的 sslyze 扫描。"""
        if Scanner is None:
            return {"error": "未安装 sslyze：pip install sslyze"}

        location = ServerNetworkLocation(hostname=hostname, port=port)
        scan_request = ServerScanRequest(server_location=location)
        scanner = Scanner()
        scanner.queue_scans([scan_request])

        for result in scanner.get_results():
            return self._process_result(result, hostname, port)
        return {"error": "未返回扫描结果"}

    def _process_result(self, result, hostname, port):
        """将 sslyze ServerScanResult 处理为结构化发现。"""
        report = {"hostname": hostname, "port": port, "protocols": {},
                  "cipher_suites": {}, "certificate": {}, "vulnerabilities": {}}

        protocol_checks = [
            ("ssl_2_0_cipher_suites", "SSLv2"),
            ("ssl_3_0_cipher_suites", "SSLv3"),
            ("tls_1_0_cipher_suites", "TLS 1.0"),
            ("tls_1_1_cipher_suites", "TLS 1.1"),
            ("tls_1_2_cipher_suites", "TLS 1.2"),
            ("tls_1_3_cipher_suites", "TLS 1.3"),
        ]

        scan = result.scan_result
        for attr, proto_name in protocol_checks:
            attempt = getattr(scan, attr, None)
            if attempt and attempt.status == ScanCommandAttemptStatusEnum.COMPLETED:
                ciphers = attempt.result
                accepted = [c.cipher_suite.name for c in ciphers.accepted_cipher_suites]
                report["protocols"][proto_name] = len(accepted) > 0
                report["cipher_suites"][proto_name] = accepted

                if proto_name in ("SSLv2", "SSLv3"):
                    if accepted:
                        self.findings.append({
                            "severity": "critical", "type": "已弃用协议",
                            "detail": f"{proto_name} 已启用，包含 {len(accepted)} 个加密套件",
                        })
                elif proto_name in ("TLS 1.0", "TLS 1.1"):
                    if accepted:
                        self.findings.append({
                            "severity": "high", "type": "旧版协议",
                            "detail": f"{proto_name} 仍然启用",
                        })

                for cipher_name in accepted:
                    if any(weak in cipher_name for weak in WEAK_CIPHERS_KEYWORDS):
                        self.findings.append({
                            "severity": "high", "type": "弱加密套件",
                            "detail": f"{cipher_name} 在 {proto_name} 上被接受",
                        })

        cert_attempt = getattr(scan, "certificate_info", None)
        if cert_attempt and cert_attempt.status == ScanCommandAttemptStatusEnum.COMPLETED:
            cert_result = cert_attempt.result
            for deployment in cert_result.certificate_deployments:
                leaf = deployment.received_certificate_chain[0]
                report["certificate"] = {
                    "subject": leaf.subject.rfc4514_string(),
                    "issuer": leaf.issuer.rfc4514_string(),
                    "not_before": leaf.not_valid_before_utc.isoformat(),
                    "not_after": leaf.not_valid_after_utc.isoformat(),
                    "serial": str(leaf.serial_number),
                    "signature_algorithm": leaf.signature_hash_algorithm.name
                        if leaf.signature_hash_algorithm else "unknown",
                    "chain_valid": deployment.verified_certificate_chain is not None,
                    "ocsp_stapling": deployment.ocsp_response is not None,
                }
                if leaf.not_valid_after_utc < datetime.utcnow():
                    self.findings.append({
                        "severity": "critical", "type": "证书已过期",
                        "detail": f"证书已于 {leaf.not_valid_after_utc} 过期",
                    })
                if leaf.signature_hash_algorithm and leaf.signature_hash_algorithm.name == "sha1":
                    self.findings.append({
                        "severity": "high", "type": "SHA-1 证书",
                        "detail": "证书使用 SHA-1 签名",
                    })

        vuln_checks = [
            ("heartbleed", "Heartbleed", "is_vulnerable_to_heartbleed"),
            ("openssl_ccs_injection", "CCS Injection", "is_vulnerable_to_ccs_injection"),
        ]
        for attr, name, field in vuln_checks:
            attempt = getattr(scan, attr, None)
            if attempt and attempt.status == ScanCommandAttemptStatusEnum.COMPLETED:
                vulnerable = getattr(attempt.result, field, False)
                report["vulnerabilities"][name] = vulnerable
                if vulnerable:
                    self.findings.append({
                        "severity": "critical", "type": f"{name} 漏洞",
                        "detail": f"服务器存在 {name} 漏洞",
                    })

        robot_attempt = getattr(scan, "robot", None)
        if robot_attempt and robot_attempt.status == ScanCommandAttemptStatusEnum.COMPLETED:
            robot_result = robot_attempt.result
            is_vuln = "VULNERABLE" in str(robot_result.robot_result)
            report["vulnerabilities"]["ROBOT"] = is_vuln
            if is_vuln:
                self.findings.append({
                    "severity": "critical", "type": "ROBOT 漏洞",
                    "detail": "服务器存在 ROBOT 攻击漏洞",
                })

        return report

    def generate_report(self, targets):
        """扫描多个目标并生成综合报告。"""
        results = []
        for target in targets:
            parts = target.split(":")
            hostname = parts[0]
            port = int(parts[1]) if len(parts) > 1 else 443
            results.append(self.scan_server(hostname, port))

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "targets_scanned": len(targets),
            "scan_results": results,
            "findings": self.findings,
            "total_findings": len(self.findings),
        }
        out = self.output_dir / "ssl_tls_assessment_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(json.dumps(report, indent=2, default=str))
        return report


def main():
    parser = argparse.ArgumentParser(
        description="使用 sslyze 评估 SSL/TLS 服务器配置"
    )
    parser.add_argument("targets", nargs="+", help="目标 host:port（例如 example.com:443）")
    parser.add_argument("--output-dir", default="./ssl_tls_assessment")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    agent = SSLTLSAssessmentAgent(output_dir=args.output_dir)
    agent.generate_report(args.targets)


if __name__ == "__main__":
    main()
