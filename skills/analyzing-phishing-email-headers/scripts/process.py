#!/usr/bin/env python3
"""
钓鱼电子邮件头分析器

解析原始电子邮件头以提取身份验证结果、路由信息
和钓鱼指标。执行 IP 地理定位、域名年龄检查，
并生成风险评估报告。

用法:
    python process.py --file email_headers.txt
    python process.py --eml suspicious_email.eml
    python process.py --stdin < headers.txt
"""

import argparse
import email
import re
import json
import sys
import socket
import hashlib
from datetime import datetime, timezone
from email import policy
from email.parser import HeaderParser, BytesParser
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field, asdict

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


@dataclass
class ReceivedHop:
    """表示电子邮件路由链中的单个跳跃。"""
    server_from: str = ""
    server_by: str = ""
    ip_address: str = ""
    timestamp: str = ""
    protocol: str = ""
    hop_number: int = 0
    geo_location: str = ""
    reverse_dns: str = ""


@dataclass
class AuthenticationResult:
    """电子邮件身份验证检查结果。"""
    spf: str = "none"
    spf_domain: str = ""
    dkim: str = "none"
    dkim_domain: str = ""
    dmarc: str = "none"
    dmarc_domain: str = ""
    compauth: str = ""


@dataclass
class PhishingIndicator:
    """在头中发现的单个钓鱼指标。"""
    category: str = ""
    description: str = ""
    severity: str = "low"  # low, medium, high, critical
    raw_value: str = ""


@dataclass
class HeaderAnalysis:
    """完整的头分析结果。"""
    message_id: str = ""
    from_address: str = ""
    from_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    subject: str = ""
    date: str = ""
    x_originating_ip: str = ""
    x_mailer: str = ""
    received_hops: list = field(default_factory=list)
    authentication: AuthenticationResult = field(default_factory=AuthenticationResult)
    indicators: list = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "unknown"
    urls_in_headers: list = field(default_factory=list)
    file_hash: str = ""


def extract_ip_from_received(received_value: str) -> str:
    """从 Received 头值中提取 IP 地址。"""
    ip_patterns = [
        r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]',
        r'\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)',
        r'from\s+\S+\s+\(.*?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
    ]
    for pattern in ip_patterns:
        match = re.search(pattern, received_value)
        if match:
            ip = match.group(1)
            if not ip.startswith(('10.', '172.16.', '172.17.', '172.18.',
                                  '172.19.', '172.2', '172.30.', '172.31.',
                                  '192.168.', '127.')):
                return ip
    return ""


def extract_domain(email_address: str) -> str:
    """从电子邮件地址中提取域名。"""
    if not email_address:
        return ""
    match = re.search(r'@([\w.-]+)', email_address)
    return match.group(1).lower() if match else ""


def parse_received_header(received_value: str, hop_num: int) -> ReceivedHop:
    """将单个 Received 头解析为结构化数据。"""
    hop = ReceivedHop(hop_number=hop_num)

    from_match = re.search(r'from\s+([\w.\-]+)', received_value, re.IGNORECASE)
    if from_match:
        hop.server_from = from_match.group(1)

    by_match = re.search(r'by\s+([\w.\-]+)', received_value, re.IGNORECASE)
    if by_match:
        hop.server_by = by_match.group(1)

    hop.ip_address = extract_ip_from_received(received_value)

    date_match = re.search(r';\s*(.+)$', received_value)
    if date_match:
        hop.timestamp = date_match.group(1).strip()

    proto_match = re.search(r'with\s+(ESMTP[SA]*|SMTP[SA]*|HTTP[S]?|LMTP)',
                            received_value, re.IGNORECASE)
    if proto_match:
        hop.protocol = proto_match.group(1).upper()

    return hop


def parse_authentication_results(auth_header: str) -> AuthenticationResult:
    """解析 Authentication-Results 头。"""
    result = AuthenticationResult()

    spf_match = re.search(r'spf=(pass|fail|softfail|neutral|none|temperror|permerror)',
                          auth_header, re.IGNORECASE)
    if spf_match:
        result.spf = spf_match.group(1).lower()

    spf_domain_match = re.search(r'smtp\.mailfrom=([\w.\-@]+)', auth_header, re.IGNORECASE)
    if spf_domain_match:
        result.spf_domain = spf_domain_match.group(1)

    dkim_match = re.search(r'dkim=(pass|fail|none|neutral|temperror|permerror)',
                           auth_header, re.IGNORECASE)
    if dkim_match:
        result.dkim = dkim_match.group(1).lower()

    dkim_domain_match = re.search(r'header\.[di]=([\w.\-]+)', auth_header, re.IGNORECASE)
    if dkim_domain_match:
        result.dkim_domain = dkim_domain_match.group(1)

    dmarc_match = re.search(r'dmarc=(pass|fail|none|bestguesspass|temperror|permerror)',
                            auth_header, re.IGNORECASE)
    if dmarc_match:
        result.dmarc = dmarc_match.group(1).lower()

    dmarc_domain_match = re.search(r'header\.from=([\w.\-]+)', auth_header, re.IGNORECASE)
    if dmarc_domain_match:
        result.dmarc_domain = dmarc_domain_match.group(1)

    compauth_match = re.search(r'compauth=(\w+)', auth_header, re.IGNORECASE)
    if compauth_match:
        result.compauth = compauth_match.group(1)

    return result


def geolocate_ip(ip_address: str) -> str:
    """使用 ip-api.com 对 IP 地址进行地理定位（免费，无需 API 密钥）。"""
    if not HAS_REQUESTS or not ip_address:
        return "unknown"
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip_address}",
                            timeout=5,
                            params={"fields": "country,city,org,status"})
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                return f"{data.get('city', '')}, {data.get('country', '')} ({data.get('org', '')})"
    except Exception:
        pass
    return "unknown"


def reverse_dns_lookup(ip_address: str) -> str:
    """对 IP 地址执行反向 DNS 查询。"""
    if not ip_address:
        return ""
    try:
        hostname = socket.gethostbyaddr(ip_address)
        return hostname[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def check_abuseipdb(ip_address: str, api_key: str = "") -> dict:
    """在 AbuseIPDB 中检查 IP（需要 API 密钥）。"""
    if not HAS_REQUESTS or not api_key or not ip_address:
        return {}
    try:
        headers = {"Key": api_key, "Accept": "application/json"}
        params = {"ipAddress": ip_address, "maxAgeInDays": "90"}
        resp = requests.get("https://api.abuseipdb.com/api/v2/check",
                            headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            return resp.json().get("data", {})
    except Exception:
        pass
    return {}


def analyze_indicators(analysis: HeaderAnalysis) -> list:
    """从解析的头数据中检测钓鱼指标。"""
    indicators = []

    # 检查 From 与 Return-Path 不匹配
    if (analysis.from_domain and analysis.return_path_domain and
            analysis.from_domain != analysis.return_path_domain):
        indicators.append(PhishingIndicator(
            category="sender_mismatch",
            description=f"From 域名 ({analysis.from_domain}) 与 "
                        f"Return-Path 域名 ({analysis.return_path_domain}) 不同",
            severity="high",
            raw_value=f"From: {analysis.from_domain}, Return-Path: {analysis.return_path_domain}"
        ))

    # 检查 From 与 Reply-To 不匹配
    if (analysis.from_domain and analysis.reply_to_domain and
            analysis.from_domain != analysis.reply_to_domain):
        indicators.append(PhishingIndicator(
            category="reply_to_mismatch",
            description=f"From 域名 ({analysis.from_domain}) 与 "
                        f"Reply-To 域名 ({analysis.reply_to_domain}) 不同",
            severity="high",
            raw_value=f"From: {analysis.from_domain}, Reply-To: {analysis.reply_to_domain}"
        ))

    # 检查 SPF 失败
    if analysis.authentication.spf in ("fail", "softfail"):
        indicators.append(PhishingIndicator(
            category="authentication_failure",
            description=f"SPF 检查返回 {analysis.authentication.spf}",
            severity="high" if analysis.authentication.spf == "fail" else "medium",
            raw_value=f"spf={analysis.authentication.spf}"
        ))

    # 检查 DKIM 失败
    if analysis.authentication.dkim == "fail":
        indicators.append(PhishingIndicator(
            category="authentication_failure",
            description="DKIM 签名验证失败",
            severity="high",
            raw_value="dkim=fail"
        ))

    # 检查 DMARC 失败
    if analysis.authentication.dmarc == "fail":
        indicators.append(PhishingIndicator(
            category="authentication_failure",
            description="DMARC 策略检查失败",
            severity="critical",
            raw_value="dmarc=fail"
        ))

    # 检查缺失 Message-ID
    if not analysis.message_id:
        indicators.append(PhishingIndicator(
            category="missing_header",
            description="缺少 Message-ID 头",
            severity="medium",
            raw_value=""
        ))

    # 检查可疑 X-Mailer
    suspicious_mailers = [
        "PHPMailer", "King Phisher", "GoPhish", "Swaks",
        "Sendinblue", "Mass Mailer", "Bulk Mailer"
    ]
    if analysis.x_mailer:
        for mailer in suspicious_mailers:
            if mailer.lower() in analysis.x_mailer.lower():
                indicators.append(PhishingIndicator(
                    category="suspicious_mailer",
                    description=f"检测到可疑 X-Mailer: {analysis.x_mailer}",
                    severity="high",
                    raw_value=analysis.x_mailer
                ))
                break

    # 检查接收跳数过少（直接注入）
    if len(analysis.received_hops) <= 1:
        indicators.append(PhishingIndicator(
            category="routing_anomaly",
            description="接收跳数极少 - 可能存在直接 SMTP 注入",
            severity="medium",
            raw_value=f"跳数: {len(analysis.received_hops)}"
        ))

    # 检查缺失身份验证结果
    auth = analysis.authentication
    if auth.spf == "none" and auth.dkim == "none" and auth.dmarc == "none":
        indicators.append(PhishingIndicator(
            category="no_authentication",
            description="未发现任何电子邮件身份验证结果（SPF、DKIM、DMARC 全部缺失）",
            severity="high",
            raw_value=""
        ))

    return indicators


def calculate_risk_score(indicators: list) -> tuple:
    """从指标计算风险评分。返回（评分，级别）。"""
    severity_weights = {"critical": 30, "high": 20, "medium": 10, "low": 5}
    score = 0
    for indicator in indicators:
        score += severity_weights.get(indicator.severity, 0)

    score = min(score, 100)

    if score >= 70:
        level = "CRITICAL"
    elif score >= 50:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    elif score >= 10:
        level = "LOW"
    else:
        level = "CLEAN"

    return score, level


def analyze_headers(raw_headers: str, enrich: bool = False,
                    abuseipdb_key: str = "") -> HeaderAnalysis:
    """
    主分析函数。解析原始电子邮件头并生成
    完整的 HeaderAnalysis 报告。
    """
    analysis = HeaderAnalysis()

    # 计算原始输入的哈希用于证据追踪
    analysis.file_hash = hashlib.sha256(raw_headers.encode()).hexdigest()

    # 使用 Python email 库解析
    parser = HeaderParser()
    msg = parser.parsestr(raw_headers)

    # 提取基本字段
    analysis.from_address = msg.get("From", "")
    analysis.from_domain = extract_domain(analysis.from_address)
    analysis.return_path = msg.get("Return-Path", "")
    analysis.return_path_domain = extract_domain(analysis.return_path)
    analysis.reply_to = msg.get("Reply-To", "")
    analysis.reply_to_domain = extract_domain(analysis.reply_to)
    analysis.message_id = msg.get("Message-ID", "")
    analysis.subject = msg.get("Subject", "")
    analysis.date = msg.get("Date", "")
    analysis.x_mailer = msg.get("X-Mailer", "") or msg.get("User-Agent", "")

    # 提取 X-Originating-IP
    x_orig = msg.get("X-Originating-IP", "")
    if x_orig:
        ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', x_orig)
        if ip_match:
            analysis.x_originating_ip = ip_match.group(1)

    # 解析 Received 头（逆序出现）
    received_headers = msg.get_all("Received", [])
    for i, received in enumerate(received_headers):
        hop = parse_received_header(received, len(received_headers) - i)
        if enrich and hop.ip_address:
            hop.geo_location = geolocate_ip(hop.ip_address)
            hop.reverse_dns = reverse_dns_lookup(hop.ip_address)
        analysis.received_hops.append(hop)

    # 反转为按时间顺序（第一跳在前）
    analysis.received_hops.reverse()

    # 解析 Authentication-Results
    auth_results = msg.get("Authentication-Results", "")
    if auth_results:
        analysis.authentication = parse_authentication_results(auth_results)

    # 也检查 ARC-Authentication-Results
    arc_auth = msg.get("ARC-Authentication-Results", "")
    if arc_auth and analysis.authentication.spf == "none":
        analysis.authentication = parse_authentication_results(arc_auth)

    # 从头中提取 URL
    url_pattern = r'https?://[^\s<>"\')\]>]+'
    all_header_text = raw_headers
    analysis.urls_in_headers = list(set(re.findall(url_pattern, all_header_text)))

    # 检测钓鱼指标
    analysis.indicators = analyze_indicators(analysis)

    # 计算风险评分
    analysis.risk_score, analysis.risk_level = calculate_risk_score(analysis.indicators)

    # 如有需要则进行威胁情报增强
    if enrich and analysis.x_originating_ip and abuseipdb_key:
        abuse_data = check_abuseipdb(analysis.x_originating_ip, abuseipdb_key)
        if abuse_data and abuse_data.get("abuseConfidenceScore", 0) > 50:
            analysis.indicators.append(PhishingIndicator(
                category="threat_intelligence",
                description=f"IP {analysis.x_originating_ip} 的滥用置信度评分为 "
                            f"{abuse_data['abuseConfidenceScore']}%",
                severity="critical",
                raw_value=json.dumps(abuse_data)
            ))
            # 重新计算风险
            analysis.risk_score, analysis.risk_level = calculate_risk_score(analysis.indicators)

    return analysis


def format_report(analysis: HeaderAnalysis) -> str:
    """将分析结果格式化为人类可读的报告。"""
    lines = []
    lines.append("=" * 70)
    lines.append("  钓鱼电子邮件头分析报告")
    lines.append("=" * 70)
    lines.append(f"  生成时间: {datetime.now(timezone.utc).isoformat()}")
    lines.append(f"  证据哈希: {analysis.file_hash[:16]}...")
    lines.append("")

    # 风险评估
    lines.append(f"  风险级别: {analysis.risk_level} (评分: {analysis.risk_score}/100)")
    lines.append("-" * 70)

    # 发件人信息
    lines.append("\n[发件人信息]")
    lines.append(f"  From:        {analysis.from_address}")
    lines.append(f"  Return-Path: {analysis.return_path}")
    lines.append(f"  Reply-To:    {analysis.reply_to}")
    lines.append(f"  Subject:     {analysis.subject}")
    lines.append(f"  Date:        {analysis.date}")
    lines.append(f"  Message-ID:  {analysis.message_id}")
    lines.append(f"  X-Mailer:    {analysis.x_mailer}")
    if analysis.x_originating_ip:
        lines.append(f"  来源 IP:     {analysis.x_originating_ip}")

    # 身份验证结果
    lines.append("\n[身份验证结果]")
    auth = analysis.authentication
    spf_icon = "PASS" if auth.spf == "pass" else "FAIL" if auth.spf in ("fail", "softfail") else "NONE"
    dkim_icon = "PASS" if auth.dkim == "pass" else "FAIL" if auth.dkim == "fail" else "NONE"
    dmarc_icon = "PASS" if auth.dmarc == "pass" else "FAIL" if auth.dmarc == "fail" else "NONE"
    lines.append(f"  SPF:   {spf_icon} ({auth.spf}) domain={auth.spf_domain}")
    lines.append(f"  DKIM:  {dkim_icon} ({auth.dkim}) domain={auth.dkim_domain}")
    lines.append(f"  DMARC: {dmarc_icon} ({auth.dmarc}) domain={auth.dmarc_domain}")

    # 路由路径
    lines.append(f"\n[路由路径]（{len(analysis.received_hops)} 跳）")
    for hop in analysis.received_hops:
        lines.append(f"  跳 {hop.hop_number}: {hop.server_from} -> {hop.server_by}")
        if hop.ip_address:
            lines.append(f"           IP: {hop.ip_address}")
        if hop.geo_location and hop.geo_location != "unknown":
            lines.append(f"           位置: {hop.geo_location}")
        if hop.protocol:
            lines.append(f"           协议: {hop.protocol}")
        if hop.timestamp:
            lines.append(f"           时间: {hop.timestamp}")

    # 钓鱼指标
    if analysis.indicators:
        lines.append(f"\n[钓鱼指标]（发现 {len(analysis.indicators)} 个）")
        for i, ind in enumerate(analysis.indicators, 1):
            lines.append(f"  {i}. [{ind.severity.upper()}] {ind.description}")
            if ind.raw_value:
                lines.append(f"     值: {ind.raw_value}")
    else:
        lines.append("\n[钓鱼指标] 未检测到")

    # 头中的 URL
    if analysis.urls_in_headers:
        lines.append(f"\n[头中的 URL]（发现 {len(analysis.urls_in_headers)} 个）")
        for url in analysis.urls_in_headers[:10]:
            lines.append(f"  - {url}")

    lines.append("\n" + "=" * 70)
    lines.append("  报告结束")
    lines.append("=" * 70)

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="分析电子邮件头以检测钓鱼指标"
    )
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument("--file", "-f", help="包含原始头的文件路径")
    input_group.add_argument("--eml", "-e", help=".eml 文件路径")
    input_group.add_argument("--stdin", action="store_true", help="从标准输入读取头")

    parser.add_argument("--enrich", action="store_true",
                        help="使用 IP 地理定位和反向 DNS 增强分析")
    parser.add_argument("--abuseipdb-key", default="",
                        help="AbuseIPDB API 密钥，用于威胁情报")
    parser.add_argument("--json", action="store_true",
                        help="以 JSON 格式输出结果")
    parser.add_argument("--output", "-o", help="将报告写入文件")

    args = parser.parse_args()

    # 读取输入
    if args.stdin:
        raw_headers = sys.stdin.read()
    elif args.eml:
        with open(args.eml, "rb") as f:
            msg = BytesParser(policy=policy.default).parse(f)
            raw_headers = str(msg)
    else:
        with open(args.file, "r", encoding="utf-8", errors="replace") as f:
            raw_headers = f.read()

    # 分析
    analysis = analyze_headers(
        raw_headers,
        enrich=args.enrich,
        abuseipdb_key=args.abuseipdb_key
    )

    # 输出
    if args.json:
        output = json.dumps(asdict(analysis), indent=2, default=str)
    else:
        output = format_report(analysis)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"报告已写入 {args.output}")
    else:
        print(output)

    # 根据风险级别设置退出码
    if analysis.risk_level in ("CRITICAL", "HIGH"):
        sys.exit(2)
    elif analysis.risk_level == "MEDIUM":
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
