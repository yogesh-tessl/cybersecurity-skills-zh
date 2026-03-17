#!/usr/bin/env python3
"""
二维码网络钓鱼（Quishing）检测引擎

检测图片和邮件内容中的二维码，提取编码的 URL，
并与已知钓鱼指标进行比对。

用法：
    python process.py scan-image --image qr_image.png
    python process.py scan-email --eml-file message.eml
    python process.py check-url --url "https://example.com/login"
"""

import argparse
import json
import re
import sys
import base64
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    from pyzbar.pyzbar import decode as qr_decode
    HAS_PYZBAR = True
except ImportError:
    HAS_PYZBAR = False


@dataclass
class QRCodeFinding:
    """检测到的二维码及其分析结果。"""
    source: str = ""
    decoded_url: str = ""
    domain: str = ""
    is_suspicious: bool = False
    risk_score: int = 0
    indicators: list = field(default_factory=list)


@dataclass
class QuishingAnalysis:
    """完整的 Quishing 分析结果。"""
    source_file: str = ""
    qr_codes_found: int = 0
    findings: list = field(default_factory=list)
    email_indicators: list = field(default_factory=list)
    overall_risk: str = "low"
    recommended_action: str = ""


# 凭据钓鱼的可疑 URL 模式
SUSPICIOUS_URL_PATTERNS = [
    r'login|signin|sign-in|log-in',
    r'verify|verification|validate',
    r'account|password|credential',
    r'microsoft|office365|outlook|sharepoint',
    r'google|gmail|workspace',
    r'secure|security|auth',
    r'update|confirm|suspend',
    r'\.tk$|\.ml$|\.ga$|\.cf$|\.gq$',
    r'bit\.ly|tinyurl|t\.co|is\.gd|cutt\.ly',
]

# 已知钓鱼基础设施模式
PHISHING_INFRA_PATTERNS = [
    r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',  # IP 地址 URL
    r'[a-z0-9]{20,}\.web\.app',  # Firebase 托管滥用
    r'[a-z0-9]{20,}\.netlify\.app',  # Netlify 滥用
    r'[a-z0-9-]+\.glitch\.me',  # Glitch 滥用
    r'[a-z0-9-]+\.workers\.dev',  # Cloudflare workers 滥用
]

# 常见 Quishing 邮件指标
QUISHING_EMAIL_PATTERNS = [
    r'scan\s+(this|the)\s+qr\s+code',
    r'scan\s+to\s+(verify|authenticate|confirm|access)',
    r'multi.?factor\s+authentication',
    r'mfa\s+(setup|enrollment|reset|update)',
    r'voicemail\s+(notification|message)',
    r'document\s+(sign|signing|review)',
    r'security\s+update\s+required',
    r'action\s+required',
]


def analyze_url(url: str) -> QRCodeFinding:
    """分析从二维码中提取的 URL 的钓鱼风险指标。"""
    finding = QRCodeFinding(decoded_url=url)

    try:
        parsed = urlparse(url)
        finding.domain = parsed.netloc
    except Exception:
        finding.indicators.append("无法解析 URL")
        finding.is_suspicious = True
        finding.risk_score = 50
        return finding

    score = 0

    # 检查可疑 URL 模式
    url_lower = url.lower()
    for pattern in SUSPICIOUS_URL_PATTERNS:
        if re.search(pattern, url_lower):
            finding.indicators.append(f"可疑 URL 模式：{pattern}")
            score += 15

    # 检查已知钓鱼基础设施模式
    for pattern in PHISHING_INFRA_PATTERNS:
        if re.search(pattern, url_lower):
            finding.indicators.append(f"已知钓鱼基础设施模式：{pattern}")
            score += 25

    # 检查 URL 短链接（隐藏真实目标）
    shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly',
                  'rebrand.ly', 'ow.ly', 'buff.ly']
    if finding.domain in shorteners:
        finding.indicators.append(f"检测到 URL 短链接：{finding.domain}")
        score += 20

    # 检查 IP 地址 URL
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', finding.domain):
        finding.indicators.append("URL 使用 IP 地址而非域名")
        score += 30

    # 检查过多子域名（钓鱼常见手法）
    subdomain_count = finding.domain.count('.')
    if subdomain_count > 3:
        finding.indicators.append(f"子域名过多（{subdomain_count} 层）")
        score += 15

    # 检查域名中的同形字符
    non_ascii = [c for c in finding.domain if ord(c) > 127]
    if non_ascii:
        finding.indicators.append("域名中含非 ASCII 字符（可能为同形字攻击）")
        score += 25

    # 检查协议
    if not url.startswith('https://'):
        finding.indicators.append("URL 未使用 HTTPS")
        score += 10

    finding.risk_score = min(score, 100)
    finding.is_suspicious = score >= 30

    return finding


def scan_image_for_qr(image_path: str) -> list:
    """扫描图片文件中的二维码并提取 URL。"""
    findings = []

    if not HAS_PIL:
        print("未安装 Pillow，请执行：pip install Pillow", file=sys.stderr)
        return findings
    if not HAS_PYZBAR:
        print("未安装 pyzbar，请执行：pip install pyzbar", file=sys.stderr)
        return findings

    try:
        img = Image.open(image_path)
        decoded_objects = qr_decode(img)

        for obj in decoded_objects:
            data = obj.data.decode('utf-8', errors='replace')
            if data.startswith(('http://', 'https://', 'www.')):
                url = data if data.startswith('http') else f'https://{data}'
                finding = analyze_url(url)
                finding.source = image_path
                findings.append(finding)
            else:
                finding = QRCodeFinding(
                    source=image_path,
                    decoded_url=data,
                    indicators=["二维码包含非 URL 数据"],
                    risk_score=10
                )
                findings.append(finding)

    except Exception as e:
        print(f"扫描图片出错：{e}", file=sys.stderr)

    return findings


def scan_email_content(eml_content: str) -> QuishingAnalysis:
    """分析邮件内容中的 Quishing 指标。"""
    analysis = QuishingAnalysis()
    body_lower = eml_content.lower()

    # 检查 Quishing 邮件模式
    for pattern in QUISHING_EMAIL_PATTERNS:
        if re.search(pattern, body_lower):
            analysis.email_indicators.append(f"Quishing 语言模式：{pattern}")

    # 检查图片密集、文本稀少的邮件
    text_content = re.sub(r'<[^>]+>', '', eml_content)
    text_content = re.sub(r'\s+', ' ', text_content).strip()
    has_images = bool(re.search(r'<img|Content-Type:\s*image/', eml_content, re.IGNORECASE))
    text_words = len(text_content.split())

    if has_images and text_words < 50:
        analysis.email_indicators.append(
            "图片密集、文本稀少的邮件（Quishing 常见模式）"
        )

    # 检查 Base64 编码图片
    b64_images = re.findall(
        r'Content-Type:\s*image/\w+.*?Content-Transfer-Encoding:\s*base64\s*\n\n([\w+/=\n]+)',
        eml_content, re.DOTALL | re.IGNORECASE
    )

    if b64_images and HAS_PIL and HAS_PYZBAR:
        for i, b64_data in enumerate(b64_images):
            try:
                clean_data = b64_data.replace('\n', '')
                img_bytes = base64.b64decode(clean_data)
                import io
                img = Image.open(io.BytesIO(img_bytes))
                decoded = qr_decode(img)
                for obj in decoded:
                    data = obj.data.decode('utf-8', errors='replace')
                    if data.startswith(('http://', 'https://')):
                        finding = analyze_url(data)
                        finding.source = f"embedded_image_{i}"
                        analysis.findings.append(finding)
                        analysis.qr_codes_found += 1
            except Exception:
                continue

    # 计算整体风险
    indicator_count = len(analysis.email_indicators)
    has_suspicious_qr = any(f.is_suspicious for f in analysis.findings)

    if has_suspicious_qr and indicator_count >= 2:
        analysis.overall_risk = "critical"
        analysis.recommended_action = "拦截并告警 SOC"
    elif has_suspicious_qr or indicator_count >= 3:
        analysis.overall_risk = "high"
        analysis.recommended_action = "隔离等待人工审查"
    elif indicator_count >= 1:
        analysis.overall_risk = "medium"
        analysis.recommended_action = "添加二维码钓鱼警告横幅"
    else:
        analysis.overall_risk = "low"
        analysis.recommended_action = "正常投递"

    return analysis


def format_report(analysis: QuishingAnalysis) -> str:
    """将分析结果格式化为可读报告。"""
    lines = []
    lines.append("=" * 60)
    lines.append("  二维码网络钓鱼（Quishing）分析报告")
    lines.append("=" * 60)
    lines.append(f"  发现二维码：{analysis.qr_codes_found} 个")
    lines.append(f"  整体风险：{analysis.overall_risk.upper()}")
    lines.append(f"  建议操作：{analysis.recommended_action}")

    if analysis.email_indicators:
        lines.append(f"\n  [邮件指标] （共 {len(analysis.email_indicators)} 个）")
        for i, ind in enumerate(analysis.email_indicators, 1):
            lines.append(f"    {i}. {ind}")

    if analysis.findings:
        lines.append(f"\n  [二维码发现] （共 {len(analysis.findings)} 个）")
        for i, finding in enumerate(analysis.findings, 1):
            lines.append(f"    {i}. URL：{finding.decoded_url}")
            lines.append(f"       域名：{finding.domain}")
            lines.append(f"       风险评分：{finding.risk_score}/100")
            lines.append(f"       是否可疑：{'是' if finding.is_suspicious else '否'}")
            for ind in finding.indicators:
                lines.append(f"       - {ind}")

    lines.append("=" * 60)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="二维码网络钓鱼检测")
    subparsers = parser.add_subparsers(dest="command")

    img_parser = subparsers.add_parser("scan-image", help="扫描图片中的二维码")
    img_parser.add_argument("--image", required=True)

    eml_parser = subparsers.add_parser("scan-email", help="扫描邮件中的 Quishing")
    eml_parser.add_argument("--eml-file", required=True)

    url_parser = subparsers.add_parser("check-url", help="检查二维码中的 URL")
    url_parser.add_argument("--url", required=True)

    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.command == "scan-image":
        findings = scan_image_for_qr(args.image)
        analysis = QuishingAnalysis(
            source_file=args.image,
            qr_codes_found=len(findings),
            findings=findings
        )
        if args.json:
            print(json.dumps(asdict(analysis), indent=2))
        else:
            print(format_report(analysis))

    elif args.command == "scan-email":
        with open(args.eml_file, 'r', errors='replace') as f:
            content = f.read()
        analysis = scan_email_content(content)
        analysis.source_file = args.eml_file
        if args.json:
            print(json.dumps(asdict(analysis), indent=2))
        else:
            print(format_report(analysis))

    elif args.command == "check-url":
        finding = analyze_url(args.url)
        if args.json:
            print(json.dumps(asdict(finding), indent=2))
        else:
            print(f"URL: {finding.decoded_url}")
            print(f"Domain: {finding.domain}")
            print(f"Risk Score: {finding.risk_score}/100")
            print(f"Suspicious: {'YES' if finding.is_suspicious else 'No'}")
            for ind in finding.indicators:
                print(f"  - {ind}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
