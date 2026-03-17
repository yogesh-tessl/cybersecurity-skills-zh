#!/usr/bin/env python3
"""
钓鱼邮件调查 Agent
通过解析邮件头、使用 VirusTotal 和 URLScan.io 检查 URL/附件信誉，
以及识别受影响收件人，自动化分析举报的钓鱼邮件。
"""

import email
import email.policy
import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone

import requests


VT_API_KEY = ""  # 通过环境变量或配置文件设置
URLSCAN_API_KEY = ""  # 通过环境变量或配置文件设置


def parse_email_headers(eml_path: str) -> dict:
    """解析 .eml 文件并提取调查相关的邮件头。"""
    with open(eml_path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=email.policy.default)

    auth_results = msg.get("Authentication-Results", "")
    spf_match = re.search(r"spf=(\w+)", auth_results)
    dkim_match = re.search(r"dkim=(\w+)", auth_results)
    dmarc_match = re.search(r"dmarc=(\w+)", auth_results)

    received_chain = []
    for hdr in reversed(msg.get_all("Received", [])):
        received_chain.append(hdr.strip()[:200])

    return {
        "from": msg["From"],
        "return_path": msg.get("Return-Path", ""),
        "reply_to": msg.get("Reply-To", ""),
        "subject": msg["Subject"],
        "message_id": msg["Message-ID"],
        "date": msg["Date"],
        "x_originating_ip": msg.get("X-Originating-IP", ""),
        "spf": spf_match.group(1) if spf_match else "未找到",
        "dkim": dkim_match.group(1) if dkim_match else "未找到",
        "dmarc": dmarc_match.group(1) if dmarc_match else "未找到",
        "received_chain": received_chain,
    }


def extract_urls_from_email(eml_path: str) -> list[str]:
    """从邮件正文中提取所有 URL。"""
    with open(eml_path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=email.policy.default)

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    body += payload.decode("utf-8", errors="ignore")
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body = payload.decode("utf-8", errors="ignore")

    url_pattern = re.compile(r'https?://[^\s<>"\')\]]+')
    return list(set(url_pattern.findall(body)))


def check_url_urlscan(url: str, api_key: str) -> dict:
    """向 URLScan.io 提交 URL 进行分析。"""
    if not api_key:
        return {"error": "未设置 URLSCAN_API_KEY"}

    resp = requests.post(
        "https://urlscan.io/api/v1/scan/",
        headers={"API-Key": api_key, "Content-Type": "application/json"},
        json={"url": url, "visibility": "unlisted"},
        timeout=30,
    )
    if resp.status_code == 200:
        data = resp.json()
        return {"uuid": data.get("uuid", ""), "result_url": data.get("result", "")}
    return {"error": f"URLScan 返回 {resp.status_code}: {resp.text[:200]}"}


def check_url_virustotal(url: str, api_key: str) -> dict:
    """在 VirusTotal 上检查 URL 信誉。"""
    if not api_key:
        return {"error": "未设置 VT_API_KEY"}

    resp = requests.post(
        "https://www.virustotal.com/api/v3/urls",
        headers={"x-apikey": api_key},
        data={"url": url},
        timeout=30,
    )
    if resp.status_code == 200:
        analysis_id = resp.json().get("data", {}).get("id", "")
        time.sleep(15)
        result = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": api_key},
            timeout=30,
        )
        if result.status_code == 200:
            stats = result.json().get("data", {}).get("attributes", {}).get("stats", {})
            return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0), "undetected": stats.get("undetected", 0)}
    return {"error": f"VT 返回 {resp.status_code}"}


def hash_attachment(filepath: str) -> dict:
    """计算附件的 MD5 和 SHA-256 哈希值。"""
    with open(filepath, "rb") as f:
        content = f.read()
    return {
        "filename": filepath,
        "size_bytes": len(content),
        "md5": hashlib.md5(content).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def check_hash_virustotal(file_hash: str, api_key: str) -> dict:
    """在 VirusTotal 上查询文件哈希。"""
    if not api_key:
        return {"error": "未设置 VT_API_KEY"}

    resp = requests.get(
        f"https://www.virustotal.com/api/v3/files/{file_hash}",
        headers={"x-apikey": api_key},
        timeout=30,
    )
    if resp.status_code == 200:
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "detection_name": attrs.get("popular_threat_classification", {}).get("suggested_threat_label", "未知"),
            "malicious": stats.get("malicious", 0),
            "total_engines": sum(stats.values()),
        }
    return {"error": f"未找到哈希或 VT 错误：{resp.status_code}"}


def generate_ioc_list(headers: dict, urls: list[str], attachments: list[dict]) -> dict:
    """从调查中汇编入侵指标（IOC）。"""
    iocs = {"domains": set(), "ips": set(), "urls": urls, "hashes": []}

    for url in urls:
        domain_match = re.search(r"https?://([^/]+)", url)
        if domain_match:
            iocs["domains"].add(domain_match.group(1))

    if headers.get("x_originating_ip"):
        iocs["ips"].add(headers["x_originating_ip"].strip("[]"))

    for att in attachments:
        iocs["hashes"].append({"md5": att["md5"], "sha256": att["sha256"]})

    iocs["domains"] = sorted(iocs["domains"])
    iocs["ips"] = sorted(iocs["ips"])
    return iocs


def generate_report(headers: dict, urls: list[str], iocs: dict) -> str:
    """生成钓鱼调查报告。"""
    lines = [
        f"钓鱼事件报告",
        "=" * 50,
        f"报告生成时间：{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        f"发件人：{headers['from']}",
        f"返回路径：{headers['return_path']}",
        f"主题：{headers['subject']}",
        f"SPF：{headers['spf']}  DKIM：{headers['dkim']}  DMARC：{headers['dmarc']}",
        "",
        f"发现 URL 数量：{len(urls)}",
    ]
    for u in urls[:10]:
        lines.append(f"  - {u}")
    lines.extend(["", f"IOC 域名：{', '.join(iocs['domains'])}",
                   f"IOC IP：{', '.join(iocs['ips'])}",
                   f"IOC 哈希：{len(iocs['hashes'])}"])
    return "\n".join(lines)


if __name__ == "__main__":
    import os
    VT_API_KEY = os.getenv("VT_API_KEY", VT_API_KEY)
    URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", URLSCAN_API_KEY)

    eml_path = sys.argv[1] if len(sys.argv) > 1 else "phishing_sample.eml"

    print(f"[*] 正在分析钓鱼邮件：{eml_path}")
    headers = parse_email_headers(eml_path)
    urls = extract_urls_from_email(eml_path)

    print(f"[*] 在邮件正文中发现 {len(urls)} 个 URL")
    for url in urls[:5]:
        if URLSCAN_API_KEY:
            result = check_url_urlscan(url, URLSCAN_API_KEY)
            print(f"  URLScan：{result}")

    iocs = generate_ioc_list(headers, urls, [])
    report = generate_report(headers, urls, iocs)
    print(report)

    output = f"phishing_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
    with open(output, "w") as f:
        json.dump({"headers": headers, "urls": urls, "iocs": iocs}, f, indent=2, ensure_ascii=False)
    print(f"\n[*] 结果已保存至 {output}")
