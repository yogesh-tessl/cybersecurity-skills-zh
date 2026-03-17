#!/usr/bin/env python3
"""电子邮件安全审计 Agent - 验证域名的 SPF、DKIM 和 DMARC DNS 记录。"""

import json
import re
import logging
import argparse
from datetime import datetime

import dns.resolver

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2",
    "mail", "dkim", "s1", "s2", "mandrill", "everlytickey1",
    "smtpapi", "pic", "protonmail", "protonmail2", "protonmail3",
]


def query_txt_records(domain, prefix=""):
    """查询域名的 TXT DNS 记录。"""
    fqdn = f"{prefix}.{domain}" if prefix else domain
    try:
        answers = dns.resolver.resolve(fqdn, "TXT")
        records = []
        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
            records.append(txt)
        return records
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []


def check_spf(domain):
    """检查并验证 SPF 记录。"""
    records = query_txt_records(domain)
    spf_records = [r for r in records if r.startswith("v=spf1")]

    if not spf_records:
        return {"status": "missing", "severity": "critical", "issues": ["未找到 SPF 记录"], "record": None}

    if len(spf_records) > 1:
        issues = ["发现多条 SPF 记录（违反 RFC，导致永久错误）"]
    else:
        issues = []

    spf = spf_records[0]
    mechanisms = spf.split()
    include_count = sum(1 for m in mechanisms if m.startswith("include:"))
    has_all = any(m in ("~all", "-all", "+all", "?all") for m in mechanisms)

    if "+all" in mechanisms:
        issues.append("SPF 使用 +all（允许任何发件人 - 完全开放）")
        severity = "critical"
    elif "?all" in mechanisms:
        issues.append("SPF 使用 ?all（中立 - 无保护）")
        severity = "high"
    elif "~all" in mechanisms:
        issues.append("SPF 使用 ~all（软失败 - 邮件被接受但标记）")
        severity = "medium"
    elif "-all" in mechanisms:
        severity = "low"
    elif not has_all:
        issues.append("SPF 记录缺少 -all 限定符")
        severity = "high"
    else:
        severity = "low"

    if include_count > 10:
        issues.append(f"SPF 包含 {include_count} 个 include（超过 10 次 DNS 查询将导致永久错误）")
        severity = "high"

    lookup_mechanisms = sum(1 for m in mechanisms if any(m.startswith(p) for p in ("include:", "a:", "mx:", "ptr:", "exists:", "redirect=")))
    if lookup_mechanisms > 10:
        issues.append(f"SPF 超过 10 次 DNS 查询限制（当前 {lookup_mechanisms} 次）")

    return {
        "status": "found",
        "record": spf,
        "mechanism_count": len(mechanisms),
        "include_count": include_count,
        "dns_lookups": lookup_mechanisms,
        "qualifier": next((m for m in mechanisms if m.endswith("all")), "none"),
        "severity": severity,
        "issues": issues,
    }


def check_dkim(domain, selectors=None):
    """检查常见选择器的 DKIM 记录。"""
    if selectors is None:
        selectors = DKIM_SELECTORS

    found_selectors = []
    for selector in selectors:
        records = query_txt_records(domain, prefix=f"{selector}._domainkey")
        dkim_records = [r for r in records if "v=DKIM1" in r or "k=rsa" in r or "p=" in r]
        if dkim_records:
            record = dkim_records[0]
            key_match = re.search(r"p=([A-Za-z0-9+/=]+)", record)
            key_length = len(key_match.group(1)) * 6 // 8 if key_match else 0
            issues = []
            if key_length and key_length < 128:
                issues.append(f"DKIM 密钥过短（{key_length} 字节，建议最小 1024 位）")
            if "p=" in record and not key_match:
                issues.append("DKIM 公钥为空（已吊销）")
            found_selectors.append({
                "selector": selector,
                "record": record[:200],
                "key_size_bytes": key_length,
                "issues": issues,
            })

    if not found_selectors:
        return {
            "status": "not_found",
            "severity": "high",
            "issues": ["未找到任何常见选择器的 DKIM 记录"],
            "selectors_checked": len(selectors),
            "selectors_found": [],
        }

    return {
        "status": "found",
        "severity": "low",
        "selectors_checked": len(selectors),
        "selectors_found": found_selectors,
        "issues": [i for s in found_selectors for i in s["issues"]],
    }


def check_dmarc(domain):
    """检查并验证 DMARC 记录。"""
    records = query_txt_records(domain, prefix="_dmarc")
    dmarc_records = [r for r in records if r.startswith("v=DMARC1")]

    if not dmarc_records:
        return {"status": "missing", "severity": "critical", "issues": ["未找到 DMARC 记录"], "record": None}

    dmarc = dmarc_records[0]
    tags = {}
    for part in dmarc.split(";"):
        part = part.strip()
        if "=" in part:
            key, val = part.split("=", 1)
            tags[key.strip()] = val.strip()

    issues = []
    policy = tags.get("p", "none")
    subdomain_policy = tags.get("sp", policy)
    pct = int(tags.get("pct", "100"))
    rua = tags.get("rua", "")
    ruf = tags.get("ruf", "")
    adkim = tags.get("adkim", "r")
    aspf = tags.get("aspf", "r")

    if policy == "none":
        issues.append("DMARC 策略为 'none' - 无执行（仅监控）")
        severity = "high"
    elif policy == "quarantine":
        severity = "medium" if pct < 100 else "low"
        if pct < 100:
            issues.append(f"DMARC 仅应用于 {pct}% 的邮件")
    elif policy == "reject":
        severity = "low"
        if pct < 100:
            issues.append(f"DMARC 拒绝策略仅应用于 {pct}% 的邮件")
            severity = "medium"
    else:
        severity = "high"
        issues.append(f"未知 DMARC 策略：{policy}")

    if not rua:
        issues.append("未配置汇总报告 URI（rua）")
    if not ruf:
        issues.append("未配置取证报告 URI（ruf）")
    if adkim == "r":
        issues.append("DKIM 对齐方式为宽松（adkim=r）")
    if aspf == "r":
        issues.append("SPF 对齐方式为宽松（aspf=r）")

    return {
        "status": "found",
        "record": dmarc,
        "policy": policy,
        "subdomain_policy": subdomain_policy,
        "percentage": pct,
        "aggregate_report": rua,
        "forensic_report": ruf,
        "dkim_alignment": adkim,
        "spf_alignment": aspf,
        "severity": severity,
        "issues": issues,
    }


def compute_risk_score(spf, dkim, dmarc):
    """计算电子邮件安全综合风险评分。"""
    severity_scores = {"critical": 40, "high": 25, "medium": 10, "low": 0}
    score = 0
    score += severity_scores.get(spf["severity"], 0)
    score += severity_scores.get(dkim["severity"], 0)
    score += severity_scores.get(dmarc["severity"], 0)

    if spf["status"] == "missing":
        score += 20
    if dmarc.get("policy") == "none":
        score += 15

    if score >= 60:
        risk = "CRITICAL"
    elif score >= 35:
        risk = "HIGH"
    elif score >= 15:
        risk = "MEDIUM"
    else:
        risk = "LOW"
    return {"score": score, "risk_level": risk}


def generate_report(domain, spf, dkim, dmarc, risk):
    """生成电子邮件安全审计报告。"""
    all_issues = spf.get("issues", []) + dkim.get("issues", []) + dmarc.get("issues", [])
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "domain": domain,
        "risk_assessment": risk,
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "total_issues": len(all_issues),
        "all_issues": all_issues,
    }
    print(f"邮件安全 [{domain}]：风险={risk['risk_level']} 评分={risk['score']} 问题数={len(all_issues)}")
    return report


def main():
    parser = argparse.ArgumentParser(description="电子邮件安全审计 Agent（SPF/DKIM/DMARC）")
    parser.add_argument("--domain", required=True, help="要审计的域名")
    parser.add_argument("--dkim-selectors", nargs="*", help="自定义要检查的 DKIM 选择器")
    parser.add_argument("--output", default="email_security_report.json")
    args = parser.parse_args()

    spf = check_spf(args.domain)
    logger.info("SPF：%s（严重性：%s）", spf["status"], spf["severity"])

    dkim = check_dkim(args.domain, args.dkim_selectors)
    logger.info("DKIM：%s（找到 %d 个选择器）", dkim["status"], len(dkim.get("selectors_found", [])))

    dmarc = check_dmarc(args.domain)
    logger.info("DMARC：%s（严重性：%s）", dmarc["status"], dmarc["severity"])

    risk = compute_risk_score(spf, dkim, dmarc)
    report = generate_report(args.domain, spf, dkim, dmarc, risk)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()
