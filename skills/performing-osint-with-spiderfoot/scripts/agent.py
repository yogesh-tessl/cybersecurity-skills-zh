#!/usr/bin/env python3
"""使用 SpiderFoot REST API 进行目标画像和侦察的 OSINT 自动化代理。"""

import os
import json
import time
import argparse
from datetime import datetime

import requests


def get_sf_session(base_url):
    """为 SpiderFoot API 创建 requests 会话。"""
    session = requests.Session()
    session.headers.update({"Accept": "application/json"})
    session.base_url = base_url.rstrip("/")
    return session


def list_modules(session):
    """列出可用的 SpiderFoot 模块。"""
    resp = session.get(f"{session.base_url}/api/modules")
    resp.raise_for_status()
    modules = resp.json()
    return [{"name": m.get("name", ""), "descr": m.get("descr", ""),
             "group": m.get("group", ""), "provides": m.get("provides", [])}
            for m in modules]


def list_scan_types(session):
    """列出可用的扫描类型（用途）。"""
    resp = session.get(f"{session.base_url}/api/scantypes")
    resp.raise_for_status()
    return resp.json()


def start_scan(session, target, scan_name, use_case="all"):
    """通过 REST API 启动新的 SpiderFoot 扫描。"""
    data = {
        "scanname": scan_name,
        "scantarget": target,
        "usecase": use_case,
    }
    resp = session.post(f"{session.base_url}/api/startscan", data=data)
    resp.raise_for_status()
    result = resp.json()
    scan_id = result.get("scanid", result.get("id", ""))
    print(f"[+] 扫描已启动: {scan_id}（目标: {target}，用途: {use_case}）")
    return scan_id


def get_scan_status(session, scan_id):
    """检查扫描状态。"""
    resp = session.get(f"{session.base_url}/api/scanstatus/{scan_id}")
    resp.raise_for_status()
    return resp.json()


def wait_for_scan(session, scan_id, poll_interval=10, timeout=600):
    """轮询扫描状态直至完成或超时。"""
    elapsed = 0
    while elapsed < timeout:
        status = get_scan_status(session, scan_id)
        state = status.get("status", "")
        if state in ("FINISHED", "ABORTED", "ERROR-FAILED"):
            print(f"[+] 扫描 {scan_id} 已完成，状态: {state}")
            return state
        print(f"[*] 扫描状态: {state}（已用时: {elapsed}秒）")
        time.sleep(poll_interval)
        elapsed += poll_interval
    print(f"[!] 扫描在 {timeout} 秒后超时")
    return "TIMEOUT"


def get_scan_results(session, scan_id):
    """从已完成的扫描中检索所有结果。"""
    resp = session.get(f"{session.base_url}/api/scanresults/{scan_id}")
    resp.raise_for_status()
    return resp.json()


def categorize_results(results):
    """按数据元素类型对扫描结果进行分类。"""
    categories = {
        "domains": [], "ips": [], "emails": [], "credentials": [],
        "dns_records": [], "urls": [], "hostnames": [], "other": [],
    }
    type_map = {
        "INTERNET_NAME": "domains", "IP_ADDRESS": "ips", "EMAILADDR": "emails",
        "LEAKSITE_CONTENT": "credentials", "DNS_TEXT": "dns_records",
        "LINKED_URL_INTERNAL": "urls", "LINKED_URL_EXTERNAL": "urls",
        "AFFILIATE_INTERNET_NAME": "hostnames", "CO_HOSTED_SITE": "hostnames",
    }
    for result in results:
        data_type = result.get("type", "")
        category = type_map.get(data_type, "other")
        entry = {
            "data": result.get("data", ""),
            "type": data_type,
            "module": result.get("module", ""),
            "source": result.get("source", ""),
        }
        categories[category].append(entry)
    return categories


def generate_target_profile(target, categories):
    """从分类结果生成结构化 OSINT 档案。"""
    return {
        "target": target,
        "profile_time": datetime.utcnow().isoformat() + "Z",
        "summary": {
            "domains_found": len(categories["domains"]),
            "ips_found": len(categories["ips"]),
            "emails_found": len(categories["emails"]),
            "credentials_found": len(categories["credentials"]),
            "dns_records": len(categories["dns_records"]),
            "urls_found": len(categories["urls"]),
            "hostnames_found": len(categories["hostnames"]),
            "other_findings": len(categories["other"]),
        },
        "domains": [d["data"] for d in categories["domains"][:50]],
        "ips": [d["data"] for d in categories["ips"][:50]],
        "emails": [d["data"] for d in categories["emails"][:50]],
        "leaked_credentials": len(categories["credentials"]),
        "dns_records": [d["data"] for d in categories["dns_records"][:20]],
        "data_sources": list({r["module"] for cat in categories.values() for r in cat}),
    }


def main():
    parser = argparse.ArgumentParser(description="SpiderFoot OSINT 代理")
    parser.add_argument("--target", required=True, help="扫描目标（域名、IP、电子邮件、姓名）")
    parser.add_argument("--server", default=os.environ.get("SPIDERFOOT_URL", "http://127.0.0.1:5001"),
                        help="SpiderFoot 服务器 URL")
    parser.add_argument("--use-case", choices=["all", "footprint", "investigate", "passive"],
                        default="footprint", help="扫描用途")
    parser.add_argument("--scan-name", default="", help="扫描名称（默认：自动生成）")
    parser.add_argument("--timeout", type=int, default=600, help="扫描超时时间（秒）")
    parser.add_argument("--poll-interval", type=int, default=10, help="状态轮询间隔（秒）")
    parser.add_argument("--output", default="osint_report.json", help="输出报告路径")
    parser.add_argument("--list-modules", action="store_true", help="列出可用模块并退出")
    args = parser.parse_args()

    session = get_sf_session(args.server)

    if args.list_modules:
        modules = list_modules(session)
        for m in modules:
            print(f"  {m['name']}: {m['descr']}")
        print(f"\n[+] 模块总数: {len(modules)}")
        return

    scan_name = args.scan_name or f"osint-{args.target}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
    scan_id = start_scan(session, args.target, scan_name, args.use_case)
    final_status = wait_for_scan(session, scan_id, args.poll_interval, args.timeout)

    results = get_scan_results(session, scan_id)
    print(f"[+] 从扫描中获取到 {len(results)} 条结果")

    categories = categorize_results(results)
    profile = generate_target_profile(args.target, categories)
    profile["scan_id"] = scan_id
    profile["scan_status"] = final_status
    profile["use_case"] = args.use_case

    with open(args.output, "w") as f:
        json.dump(profile, f, indent=2)
    print(f"[+] 域名: {profile['summary']['domains_found']}，IP: {profile['summary']['ips_found']}，"
          f"邮箱: {profile['summary']['emails_found']}")
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
