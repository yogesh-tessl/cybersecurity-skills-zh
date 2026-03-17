#!/usr/bin/env python3
"""
ANY.RUN 动态分析 Agent
通过 API 向 ANY.RUN 沙箱提交恶意软件样本，监控任务执行，
并获取行为分析结果，包括进程树、网络指标和 MITRE ATT&CK 映射。

支持官方 anyrun-sdk（pip install anyrun-sdk）的 SandboxConnector
以及通过 requests 进行的传统 REST API 调用。
"""

import json
import os
import sys
import time
from datetime import datetime, timezone

import requests

try:
    from anyrun.connectors import SandboxConnector
    HAS_ANYRUN_SDK = True
except ImportError:
    HAS_ANYRUN_SDK = False


ANYRUN_API_BASE = "https://api.any.run/v1"


def submit_file(filepath: str, api_key: str, os_version: str = "windows-10",
                 privacy: str = "private", timeout_seconds: int = 120) -> dict:
    """向 ANY.RUN 提交文件进行动态分析。"""
    if not os.path.exists(filepath):
        return {"error": f"文件未找到：{filepath}"}

    headers = {"Authorization": f"API-Key {api_key}"}

    with open(filepath, "rb") as f:
        files = {"file": (os.path.basename(filepath), f)}
        data = {
            "env_os": os_version,
            "env_bitness": 64,
            "env_type": "complete",
            "opt_privacy_type": privacy,
            "opt_timeout": timeout_seconds,
            "opt_network_connect": True,
            "opt_network_fakenet": False,
            "opt_network_tor": False,
        }

        resp = requests.post(
            f"{ANYRUN_API_BASE}/analysis",
            headers=headers, files=files, data=data, timeout=60,
        )

    if resp.status_code in (200, 201):
        result = resp.json()
        return {
            "task_id": result.get("data", {}).get("taskid", ""),
            "status": "submitted",
            "task_url": f"https://app.any.run/tasks/{result.get('data', {}).get('taskid', '')}",
        }

    return {"error": f"提交失败：{resp.status_code} - {resp.text[:200]}"}


def submit_url(url: str, api_key: str, os_version: str = "windows-10") -> dict:
    """向 ANY.RUN 提交 URL 进行动态分析。"""
    headers = {"Authorization": f"API-Key {api_key}"}
    data = {
        "obj_url": url,
        "env_os": os_version,
        "env_bitness": 64,
        "opt_privacy_type": "private",
        "opt_timeout": 120,
        "opt_network_connect": True,
    }

    resp = requests.post(
        f"{ANYRUN_API_BASE}/analysis",
        headers=headers, data=data, timeout=60,
    )

    if resp.status_code in (200, 201):
        result = resp.json()
        return {
            "task_id": result.get("data", {}).get("taskid", ""),
            "status": "submitted",
        }

    return {"error": f"URL 提交失败：{resp.status_code}"}


def get_task_report(task_id: str, api_key: str) -> dict:
    """获取已完成任务的完整分析报告。"""
    headers = {"Authorization": f"API-Key {api_key}"}

    resp = requests.get(
        f"{ANYRUN_API_BASE}/analysis/{task_id}",
        headers=headers, timeout=30,
    )

    if resp.status_code != 200:
        return {"error": f"报告获取失败：{resp.status_code}"}

    data = resp.json().get("data", {})

    report = {
        "task_id": task_id,
        "verdict": data.get("analysis", {}).get("scores", {}).get("verdict", {}).get("verdict", "unknown"),
        "threat_level": data.get("analysis", {}).get("scores", {}).get("verdict", {}).get("threatLevelText", ""),
        "tags": data.get("analysis", {}).get("tags", []),
    }

    processes = data.get("analysis", {}).get("processes", [])
    report["processes"] = []
    for proc in processes:
        report["processes"].append({
            "pid": proc.get("pid", 0),
            "name": proc.get("fileName", ""),
            "command_line": proc.get("commandLine", "")[:200],
            "parent_pid": proc.get("parentPID", 0),
            "is_malicious": proc.get("scores", {}).get("verdict", {}).get("isMalicious", False),
        })

    network = data.get("analysis", {}).get("network", {})
    report["network"] = {
        "dns_requests": [
            {"domain": d.get("domain", ""), "ip": d.get("ip", "")}
            for d in network.get("dnsRequests", [])
        ],
        "http_requests": [
            {"url": h.get("url", ""), "method": h.get("method", ""), "status": h.get("status", 0)}
            for h in network.get("httpRequests", [])
        ],
        "connections": [
            {"ip": c.get("ip", ""), "port": c.get("port", 0), "protocol": c.get("protocol", "")}
            for c in network.get("connections", [])
        ],
    }

    mitre = data.get("analysis", {}).get("mitre", [])
    report["mitre_techniques"] = [
        {"technique_id": m.get("id", ""), "name": m.get("name", ""), "tactic": m.get("tactic", "")}
        for m in mitre
    ]

    return report


def wait_for_completion(task_id: str, api_key: str, max_wait: int = 300) -> dict:
    """轮询任务状态直至分析完成。"""
    headers = {"Authorization": f"API-Key {api_key}"}
    start = time.time()

    while time.time() - start < max_wait:
        resp = requests.get(
            f"{ANYRUN_API_BASE}/analysis/{task_id}",
            headers=headers, timeout=30,
        )

        if resp.status_code == 200:
            status = resp.json().get("data", {}).get("analysis", {}).get("status", "")
            if status == "done":
                return {"status": "completed", "elapsed": round(time.time() - start)}
            if status == "failed":
                return {"status": "failed", "elapsed": round(time.time() - start)}

        time.sleep(15)

    return {"status": "timeout", "elapsed": max_wait}


def get_iocs_from_report(report: dict) -> dict:
    """从 ANY.RUN 分析报告中提取 IoC。"""
    iocs = {
        "domains": set(),
        "ips": set(),
        "urls": set(),
        "processes": [],
        "mitre_techniques": [],
    }

    for dns_req in report.get("network", {}).get("dns_requests", []):
        if dns_req.get("domain"):
            iocs["domains"].add(dns_req["domain"])
        if dns_req.get("ip"):
            iocs["ips"].add(dns_req["ip"])

    for http_req in report.get("network", {}).get("http_requests", []):
        if http_req.get("url"):
            iocs["urls"].add(http_req["url"])

    for conn in report.get("network", {}).get("connections", []):
        if conn.get("ip"):
            iocs["ips"].add(conn["ip"])

    for proc in report.get("processes", []):
        if proc.get("is_malicious"):
            iocs["processes"].append(proc["name"])

    iocs["mitre_techniques"] = report.get("mitre_techniques", [])
    iocs["domains"] = sorted(iocs["domains"])
    iocs["ips"] = sorted(iocs["ips"])
    iocs["urls"] = sorted(iocs["urls"])

    return iocs


def generate_report(submission: dict, report: dict, iocs: dict) -> str:
    """生成动态分析报告。"""
    lines = [
        "动态分析报告（ANY.RUN）",
        "=" * 50,
        f"日期：{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"任务 ID：{report.get('task_id', submission.get('task_id', 'N/A'))}",
        f"任务 URL：{submission.get('task_url', 'N/A')}",
        "",
        f"判定：{report.get('verdict', 'N/A')}",
        f"威胁级别：{report.get('threat_level', 'N/A')}",
        f"标签：{', '.join(report.get('tags', []))}",
        "",
        f"进程（共 {len(report.get('processes', []))} 个）：",
    ]

    for proc in report.get("processes", [])[:10]:
        mal = " [恶意]" if proc.get("is_malicious") else ""
        lines.append(f"  PID {proc['pid']}：{proc['name']}{mal}")
        if proc.get("command_line"):
            lines.append(f"    CMD：{proc['command_line'][:100]}")

    lines.extend([
        "",
        "网络 IoC：",
        f"  域名：{len(iocs.get('domains', []))} 个",
        f"  IP：{len(iocs.get('ips', []))} 个",
        f"  URL：{len(iocs.get('urls', []))} 个",
    ])

    if iocs.get("mitre_techniques"):
        lines.extend(["", "MITRE ATT&CK 技术："])
        for tech in iocs["mitre_techniques"][:10]:
            lines.append(f"  {tech['technique_id']} - {tech['name']}（{tech['tactic']}）")

    return "\n".join(lines)


def run_with_sdk(api_key: str, target: str, is_url: bool) -> dict:
    """使用官方 anyrun-sdk（SandboxConnector）（如可用）。"""
    with SandboxConnector.windows(api_key) as connector:
        if is_url:
            analysis_id = connector.run_url_analysis(target)
        else:
            analysis_id = connector.run_file_analysis(target)

        print(f"[*] SDK 分析 ID：{analysis_id}")
        for status in connector.get_task_status(analysis_id):
            print(f"[*] 状态：{status}")

        verdict = connector.get_analysis_verdict(analysis_id)
        report = connector.get_analysis_report(analysis_id)
        return {"analysis_id": analysis_id, "verdict": verdict, "report": report}


if __name__ == "__main__":
    api_key = os.getenv("ANYRUN_API_KEY", "")
    if not api_key:
        print("[!] 请设置 ANYRUN_API_KEY 环境变量")
        sys.exit(1)

    if len(sys.argv) < 2:
        print(f"用法：{sys.argv[0]} <file_or_url> [--url]")
        sys.exit(1)

    target = sys.argv[1]
    is_url = "--url" in sys.argv or target.startswith("http")

    # 优先使用官方 SDK，若不可用则回退到 REST API
    if HAS_ANYRUN_SDK:
        print("[*] 使用官方 anyrun-sdk（SandboxConnector）")
        sdk_result = run_with_sdk(api_key, target, is_url)
        print(json.dumps(sdk_result, indent=2, default=str))
        sys.exit(0)

    print("[*] 未找到 anyrun-sdk，使用 REST API 回退")

    if is_url:
        print(f"[*] 正在提交 URL：{target}")
        submission = submit_url(target, api_key)
    else:
        print(f"[*] 正在提交文件：{target}")
        submission = submit_file(target, api_key)

    if "error" in submission:
        print(f"[!] {submission['error']}")
        sys.exit(1)

    task_id = submission["task_id"]
    print(f"[*] 任务 ID：{task_id}")

    print("[*] 等待分析完成...")
    completion = wait_for_completion(task_id, api_key)
    print(f"[*] 状态：{completion['status']}（{completion.get('elapsed', 0)} 秒）")

    if completion["status"] == "completed":
        report = get_task_report(task_id, api_key)
        iocs = get_iocs_from_report(report)

        output_text = generate_report(submission, report, iocs)
        print(output_text)

        output = f"anyrun_analysis_{task_id}.json"
        with open(output, "w") as f:
            json.dump({"submission": submission, "report": report, "iocs": iocs}, f, indent=2)
        print(f"\n[*] 结果已保存到 {output}")
    else:
        print(f"[!] 分析未完成：{completion['status']}")
