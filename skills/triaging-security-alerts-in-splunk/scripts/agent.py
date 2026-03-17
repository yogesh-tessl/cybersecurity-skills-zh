#!/usr/bin/env python3
"""在 Splunk Enterprise Security 中对安全告警进行分类的 Agent。"""

import splunklib.client as splunk_client
import splunklib.results as splunk_results
import json
import sys
import argparse
from datetime import datetime, timedelta


def connect_splunk(host, port, username, password):
    """连接到 Splunk Enterprise 实例。"""
    try:
        service = splunk_client.connect(
            host=host, port=port, username=username, password=password,
            autologin=True,
        )
        print(f"[*] 已连接到 Splunk {host}:{port}")
        return service
    except Exception as e:
        print(f"[-] 连接失败：{e}")
        sys.exit(1)


def get_notable_events(service, status="new", limit=50):
    """从 Splunk ES 事件审查中查询重要事件。"""
    query = f"""| `notable`
| search status="{status}"
| sort - urgency
| table _time, rule_name, src, dest, user, urgency, status, event_id
| head {limit}"""
    print(f"\n[*] 正在获取重要事件（状态={status}）...")
    job = service.jobs.create(query, exec_mode="blocking")
    results = []
    for result in splunk_results.JSONResultsReader(job.results(output_mode="json")):
        if isinstance(result, dict):
            results.append(result)
            print(f"  [{result.get('urgency', '?')}] {result.get('rule_name', '未知')} "
                  f"| src={result.get('src', 'N/A')} dest={result.get('dest', 'N/A')}")
    print(f"[*] 已获取 {len(results)} 个重要事件")
    return results


def investigate_brute_force(service, src_ip, hours=1):
    """调查来自某源 IP 的暴力破解活动。"""
    query = f"""search index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
src_ip="{src_ip}" earliest=-{hours}h latest=now
| stats count by src_ip, dest, user, status
| where count > 5
| sort - count"""
    print(f"\n[*] 正在调查来自 {src_ip} 的暴力破解活动...")
    job = service.jobs.create(query, exec_mode="blocking")
    results = []
    for result in splunk_results.JSONResultsReader(job.results(output_mode="json")):
        if isinstance(result, dict):
            results.append(result)
            print(f"  {result.get('src_ip')} -> {result.get('dest')} "
                  f"用户={result.get('user')} 次数={result.get('count')}")

    success_query = f"""search index=wineventlog sourcetype="WinEventLog:Security" EventCode=4624
src_ip="{src_ip}" earliest=-{hours}h latest=now
| stats count by src_ip, dest, user
| where count > 0"""
    success_job = service.jobs.create(success_query, exec_mode="blocking")
    for result in splunk_results.JSONResultsReader(success_job.results(output_mode="json")):
        if isinstance(result, dict):
            print(f"  [!] 成功登录：{result.get('user')} 登录到 {result.get('dest')}")
    return results


def correlate_across_sources(service, src_ip, hours=24):
    """跨多个数据源关联给定 IP 的告警。"""
    query = f"""search (index=proxy OR index=firewall OR index=dns) src="{src_ip}" earliest=-{hours}h
| stats count by index, sourcetype, action, dest_port
| sort - count"""
    print(f"\n[*] 正在为 {src_ip} 跨源关联...")
    job = service.jobs.create(query, exec_mode="blocking")
    results = []
    for result in splunk_results.JSONResultsReader(job.results(output_mode="json")):
        if isinstance(result, dict):
            results.append(result)
            print(f"  {result.get('index')}/{result.get('sourcetype')}: "
                  f"动作={result.get('action')} 端口={result.get('dest_port')} "
                  f"次数={result.get('count')}")
    return results


def check_threat_intel(service, indicator, indicator_type="ip"):
    """对照 Splunk ES 威胁情报检查指标。"""
    field_map = {"ip": "src", "domain": "url", "hash": "file_hash"}
    field = field_map.get(indicator_type, "src")
    query = f"""| `notable`
| search search_name="Threat*" {field}="{indicator}"
| lookup threat_intel_by_{indicator_type} {indicator_type} AS {field}
  OUTPUT threat_collection, threat_description, weight
| table _time, {field}, threat_collection, threat_description, weight
| where weight >= 1"""
    print(f"\n[*] 正在查询 {indicator} 的威胁情报...")
    job = service.jobs.create(query, exec_mode="blocking")
    matches = []
    for result in splunk_results.JSONResultsReader(job.results(output_mode="json")):
        if isinstance(result, dict):
            matches.append(result)
            print(f"  [!] 威胁情报匹配：{result.get('threat_collection', '未知')} "
                  f"（权重：{result.get('weight', '?')}）")
    if not matches:
        print("  [+] 无威胁情报匹配")
    return matches


def enrich_with_asset_identity(service, src_ip=None, username=None):
    """使用资产和身份上下文丰富化告警。"""
    results = {}
    if src_ip:
        query = f"""| inputlookup asset_lookup_by_cidr
| where cidrmatch(cidr, "{src_ip}")
| table cidr, category, owner, priority, lat, long"""
        print(f"\n[*] 正在丰富化 {src_ip} 的资产信息...")
        job = service.jobs.create(query, exec_mode="blocking")
        for result in splunk_results.JSONResultsReader(job.results(output_mode="json")):
            if isinstance(result, dict):
                results["asset"] = result
                print(f"  资产：{result.get('category', '未知')} "
                      f"所有者={result.get('owner', 'N/A')} 优先级={result.get('priority', 'N/A')}")

    if username:
        query = f"""| inputlookup identity_lookup_expanded
| search identity="{username}"
| table identity, first, last, department, managedBy, email"""
        print(f"[*] 正在丰富化 {username} 的身份信息...")
        job = service.jobs.create(query, exec_mode="blocking")
        for result in splunk_results.JSONResultsReader(job.results(output_mode="json")):
            if isinstance(result, dict):
                results["identity"] = result
                print(f"  用户：{result.get('first', '')} {result.get('last', '')} "
                      f"部门={result.get('department', 'N/A')}")
    return results


def get_triage_metrics(service, days=30):
    """获取分类效率指标。"""
    query = f"""| `notable`
| where status_end > 0
| eval triage_time = status_end - _time
| stats avg(triage_time) AS avg_sec, median(triage_time) AS med_sec,
        count by rule_name, status_label
| eval avg_min = round(avg_sec/60, 1)
| sort - count
| head 20
| table rule_name, status_label, count, avg_min"""
    print(f"\n[*] 正在获取分类指标（过去 {days} 天）...")
    job = service.jobs.create(query, exec_mode="blocking",
                               earliest_time=f"-{days}d", latest_time="now")
    for result in splunk_results.JSONResultsReader(job.results(output_mode="json")):
        if isinstance(result, dict):
            print(f"  {result.get('rule_name', '未知')}: "
                  f"{result.get('count', 0)} 个告警，平均分类用时：{result.get('avg_min', '?')} 分钟")


def generate_triage_report(notable, correlations, ti_matches, enrichment, output_path):
    """生成结构化分类报告。"""
    report = {
        "triage_date": datetime.now().isoformat(),
        "notable_events": notable,
        "correlations": correlations,
        "threat_intel_matches": ti_matches,
        "enrichment": enrichment,
    }
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] 分类报告已保存至 {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Splunk ES 告警分类 Agent")
    parser.add_argument("action", choices=["queue", "investigate", "correlate", "threat-intel",
                                           "enrich", "metrics", "full-triage"])
    parser.add_argument("--host", default="localhost", help="Splunk 主机")
    parser.add_argument("--port", type=int, default=8089, help="Splunk 管理端口")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", required=True)
    parser.add_argument("--src-ip", help="要调查的源 IP")
    parser.add_argument("--user", help="要丰富化的用户名")
    parser.add_argument("--indicator", help="要对照威胁情报检查的 IOC")
    parser.add_argument("--status", default="new", help="重要事件状态过滤器")
    parser.add_argument("-o", "--output", default="triage_report.json")
    args = parser.parse_args()

    service = connect_splunk(args.host, args.port, args.username, args.password)

    if args.action == "queue":
        get_notable_events(service, args.status)
    elif args.action == "investigate":
        investigate_brute_force(service, args.src_ip)
    elif args.action == "correlate":
        correlate_across_sources(service, args.src_ip)
    elif args.action == "threat-intel":
        check_threat_intel(service, args.indicator)
    elif args.action == "enrich":
        enrich_with_asset_identity(service, args.src_ip, args.user)
    elif args.action == "metrics":
        get_triage_metrics(service)
    elif args.action == "full-triage":
        notable = get_notable_events(service, args.status)
        corr = correlate_across_sources(service, args.src_ip) if args.src_ip else []
        ti = check_threat_intel(service, args.src_ip) if args.src_ip else []
        enrich = enrich_with_asset_identity(service, args.src_ip, args.user)
        generate_triage_report(notable, corr, ti, enrich, args.output)


if __name__ == "__main__":
    main()
