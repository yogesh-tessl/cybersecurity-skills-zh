#!/usr/bin/env python3
"""勒索软件响应手册自动化代理 - 自动化 SOC 勒索软件响应步骤。"""

import json
import logging
import argparse
import hashlib
from datetime import datetime

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def check_id_ransomware(sample_path):
    """将加密文件样本上传至 ID Ransomware 进行变体识别。"""
    url = "https://id-ransomware.malwarehunterteam.com/index.php"
    with open(sample_path, "rb") as f:
        files = {"sampleUpload": (sample_path, f)}
        resp = requests.post(url, files=files, timeout=60)
    logger.info("ID Ransomware 响应状态: %d", resp.status_code)
    return resp.text


def query_nomoreransom(ransomware_family):
    """在 No More Ransom Project 检查是否有可用的解密工具。"""
    url = f"https://www.nomoreransom.org/en/decryption-tools.html"
    resp = requests.get(url, timeout=30)
    if ransomware_family.lower() in resp.text.lower():
        logger.info("No More Ransom 上可能有 %s 的解密工具", ransomware_family)
        return True
    logger.info("未找到 %s 的解密工具", ransomware_family)
    return False


def query_malwarebazaar_hash(file_hash):
    """通过 SHA-256 哈希在 MalwareBazaar 查询 IOC 详情。"""
    url = "https://mb-api.abuse.ch/api/v1/"
    data = {"query": "get_info", "hash": file_hash}
    resp = requests.post(url, data=data, timeout=30)
    result = resp.json()
    if result.get("query_status") == "ok":
        sample = result["data"][0]
        logger.info(
            "MalwareBazaar 匹配: %s（家族: %s）",
            sample.get("sha256_hash"),
            sample.get("signature"),
        )
        return sample
    return None


def isolate_host_crowdstrike(api_base, token, device_id):
    """通过 CrowdStrike Falcon API 隔离被攻陷主机。"""
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    resp = requests.post(
        f"{api_base}/devices/entities/devices-actions/v2?action_name=contain",
        headers=headers,
        json={"ids": [device_id]},
        timeout=30,
    )
    resp.raise_for_status()
    logger.info("主机 %s 已通过 CrowdStrike 隔离", device_id)
    return resp.json()


def search_iocs_splunk(splunk_url, session_key, ioc_list):
    """在 Splunk 中搜索全企业范围的 IOC 匹配项。"""
    ioc_query = " OR ".join([f'"{ioc}"' for ioc in ioc_list])
    query = (
        f"search index=sysmon (EventCode=1 OR EventCode=11 OR EventCode=3) ({ioc_query}) "
        "| stats count by Computer, EventCode, Image, CommandLine | sort - count"
    )
    resp = requests.post(
        f"{splunk_url}/services/search/jobs",
        headers={"Authorization": f"Splunk {session_key}"},
        data={"search": f"search {query}", "output_mode": "json"},
        verify=False,
    )
    return resp.json()


def generate_ir_report(incident_id, variant, affected_hosts, containment_actions, iocs):
    """生成结构化的勒索软件事件响应报告。"""
    report = {
        "incident_id": incident_id,
        "timestamp": datetime.utcnow().isoformat(),
        "ransomware_variant": variant,
        "affected_hosts": affected_hosts,
        "containment_actions": containment_actions,
        "indicators_of_compromise": iocs,
        "phases": {
            "detection": "已完成",
            "containment": "已完成" if containment_actions else "待处理",
            "eradication": "待处理",
            "recovery": "待处理",
        },
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return report


def collect_iocs_from_sample(sample_path):
    """从勒索软件样本文件哈希中提取 IOC。"""
    with open(sample_path, "rb") as f:
        content = f.read()
    sha256 = hashlib.sha256(content).hexdigest()
    md5 = hashlib.md5(content).hexdigest()
    logger.info("样本 SHA-256: %s", sha256)
    logger.info("样本 MD5: %s", md5)

    bazaar_info = query_malwarebazaar_hash(sha256)
    iocs = {"sha256": sha256, "md5": md5}
    if bazaar_info:
        iocs["family"] = bazaar_info.get("signature", "unknown")
        iocs["tags"] = bazaar_info.get("tags", [])
    return iocs


def main():
    parser = argparse.ArgumentParser(description="勒索软件响应手册自动化代理")
    parser.add_argument("--incident-id", required=True, help="事件工单 ID")
    parser.add_argument("--sample", help="加密文件样本路径")
    parser.add_argument("--device-id", help="待隔离的 CrowdStrike 设备 ID")
    parser.add_argument("--cs-token", help="CrowdStrike API Bearer Token")
    parser.add_argument("--splunk-url", help="Splunk 管理 URL")
    parser.add_argument("--splunk-key", help="Splunk 会话密钥")
    parser.add_argument("--output", default="ransomware_ir_report.json")
    args = parser.parse_args()

    iocs = {}
    variant = "Unknown"
    containment_actions = []

    if args.sample:
        iocs = collect_iocs_from_sample(args.sample)
        variant = iocs.get("family", "Unknown")
        query_nomoreransom(variant)

    if args.device_id and args.cs_token:
        isolate_host_crowdstrike(
            "https://api.crowdstrike.com", args.cs_token, args.device_id
        )
        containment_actions.append(f"已通过 CrowdStrike 隔离设备 {args.device_id}")

    if args.splunk_url and args.splunk_key and iocs:
        search_iocs_splunk(args.splunk_url, args.splunk_key, [iocs.get("sha256", "")])

    report = generate_ir_report(
        args.incident_id, variant, [args.device_id] if args.device_id else [], containment_actions, iocs
    )
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    logger.info("IR 报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()
