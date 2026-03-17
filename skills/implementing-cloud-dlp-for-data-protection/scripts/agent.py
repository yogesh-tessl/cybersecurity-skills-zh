#!/usr/bin/env python3
"""使用 Google Cloud DLP 和 AWS Macie 进行敏感数据发现的云 DLP Agent。"""

import json
import sys
import argparse
from datetime import datetime

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    boto3 = None

try:
    from google.cloud import dlp_v2
except ImportError:
    dlp_v2 = None


INFO_TYPES_PII = [
    "PERSON_NAME", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SOCIAL_SECURITY_NUMBER",
    "CREDIT_CARD_NUMBER", "US_DRIVERS_LICENSE_NUMBER", "DATE_OF_BIRTH",
    "STREET_ADDRESS", "IP_ADDRESS", "PASSPORT",
]

INFO_TYPES_FINANCIAL = [
    "CREDIT_CARD_NUMBER", "IBAN_CODE", "SWIFT_CODE",
    "US_BANK_ROUTING_MICR", "US_EMPLOYER_IDENTIFICATION_NUMBER",
]

INFO_TYPES_HEALTH = [
    "US_HEALTHCARE_NPI", "US_DEA_NUMBER", "MEDICAL_RECORD_NUMBER",
]


def scan_text_with_gcp_dlp(project_id, text, info_types=None):
    """使用 Google Cloud DLP 扫描文本内容中的敏感数据。"""
    if dlp_v2 is None:
        print("[!] 请安装 google-cloud-dlp: pip install google-cloud-dlp")
        return None
    client = dlp_v2.DlpServiceClient()
    parent = f"projects/{project_id}"
    if info_types is None:
        info_types = INFO_TYPES_PII
    inspect_config = {
        "info_types": [{"name": it} for it in info_types],
        "min_likelihood": dlp_v2.Likelihood.LIKELY,
        "include_quote": True,
        "limits": {"max_findings_per_request": 50},
    }
    item = {"value": text}
    response = client.inspect_content(
        request={"parent": parent, "inspect_config": inspect_config, "item": item})
    findings = []
    for f in response.result.findings:
        findings.append({
            "info_type": f.info_type.name,
            "likelihood": dlp_v2.Likelihood(f.likelihood).name,
            "quote": f.quote[:50] + "..." if len(f.quote) > 50 else f.quote,
            "location": {"start": f.location.byte_range.start, "end": f.location.byte_range.end},
        })
    return findings


def deidentify_text_with_gcp(project_id, text, info_types=None):
    """使用掩码对文本中的敏感数据进行去标识。"""
    if dlp_v2 is None:
        return None
    client = dlp_v2.DlpServiceClient()
    parent = f"projects/{project_id}"
    if info_types is None:
        info_types = INFO_TYPES_PII
    deidentify_config = {
        "info_type_transformations": {
            "transformations": [{
                "primitive_transformation": {
                    "character_mask_config": {"masking_character": "*", "number_to_mask": 0}
                },
                "info_types": [{"name": it} for it in info_types],
            }]
        }
    }
    inspect_config = {"info_types": [{"name": it} for it in info_types]}
    item = {"value": text}
    response = client.deidentify_content(
        request={"parent": parent, "deidentify_config": deidentify_config,
                 "inspect_config": inspect_config, "item": item})
    return response.item.value


def enable_macie(region="us-east-1"):
    """启用 Amazon Macie 进行 S3 敏感数据发现。"""
    if boto3 is None:
        print("[!] 请安装 boto3: pip install boto3")
        return None
    client = boto3.client("macie2", region_name=region)
    try:
        client.enable_macie(status="ENABLED", findingPublishingFrequency="FIFTEEN_MINUTES")
        return {"status": "已启用"}
    except ClientError as e:
        if "already enabled" in str(e).lower():
            return {"status": "已启用（之前已启用）"}
        return {"error": str(e)}


def create_macie_classification_job(region, bucket_names, job_name):
    """创建 Macie 分类任务以扫描 S3 存储桶。"""
    if boto3 is None:
        return None
    client = boto3.client("macie2", region_name=region)
    try:
        resp = client.create_classification_job(
            jobType="ONE_TIME", name=job_name,
            s3JobDefinition={
                "bucketDefinitions": [{"accountId": boto3.client("sts").get_caller_identity()["Account"],
                                       "buckets": bucket_names}]
            },
            description=f"DLP 扫描：{', '.join(bucket_names)} 中的敏感数据")
        return {"job_id": resp["jobId"], "status": "已创建"}
    except ClientError as e:
        return {"error": str(e)}


def get_macie_findings(region="us-east-1", max_results=50):
    """获取敏感数据发现的 Macie 结果。"""
    if boto3 is None:
        return []
    client = boto3.client("macie2", region_name=region)
    try:
        resp = client.list_findings(
            sortCriteria={"attributeName": "severity.score", "orderBy": "DESC"},
            maxResults=max_results)
        finding_ids = resp.get("findingIds", [])
        if not finding_ids:
            return []
        details = client.get_findings(findingIds=finding_ids)
        return [{"id": f["id"], "type": f["type"], "severity": f["severity"]["score"],
                 "title": f["title"], "bucket": f.get("resourcesAffected", {}).get(
                     "s3Bucket", {}).get("name", ""),
                 "count": f.get("count", 1)}
                for f in details.get("findings", [])]
    except ClientError as e:
        return [{"error": str(e)}]


def run_dlp_report(project_id=None, region="us-east-1"):
    """生成 DLP 数据发现报告。"""
    print(f"\n{'='*60}")
    print(f"  云 DLP 数据保护报告")
    print(f"  生成时间: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    if boto3:
        print(f"--- AWS MACIE 状态 ---")
        macie_status = enable_macie(region)
        print(f"  Macie: {macie_status}")
        findings = get_macie_findings(region)
        print(f"  发现结果: {len(findings)} 条")
        for f in findings[:5]:
            print(f"  [{f.get('severity', 'N/A')}] {f.get('title', 'N/A')} - {f.get('bucket', 'N/A')}")

    if dlp_v2 and project_id:
        print(f"\n--- GCP DLP 扫描 ---")
        sample = "联系 John Doe，邮件 john@example.com，SSN 123-45-6789，CC 4111-1111-1111-1111"
        findings = scan_text_with_gcp_dlp(project_id, sample)
        if findings:
            for f in findings:
                print(f"  [{f['likelihood']}] {f['info_type']}: {f['quote']}")

    print(f"\n{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(description="云 DLP 数据保护 Agent")
    parser.add_argument("--gcp-project", help="用于 DLP API 的 GCP 项目 ID")
    parser.add_argument("--aws-region", default="us-east-1", help="用于 Macie 的 AWS 区域")
    parser.add_argument("--scan-text", help="要扫描敏感数据的文本")
    parser.add_argument("--scan-buckets", nargs="+", help="使用 Macie 扫描的 S3 存储桶名称")
    parser.add_argument("--report", action="store_true", help="生成 DLP 报告")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    if args.scan_text and args.gcp_project:
        findings = scan_text_with_gcp_dlp(args.gcp_project, args.scan_text)
        print(json.dumps(findings, indent=2))
    elif args.scan_buckets:
        result = create_macie_classification_job(args.aws_region, args.scan_buckets, "dlp-agent-scan")
        print(json.dumps(result, indent=2))
    elif args.report:
        run_dlp_report(args.gcp_project, args.aws_region)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
