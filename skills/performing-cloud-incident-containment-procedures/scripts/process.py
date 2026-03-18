"""
云事件响应（Incident Response）遏制自动化脚本
提供适用于 AWS、Azure 和 GCP 环境的遏制程序。
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path


class CloudContainmentManager:
    """跨 AWS、Azure 和 GCP 管理云事件遏制。"""

    def __init__(self, output_dir="cloud_containment_results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.actions_log = []
        self.contained_resources = []

    def log_action(self, platform, action, resource, status, details=""):
        """记录遏制操作以供审计追踪。"""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "platform": platform,
            "action": action,
            "resource": resource,
            "status": status,
            "details": details,
        }
        self.actions_log.append(entry)
        print(f"[{platform}] {action}: {resource} -> {status}")

    def generate_aws_containment_commands(self, incident_type, resource_details):
        """根据事件类型生成 AWS CLI 遏制命令。"""
        commands = []

        if incident_type == "credential_compromise":
            user = resource_details.get("username", "UNKNOWN")
            commands.extend([
                {
                    "step": 1,
                    "description": "禁用所有访问密钥",
                    "command": f"aws iam list-access-keys --user-name {user} --query 'AccessKeyMetadata[].AccessKeyId' --output text | xargs -I {{}} aws iam update-access-key --user-name {user} --access-key-id {{}} --status Inactive",
                },
                {
                    "step": 2,
                    "description": "附加全部拒绝策略",
                    "command": f'aws iam put-user-policy --user-name {user} --policy-name EmergencyDenyAll --policy-document \'{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Action":"*","Resource":"*"}}]}}\'',
                },
                {
                    "step": 3,
                    "description": "删除控制台密码",
                    "command": f"aws iam delete-login-profile --user-name {user}",
                },
                {
                    "step": 4,
                    "description": "停用 MFA 设备",
                    "command": f"aws iam list-mfa-devices --user-name {user}",
                },
            ])

        elif incident_type == "ec2_compromise":
            instance_id = resource_details.get("instance_id", "i-UNKNOWN")
            vpc_id = resource_details.get("vpc_id", "vpc-UNKNOWN")
            volume_ids = resource_details.get("volume_ids", [])

            commands.extend([
                {
                    "step": 1,
                    "description": "为所有卷创建取证快照",
                    "command": " && ".join([
                        f'aws ec2 create-snapshot --volume-id {vol} --description "Forensic-IR-$(date +%Y%m%d)" --tag-specifications \'ResourceType=snapshot,Tags=[{{Key=IR-Case,Value=active}}]\''
                        for vol in volume_ids
                    ]) if volume_ids else f"aws ec2 describe-instance-attribute --instance-id {instance_id} --attribute blockDeviceMapping",
                },
                {
                    "step": 2,
                    "description": "创建隔离安全组",
                    "command": f"aws ec2 create-security-group --group-name quarantine-$(date +%s) --description 'IR Quarantine' --vpc-id {vpc_id}",
                },
                {
                    "step": 3,
                    "description": "从隔离安全组中移除默认出站规则",
                    "command": "aws ec2 revoke-security-group-egress --group-id SG_ID --ip-permissions '[{\"IpProtocol\":\"-1\",\"FromPort\":-1,\"ToPort\":-1,\"IpRanges\":[{\"CidrIp\":\"0.0.0.0/0\"}]}]'",
                },
                {
                    "step": 4,
                    "description": "将隔离安全组应用到实例",
                    "command": f"aws ec2 modify-instance-attribute --instance-id {instance_id} --groups SG_ID",
                },
                {
                    "step": 5,
                    "description": "将实例标记为已遏制",
                    "command": f"aws ec2 create-tags --resources {instance_id} --tags Key=IR-Status,Value=Contained Key=IR-Date,Value=$(date +%Y%m%d)",
                },
            ])

        elif incident_type == "s3_exposure":
            bucket = resource_details.get("bucket_name", "UNKNOWN")
            commands.extend([
                {
                    "step": 1,
                    "description": "阻止所有公开访问",
                    "command": f"aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                },
                {
                    "step": 2,
                    "description": "启用版本控制以保全证据",
                    "command": f"aws s3api put-bucket-versioning --bucket {bucket} --versioning-configuration Status=Enabled",
                },
                {
                    "step": 3,
                    "description": "启用服务器访问日志",
                    "command": f"aws s3api put-bucket-logging --bucket {bucket} --bucket-logging-status '{{\"LoggingEnabled\":{{\"TargetBucket\":\"ir-logs-bucket\",\"TargetPrefix\":\"{bucket}/\"}}}}'",
                },
            ])

        elif incident_type == "lambda_compromise":
            function_name = resource_details.get("function_name", "UNKNOWN")
            commands.extend([
                {
                    "step": 1,
                    "description": "停止函数调用",
                    "command": f"aws lambda put-function-concurrency --function-name {function_name} --reserved-concurrent-executions 0",
                },
                {
                    "step": 2,
                    "description": "移除事件源映射",
                    "command": f"aws lambda list-event-source-mappings --function-name {function_name}",
                },
                {
                    "step": 3,
                    "description": "捕获函数配置",
                    "command": f"aws lambda get-function --function-name {function_name} > lambda_evidence_{function_name}.json",
                },
            ])

        return commands

    def generate_azure_containment_commands(self, incident_type, resource_details):
        """生成 Azure CLI/PowerShell 遏制命令。"""
        commands = []

        if incident_type == "identity_compromise":
            user_id = resource_details.get("user_id", "UNKNOWN")
            commands.extend([
                {
                    "step": 1,
                    "description": "吊销所有刷新令牌",
                    "command": f"az rest --method POST --url 'https://graph.microsoft.com/v1.0/users/{user_id}/revokeSignInSessions'",
                },
                {
                    "step": 2,
                    "description": "禁用用户账户",
                    "command": f"az ad user update --id {user_id} --account-enabled false",
                },
                {
                    "step": 3,
                    "description": "强制下次登录时重置密码",
                    "command": f"az ad user update --id {user_id} --force-change-password-next-sign-in true",
                },
            ])

        elif incident_type == "vm_compromise":
            vm_name = resource_details.get("vm_name", "UNKNOWN")
            rg = resource_details.get("resource_group", "UNKNOWN")
            commands.extend([
                {
                    "step": 1,
                    "description": "创建磁盘快照",
                    "command": f"az snapshot create -g {rg} -n forensic-snap-$(date +%s) --source $(az vm show -g {rg} -n {vm_name} --query 'storageProfile.osDisk.managedDisk.id' -o tsv)",
                },
                {
                    "step": 2,
                    "description": "创建隔离 NSG",
                    "command": f"az network nsg create -g {rg} -n quarantine-nsg",
                },
                {
                    "step": 3,
                    "description": "添加拒绝所有入站规则",
                    "command": f"az network nsg rule create -g {rg} --nsg-name quarantine-nsg -n DenyAllInbound --priority 100 --direction Inbound --access Deny --protocol '*' --source-address-prefix '*' --destination-address-prefix '*'",
                },
                {
                    "step": 4,
                    "description": "添加拒绝所有出站规则",
                    "command": f"az network nsg rule create -g {rg} --nsg-name quarantine-nsg -n DenyAllOutbound --priority 100 --direction Outbound --access Deny --protocol '*' --source-address-prefix '*' --destination-address-prefix '*'",
                },
            ])

        return commands

    def generate_containment_playbook(self, case_id, platform, incident_type, resource_details):
        """生成完整的遏制响应手册（Playbook）。"""
        if platform == "aws":
            commands = self.generate_aws_containment_commands(incident_type, resource_details)
        elif platform == "azure":
            commands = self.generate_azure_containment_commands(incident_type, resource_details)
        else:
            commands = []

        playbook = {
            "case_id": case_id,
            "platform": platform,
            "incident_type": incident_type,
            "generated": datetime.now(timezone.utc).isoformat(),
            "resource_details": resource_details,
            "pre_containment_checklist": [
                "确认事件属实（非误报）",
                "通知事件指挥官",
                "遏制前先创建取证快照/备份",
                "记录受影响资源的当前状态",
                "确认 IR 团队的应急凭据",
            ],
            "containment_commands": commands,
            "post_containment_checklist": [
                "验证遏制是否有效（测试连通性）",
                "确认取证证据已保全",
                "在事件工单中更新遏制操作",
                "向利益相关方通报遏制状态",
                "开始制定根除计划",
            ],
        }

        playbook_file = self.output_dir / f"containment_playbook_{case_id}.json"
        with open(playbook_file, "w") as f:
            json.dump(playbook, f, indent=2)

        print(f"[+] 遏制响应手册已生成: {playbook_file}")
        print(f"    平台: {platform}")
        print(f"    类型: {incident_type}")
        print(f"    步骤数: {len(commands)}")
        return playbook

    def generate_report(self):
        """生成遏制操作报告。"""
        report = {
            "title": "云事件遏制报告",
            "generated": datetime.now(timezone.utc).isoformat(),
            "actions_taken": self.actions_log,
            "resources_contained": self.contained_resources,
            "total_actions": len(self.actions_log),
        }

        report_file = self.output_dir / "containment_report.json"
        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)

        print(f"[+] 遏制报告: {report_file}")
        return report


def main():
    import argparse

    parser = argparse.ArgumentParser(description="云事件遏制工具")
    parser.add_argument("--platform", choices=["aws", "azure", "gcp"], required=True)
    parser.add_argument("--incident-type", choices=[
        "credential_compromise", "ec2_compromise", "s3_exposure",
        "lambda_compromise", "identity_compromise", "vm_compromise",
    ], required=True)
    parser.add_argument("--case-id", default="IR-2025-001")
    parser.add_argument("--resource-json", help="包含资源详情的 JSON 文件")
    parser.add_argument("-o", "--output", default="cloud_containment_results")

    args = parser.parse_args()

    resource_details = {}
    if args.resource_json:
        with open(args.resource_json) as f:
            resource_details = json.load(f)

    manager = CloudContainmentManager(output_dir=args.output)
    manager.generate_containment_playbook(
        args.case_id, args.platform, args.incident_type, resource_details
    )


if __name__ == "__main__":
    main()
