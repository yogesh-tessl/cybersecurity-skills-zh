# API 参考：实施 GCP VPC 防火墙规则

## 库

### google-cloud-compute
- **安装**: `pip install google-cloud-compute`
- **文档**: https://cloud.google.com/python/docs/reference/compute/latest

### 关键类和方法

| 类 | 方法 | 描述 |
|----|------|------|
| `FirewallsClient` | `list(project)` | 列出所有防火墙规则 |
| `FirewallsClient` | `get(project, firewall)` | 获取规则详情 |
| `FirewallsClient` | `insert(project, firewall_resource)` | 创建规则 |
| `FirewallsClient` | `patch(project, firewall, firewall_resource)` | 更新规则 |
| `FirewallsClient` | `delete(project, firewall)` | 删除规则 |
| `NetworksClient` | `list(project)` | 列出 VPC 网络 |

### 防火墙规则对象字段
- `name` -- 规则名称（项目内唯一）
- `network` -- VPC 网络路径
- `direction` -- `INGRESS`（入站）或 `EGRESS`（出站）
- `priority` -- 0（最高）到 65535（最低）
- `allowed[]` -- 允许的协议和端口组合
- `denied[]` -- 拒绝的协议和端口组合
- `source_ranges[]` -- 入站的源 CIDR 段
- `destination_ranges[]` -- 出站的目标 CIDR 段
- `target_tags[]` -- 规则应用的网络标签
- `source_tags[]` -- 源实例标签
- `disabled` -- 布尔值，禁用规则而不删除
- `log_config.enable` -- 启用防火墙规则日志记录

## 优先级范围（最佳实践）
- 0-999：紧急/覆盖规则
- 1000-9999：组织策略
- 10000-49999：应用特定规则
- 50000-64999：默认拒绝规则
- 65534：隐含允许出站（GCP 默认）
- 65535：隐含拒绝入站（GCP 默认）

## gcloud CLI 等效命令
- `gcloud compute firewall-rules list`
- `gcloud compute firewall-rules create NAME --allow tcp:22 --source-ranges 10.0.0.0/8`
- `gcloud compute firewall-rules delete NAME`
- `gcloud compute firewall-rules update NAME --disabled`

## 分层防火墙策略
- 组织级：`compute.firewallPolicies`
- 文件夹级：通过 `compute.firewallPolicies.addAssociation` 应用
- 评估顺序：组织 > 文件夹 > VPC 规则

## 外部参考
- VPC 防火墙规则: https://cloud.google.com/vpc/docs/firewalls
- 防火墙策略: https://cloud.google.com/vpc/docs/firewall-policies
- VPC 流日志: https://cloud.google.com/vpc/docs/using-flow-logs
- Cloud Armor WAF: https://cloud.google.com/armor/docs
