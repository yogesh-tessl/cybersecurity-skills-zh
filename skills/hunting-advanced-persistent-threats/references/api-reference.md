# API 参考：猎捕高级持续性威胁

## 库

### attackcti（MITRE ATT&CK CTI 库）
- **安装**：`pip install attackcti`
- **文档**：https://attackcti.readthedocs.io/
- `attack_client()` -- 初始化 ATT&CK STIX/TAXII 客户端
- `get_groups()` -- 从 ATT&CK 获取所有威胁行为者组织
- `get_techniques_used_by_group(group)` -- 获取映射到特定组织的技术
- `get_techniques()` -- 列出所有 ATT&CK 技术
- `get_mitigations()` -- 列出所有缓解措施

### mitreattack-python（ATT&CK STIX 数据）
- **安装**：`pip install mitreattack-python`
- **文档**：https://mitreattack-python.readthedocs.io/
- `MitreAttackData(stix_filepath)` -- 加载 ATT&CK STIX bundle
- `get_groups()` -- 所有威胁组织
- `get_techniques_used_by_group(group_stix_id)` -- 每个组织的技术
- `get_attack_campaigns()` -- 已知活动

### osquery
- **文档**：https://osquery.readthedocs.io/
- `scheduled_tasks` -- Windows 计划任务表
- `processes` -- 运行进程信息
- `process_open_sockets` -- 每个进程的网络连接
- `autoexec` -- 自动启动执行点
- `file` -- 文件元数据查询

## 关键 ATT&CK 技术 ID

| ID | 名称 | 相关性 |
|----|------|--------|
| T1059 | 命令和脚本解释器 | 基于进程的猎捕 |
| T1053 | 计划任务/作业 | 持久化检测 |
| T1071 | 应用层协议 | C2 通信 |
| T1055 | 进程注入 | 内存威胁 |
| T1003 | OS 凭据转储 | 凭据盗窃 |
| T1566 | 网络钓鱼 | 初始访问向量 |
| T1218 | 签名二进制代理执行 | 防御规避 |

## Sigma 规则格式
- **规范**：https://sigmahq.io/docs/basics/rules.html
- 字段：`title`、`status`、`logsource`、`detection`、`level`
- 转换器：`sigma-cli` 转换为 Splunk SPL、Elastic EQL、Sentinel KQL

## 外部参考
- MITRE ATT&CK 组织：https://attack.mitre.org/groups/
- ATT&CK Navigator：https://mitre-attack.github.io/attack-navigator/
- Velociraptor VQL：https://docs.velociraptor.app/docs/vql/
- Zeek 文档：https://docs.zeek.org/en/current/
