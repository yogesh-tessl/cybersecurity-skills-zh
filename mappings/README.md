# MITRE ATT&CK Navigator 图层 - 网络安全技能库

本目录包含一个 MITRE ATT&CK Navigator 图层文件，将网络安全技能库的覆盖范围映射到 ATT&CK Enterprise 矩阵。

## 文件

| 文件 | 描述 |
|------|------|
| `attack-navigator-layer.json` | ATT&CK Navigator 图层（v4.5 格式，Enterprise ATT&CK v14） |

## 查看方式

1. 打开 [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
2. 点击 **Open Existing Layer**
3. 选择 **Upload from local** 并选择 `attack-navigator-layer.json`
4. 矩阵将以蓝色阴影显示已覆盖的技术

或者，如果此文件已公开托管，可将原始 JSON URL 粘贴到 Navigator 的 "Load from URL" 选项中。

## 覆盖统计

| 指标 | 值 |
|------|-----|
| 扫描的技能总数 | 742 |
| 引用的唯一 ATT&CK 技术数 | 218 |
| 父技术 | 94 |
| 子技术 | 124 |
| 已覆盖的战术 | 14/14 |

## 按战术分类的覆盖情况

| 战术 | 已覆盖技术数 |
|------|-------------|
| 防御规避（Defense Evasion） | 36 |
| 凭据访问（Credential Access） | 33 |
| 持久化（Persistence） | 29 |
| 初始访问（Initial Access） | 17 |
| 命令与控制（Command and Control） | 17 |
| 权限提升（Privilege Escalation） | 13 |
| 发现（Discovery） | 12 |
| 数据外泄（Exfiltration） | 12 |
| 侦察（Reconnaissance） | 11 |
| 收集（Collection） | 10 |
| 横向移动（Lateral Movement） | 9 |
| 执行（Execution） | 8 |
| 资源开发（Resource Development） | 6 |
| 影响（Impact） | 5 |

## 颜色标度

图层使用蓝色渐变表示覆盖深度：

- **浅蓝色** (`#cfe2f3`)：1-2 个技能引用此技术
- **中蓝色** (`#6fa8dc`)：3-5 个技能引用此技术
- **深蓝色** (`#3d85c6`)：6-10 个技能引用此技术
- **极深蓝色** (`#1155cc`)：11+ 个技能引用此技术

## 覆盖最多的 Top 10 技术

| 技术 | 名称 | 技能数 |
|------|------|--------|
| T1059.001 | PowerShell | 26 |
| T1055 | 进程注入（Process Injection） | 17 |
| T1053.005 | 计划任务（Scheduled Task） | 16 |
| T1566.001 | 鱼叉式钓鱼附件（Spearphishing Attachment） | 15 |
| T1558.003 | Kerberoasting | 14 |
| T1547.001 | 注册表启动项 / 启动文件夹（Registry Run Keys / Startup Folder） | 13 |
| T1078 | 有效账户（Valid Accounts） | 13 |
| T1003.006 | DCSync | 13 |
| T1071.001 | Web 协议（Web Protocols） | 12 |
| T1021.002 | SMB/Windows 管理共享 | 12 |

## 方法论

通过扫描仓库中所有 `SKILL.md` 文件中的 ATT&CK 技术 ID 模式（`T1XXX` 和 `T1XXX.XXX`）来提取技术。每个技术的评分与引用它的不同技能数成正比，归一化到 1-100 的范围。

## 图层格式

- **格式版本**：4.5
- **ATT&CK 版本**：14（Enterprise）
- **Navigator 版本**：4.9.1
- **域**：enterprise-attack

## 相关链接

- [MITRE ATT&CK 框架](https://attack.mitre.org/)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [ATT&CK Navigator GitHub](https://github.com/mitre-attack/attack-navigator)
