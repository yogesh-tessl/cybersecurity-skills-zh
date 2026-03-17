# 标准与框架参考

## MITRE ATT&CK Framework

### 矩阵结构
- **Enterprise ATT&CK**：Windows、macOS、Linux、云（AWS、Azure、GCP、SaaS、Office 365）、网络、容器
- **Mobile ATT&CK**：Android、iOS
- **ICS ATT&CK**：工业控制系统（Industrial Control Systems）

### 14 个企业战术（按杀伤链顺序）
1. **侦察（Reconnaissance）**（TA0043）：收集规划信息
2. **资源开发（Resource Development）**（TA0042）：为行动建立资源
3. **初始访问（Initial Access）**（TA0001）：获取初始立足点
4. **执行（Execution）**（TA0002）：运行对手控制的代码
5. **持久化（Persistence）**（TA0003）：在重启后维持访问
6. **权限提升（Privilege Escalation）**（TA0004）：获取更高级别权限
7. **防御规避（Defense Evasion）**（TA0005）：逃避检测
8. **凭据访问（Credential Access）**（TA0006）：窃取凭据
9. **发现（Discovery）**（TA0007）：了解环境
10. **横向移动（Lateral Movement）**（TA0008）：在环境中移动
11. **收集（Collection）**（TA0009）：收集感兴趣的数据
12. **命令与控制（Command and Control）**（TA0011）：与受害系统通信
13. **数据外泄（Exfiltration）**（TA0010）：窃取数据
14. **影响（Impact）**（TA0040）：操纵、中断或破坏系统

### 技术命名约定
- **技术（Technique）**：T[NNNN]（例如 T1059 - 命令与脚本解释器）
- **子技术（Sub-technique）**：T[NNNN].[NNN]（例如 T1059.001 - PowerShell）
- **组织（Group）**：G[NNNN]（例如 G0016 - APT29）
- **软件（Software）**：S[NNNN]（例如 S0154 - Cobalt Strike）
- **缓解措施（Mitigation）**：M[NNNN]（例如 M1049 - 防病毒/反恶意软件）

### 数据源
ATT&CK v16+ 使用结构化数据源：
- 进程：进程创建、进程访问、OS API 执行
- 文件：文件创建、文件修改、文件访问
- 网络流量：网络连接创建、网络流量流
- 命令：命令执行
- 模块：模块加载
- Windows 注册表：Windows 注册表键修改

## STIX 2.1 表示

### 攻击模式（SDO）
映射到 ATT&CK 技术：
```json
{
  "type": "attack-pattern",
  "id": "attack-pattern--uuid",
  "name": "Spearphishing Attachment",
  "external_references": [
    {"source_name": "mitre-attack", "external_id": "T1566.001"}
  ],
  "kill_chain_phases": [
    {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}
  ]
}
```

### 入侵集合（SDO）
映射到 ATT&CK 组织：
```json
{
  "type": "intrusion-set",
  "name": "APT29",
  "aliases": ["Cozy Bear", "The Dukes", "NOBELIUM"],
  "goals": ["espionage"],
  "resource_level": "government"
}
```

## ATT&CK Navigator Layer 规范

### Layer 版本 4.5 Schema
- `name`：层显示名称
- `domain`：enterprise-attack、mobile-attack、ics-attack
- `techniques[]`：技术注释数组
  - `techniqueID`：ATT&CK ID
  - `score`：数值评分（0-100）
  - `color`：十六进制颜色覆盖
  - `comment`：分析师注释
  - `enabled`：显示/隐藏技术
  - `metadata[]`：用于附加上下文的键值对

## 参考资料
- [MITRE ATT&CK 企业版](https://attack.mitre.org/matrices/enterprise/)
- [ATT&CK STIX 数据仓库](https://github.com/mitre/cti)
- [Navigator Layer 格式](https://github.com/mitre-attack/attack-navigator/blob/master/layers/LAYERFORMATv4_5.md)
- [ATT&CK 设计与理念](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf)
