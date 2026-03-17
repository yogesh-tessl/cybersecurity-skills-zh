# 标准与框架参考

## MITRE ATT&CK — 侦察（Reconnaissance，TA0043）

| 技术 ID | 名称 | 描述 |
|-------------|------|-------------|
| T1595.001 | 主动扫描：扫描 IP 段（Active Scanning: Scanning IP Blocks） | 扫描目标 IP 范围以发现活跃主机 |
| T1595.002 | 主动扫描：漏洞扫描（Active Scanning: Vulnerability Scanning） | 对发现的主机进行漏洞扫描 |
| T1592.001 | 收集受害者主机信息：硬件（Gather Victim Host Information: Hardware） | 识别目标硬件配置 |
| T1592.002 | 收集受害者主机信息：软件（Gather Victim Host Information: Software） | 识别已安装的软件及版本 |
| T1592.004 | 收集受害者主机信息：客户端配置（Gather Victim Host Information: Client Configurations） | 发现客户端配置 |
| T1589.001 | 收集受害者身份信息：凭据（Gather Victim Identity Information: Credentials） | 搜索暴露的凭据 |
| T1589.002 | 收集受害者身份信息：电子邮件地址（Gather Victim Identity Information: Email Addresses） | 收集电子邮件地址 |
| T1589.003 | 收集受害者身份信息：员工姓名（Gather Victim Identity Information: Employee Names） | 收集员工信息 |
| T1590.001 | 收集受害者网络信息：域属性（Gather Victim Network Information: Domain Properties） | DNS 与域名枚举 |
| T1590.002 | 收集受害者网络信息：DNS（Gather Victim Network Information: DNS） | DNS 记录收集 |
| T1590.004 | 收集受害者网络信息：网络拓扑（Gather Victim Network Information: Network Topology） | 网络架构图绘制 |
| T1590.005 | 收集受害者网络信息：IP 地址（Gather Victim Network Information: IP Addresses） | 识别目标 IP 地址 |
| T1591.001 | 收集受害者组织信息：确定物理位置（Gather Victim Org Information: Determine Physical Locations） | 物理位置映射 |
| T1591.002 | 收集受害者组织信息：业务关系（Gather Victim Org Information: Business Relationships） | 识别供应商和合作伙伴 |
| T1591.004 | 收集受害者组织信息：识别角色（Gather Victim Org Information: Identify Roles） | 组织角色映射 |
| T1593.001 | 搜索开放网站/域名：社交媒体（Search Open Websites/Domains: Social Media） | 社交媒体情报 |
| T1593.002 | 搜索开放网站/域名：搜索引擎（Search Open Websites/Domains: Search Engines） | Google 语法搜索与搜索引擎侦察 |
| T1594 | 搜索受害者自有网站（Search Victim-Owned Websites） | 分析目标网站 |
| T1596.001 | 搜索开放技术数据库：DNS/被动 DNS（Search Open Technical Databases: DNS/Passive DNS） | 被动 DNS 情报 |
| T1596.005 | 搜索开放技术数据库：扫描数据库（Search Open Technical Databases: Scan Databases） | Shodan、Censys、ZoomEye 查询 |
| T1597.001 | 搜索闭源：威胁情报厂商（Search Closed Sources: Threat Intel Vendors） | 威胁情报平台查询 |

## PTES — 情报收集（Intelligence Gathering）

### 第 1 级：被动信息收集
- WHOIS 查询
- DNS 枚举
- 搜索引擎查询
- 社交媒体分析
- 公开记录审查

### 第 2 级：半被动信息收集
- 网站分析与爬取
- 从文件中提取元数据
- 招聘信息分析
- 技术栈识别

### 第 3 级：主动信息收集
- 端口扫描
- 服务枚举
- Web 应用指纹识别
- 主动子域名暴力枚举

## OSSTMM — 信息安全测试

### 第 5 节：人员安全测试（Human Security Testing）
- 社会工程侦察
- 人员画像
- 通信渠道映射

### 第 6 节：物理安全测试（Physical Security Testing）
- 位置侦察
- 访问控制评估
- 监控分析

## NIST SP 800-115 第 3 节：审查技术
- 文档审查
- 日志审查
- 规则集审查
- 系统配置审查
- 网络嗅探（被动）
