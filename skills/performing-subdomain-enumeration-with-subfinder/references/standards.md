# 标准与参考 — 使用 Subfinder 进行子域名枚举（Subdomain Enumeration with Subfinder）

## 行业标准
- **OWASP 测试指南 v4.2** — OTG-INFO-004：通过子域名发现枚举 Web 服务器上的应用程序
- **PTES（渗透测试执行标准，Penetration Testing Execution Standard）** — 情报收集阶段要求全面的资产枚举
- **NIST SP 800-115** — 信息安全测试与评估技术指南，被动侦察方法
- **MITRE ATT&CK T1596** — 搜索开放技术数据库以获取目标基础设施信息

## 工具参考
- Subfinder GitHub：https://github.com/projectdiscovery/subfinder
- ProjectDiscovery 文档：https://docs.projectdiscovery.io/tools/subfinder/overview
- 证书透明度 RFC 6962：https://www.rfc-editor.org/rfc/rfc6962
- crt.sh 证书搜索：https://crt.sh/

## API 提供商文档
- Shodan API：https://developer.shodan.io/api
- Censys Search API：https://search.censys.io/api
- VirusTotal API v3：https://docs.virustotal.com/reference/overview
- SecurityTrails API：https://docs.securitytrails.com/reference
- Chaos ProjectDiscovery：https://chaos.projectdiscovery.io/

## 法规注意事项
- 被动子域名枚举不涉及主动扫描，通常在法律上是允许的
- 进行主动枚举前，务必验证范围和授权
- 漏洞赏金计划为子域名测试规定了具体范围
- 当收集的数据揭示组织结构时，可能适用 GDPR
