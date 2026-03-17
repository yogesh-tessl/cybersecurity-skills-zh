# 标准与参考 — 使用 Nikto 进行 Web 应用扫描（Web Application Scanning with Nikto）

## 行业标准
- **OWASP 测试指南 v4.2**：Web 应用安全测试方法论
- **NIST SP 800-115**：信息安全测试与评估技术指南
- **PCI DSS v4.0 要求 6.4**：在开发过程中应对常见编码漏洞
- **PCI DSS v4.0 要求 11.3.3**：通过 ASV 进行外部漏洞扫描

## Nikto 资源
- Nikto GitHub 仓库：https://github.com/sullo/nikto
- Nikto 文档：https://cirt.net/Nikto2
- Nikto 插件数据库：https://github.com/sullo/nikto/tree/master/plugins
- Nikto 备忘单：https://highon.coffee/blog/nikto-cheat-sheet/

## 互补 Web 扫描工具
| 工具 | 用途 | URL |
|------|---------|-----|
| OWASP ZAP | 应用层扫描 | https://www.zaproxy.org/ |
| Nuclei | 基于模板的扫描 | https://github.com/projectdiscovery/nuclei |
| testssl.sh | SSL/TLS 评估 | https://testssl.sh/ |
| Wapiti | Web 应用模糊测试器 | https://wapiti-scanner.github.io/ |
| WhatWeb | Web 技术指纹识别 | https://github.com/urbanadventurer/WhatWeb |

## Nikto 调优参考
| 代码 | 类别 | 描述 |
|------|----------|-------------|
| 0 | 文件上传 | 检测文件上传漏洞 |
| 1 | 敏感文件 | 服务器日志中常见的文件 |
| 2 | 配置错误 | 默认文件和配置错误 |
| 3 | 信息泄露 | 通过响应头/页面泄露信息 |
| 4 | 注入（XSS） | 跨站脚本和 HTML 注入 |
| 5 | 远程文件读取 | Web 根目录内的文件访问 |
| 6 | 拒绝服务（Denial of Service） | DoS 漏洞检查 |
| 7 | 远程文件读取 | 服务器范围内的文件访问 |
| 8 | 命令执行 | RCE 和远程 Shell 漏洞 |
| 9 | SQL 注入 | SQL 注入漏洞检查 |
| a | 认证绕过 | 认证绕过技术 |
| b | 软件识别 | 服务器和软件版本检测 |
| c | 远程源包含 | RFI/LFI 漏洞检查 |
| d | Web 服务 | Web 服务专项漏洞 |
| e | 管理控制台 | 管理界面发现 |
