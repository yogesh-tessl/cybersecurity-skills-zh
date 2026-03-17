# 标准与参考 - 使用 Proofpoint 实现邮件沙箱

## MITRE ATT&CK 覆盖范围
- **T1566.001**：钓鱼：鱼叉式钓鱼附件（主要检测）
- **T1566.002**：钓鱼：鱼叉式钓鱼链接（URL Defense）
- **T1204.001/002**：用户执行：恶意链接/文件
- **T1059**：命令和脚本解释器（宏检测）
- **T1027**：混淆文件或信息

## NIST 指南
- **NIST SP 800-177**：可信电子邮件 - 附件安全
- **NIST SP 800-83 Rev.1**：恶意软件事件预防指南
- **NIST SP 800-53**：SI-3 恶意代码保护，SI-8 垃圾邮件保护

## Proofpoint TAP API 端点
| 端点 | 描述 |
|---|---|
| `/v2/siem/all` | SIEM 的所有威胁事件 |
| `/v2/siem/messages/blocked` | 被拦截的邮件事件 |
| `/v2/siem/messages/delivered` | 含有威胁的已投递邮件事件 |
| `/v2/siem/clicks/blocked` | 被拦截的 URL 点击事件 |
| `/v2/siem/clicks/permitted` | 被允许的 URL 点击事件 |
| `/v2/people/vap` | 高度攻击目标人员列表 |
| `/v2/campaign/{id}` | 攻击活动详情 |

## 沙箱文件类型
| 类别 | 扩展名 | 处置 |
|---|---|---|
| 可执行文件 | .exe、.dll、.scr、.com | 引爆 + 阻止 |
| Office 文档 | .doc(x/m)、.xls(x/m)、.ppt(x/m) | 引爆 |
| PDF | .pdf | 引爆 |
| 压缩包 | .zip、.rar、.7z、.tar.gz | 解压 + 引爆 |
| 脚本 | .js、.vbs、.ps1、.bat、.cmd | 阻止 |
| 磁盘镜像 | .iso、.img、.vhd | 引爆 |
