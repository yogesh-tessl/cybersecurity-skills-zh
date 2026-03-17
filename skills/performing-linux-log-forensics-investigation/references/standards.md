# 标准 — Linux 日志取证（Linux Log Forensics）

## 标准
- NIST SP 800-92：计算机安全日志管理指南（Guide to Computer Security Log Management）
- NIST SP 800-86：集成取证技术指南（Guide to Integrating Forensic Techniques）
- RFC 5424：Syslog 协议（The Syslog Protocol）

## 关键日志位置
- /var/log/auth.log（Debian）或 /var/log/secure（RHEL）：认证事件
- /var/log/syslog（Debian）或 /var/log/messages（RHEL）：系统消息
- /var/log/kern.log：内核消息
- /var/log/audit/audit.log：Linux 审计框架
- /var/log/wtmp, /var/log/btmp, /var/log/lastlog：登录记录（二进制格式）

## 工具
- journalctl：Systemd 日志查询工具
- ausearch/aureport：审计日志分析
- logwatch, lnav：日志分析实用程序
