# 标准与参考资料 - 数据外泄狩猎

## MITRE ATT&CK 数据外泄（Exfiltration，TA0010）

| 技术编号 | 名称 | 信道 |
|-----------|------|---------|
| T1041 | Exfiltration Over C2 Channel | 利用现有 C2 连接 |
| T1048.001 | Symmetric Encrypted Non-C2 | 自定义加密协议 |
| T1048.002 | Asymmetric Encrypted Non-C2 | TLS 至非 C2 服务器 |
| T1048.003 | Unencrypted/Obfuscated Non-C2 | FTP、HTTP、原始 TCP |
| T1567.001 | Exfiltration to Code Repository | GitHub、GitLab |
| T1567.002 | Exfiltration to Cloud Storage | S3、GDrive、Dropbox、OneDrive |
| T1567.003 | Exfiltration to Text Storage | Pastebin、paste.ee |
| T1567.004 | Exfiltration Over Webhook | Slack、Discord、Teams webhook |
| T1052.001 | Exfiltration Over USB | 可移动介质 |
| T1537 | Transfer Data to Cloud Account | 云到云数据外泄 |
| T1020 | Automated Exfiltration | 基于脚本的批量传输 |
| T1029 | Scheduled Transfer | 周期性小量传输 |
| T1030 | Data Transfer Size Limits | 大小受限的分阶段传输 |

## 检测阈值

| 指标 | 告警阈值 | 备注 |
|--------|----------------|-------|
| 每主机每日出站数据量 | > 30 天平均值的 2 倍 | 流量异常 |
| DNS 查询长度 | > 50 字符 | DNS 隧道指标 |
| DNS TXT 记录查询 | 每个域每小时 > 100 次 | DNS 外泄 |
| 云上传量 | 每用户每天 > 500MB | 云外泄 |
| 邮件附件大小 | 每封邮件 > 25MB | 邮件外泄 |
| 非工作时间数据传输 | 任何 > 100MB | 异常时间 |
| 向新目标传输 | 首次 > 50MB | 新目标风险 |

## 数据源

| 来源 | 事件类型 | 外泄指标 |
|--------|-----------|----------------------|
| 代理日志 | HTTP POST/PUT | 大量上传字节 |
| 防火墙 | 连接数据 | 出站字节异常 |
| DNS 服务器 | 查询日志 | 长子域名、TXT 查询 |
| 邮件网关 | 消息日志 | 附件大小、外部收件人 |
| CASB | 云活动 | 上传至个人云 |
| Sysmon Event 3 | 网络连接 | 进程级数据传输 |
| DLP | 内容检查 | 敏感数据分类 |
| USB 审计 | 可移动介质 | 设备插入 + 文件复制 |
