# API 参考：检测内部威胁行为

## 风险指标权重

| 指标 | 权重 | 描述 |
|------|------|------|
| resignation_correlated | 35 | 离职通知后的活动 |
| privilege_escalation | 30 | 未授权的权限使用 |
| usb_mass_copy | 30 | 大量复制到可移动媒体 |
| mass_download | 25 | 批量文件下载/复制（>50 个文件） |
| unusual_destination | 20 | 数据发送到异常目标 |
| cloud_upload | 20 | 上传到个人云存储 |
| off_hours_access | 15 | 非工作时间（8:00-18:00）外的活动 |
| email_to_personal | 15 | 转发到个人邮箱 |

## UEBA 数据源

| 来源 | 指标 |
|------|------|
| DLP 日志 | 文件下载、USB 复制、邮件附件 |
| 代理日志 | 云存储上传、个人邮件 |
| VPN 日志 | 非工作时间访问、异常位置 |
| AD 日志 | 权限变更、组修改 |
| 终端日志 | 应用程序使用、屏幕截图 |

## Splunk SPL - 大量下载检测

```spl
index=dlp action IN ("download", "copy", "export")
| bin _time span=1h
| stats count by user, _time
| where count > 50
| sort -count
```

## Microsoft Sentinel - 非工作时间访问

```kql
SigninLogs
| where TimeGenerated between (datetime(22:00)..datetime(06:00))
| where ResultType == 0
| summarize count() by UserPrincipalName, bin(TimeGenerated, 1h)
| where count_ > 5
```

## 个人云存储域名

```python
CLOUD_STORAGE = {
    "dropbox.com", "drive.google.com",
    "onedrive.live.com", "box.com",
    "mega.nz", "wetransfer.com"
}
```

## 风险评分计算

```python
score = sum(RISK_INDICATORS[ind]["weight"] for ind in detected_indicators)
risk = "CRITICAL" if score >= 80 else "HIGH" if score >= 50 else "MEDIUM"
```

## CLI 用法

```bash
python agent.py --activity-log user_activity.jsonl
python agent.py --activity-log events.csv --download-threshold 100
```
