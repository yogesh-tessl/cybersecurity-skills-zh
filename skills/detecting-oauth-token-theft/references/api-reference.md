# API 参考：检测 OAuth 令牌盗窃

## Microsoft Graph 登录日志
```bash
# 查询登录日志
curl -H "Authorization: Bearer $MS_TOKEN" \
  "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$filter=createdDateTime ge 2025-01-01&\$top=100"
```

### 登录事件字段
| 字段 | 描述 |
|------|------|
| userPrincipalName | 用户邮箱/UPN |
| ipAddress | 来源 IP 地址 |
| location.city | 地理城市 |
| location.geoCoordinates | 纬度/经度 |
| deviceDetail.deviceId | 设备标识符 |
| resourceDisplayName | 目标资源 |
| status.errorCode | 0 = 成功 |
| riskState | none、confirmedCompromised、remediated |

## Okta 系统日志 API
```bash
# 查询事件
curl -H "Authorization: SSWS $OKTA_TOKEN" \
  "https://your-org.okta.com/api/v1/logs?filter=eventType eq \"user.session.start\"&since=2025-01-01"
```

## 检测逻辑
| 检测项 | 方法 |
|--------|------|
| 不可能旅行 | Haversine 距离/时间 > 900 km/h |
| 令牌重放 | 同一用户在 5 分钟窗口内来自 3+ 个 IP |
| 新设备 | 设备 ID 不在已知设备清单中 |
| 可疑范围 | 请求了 2+ 个敏感 OAuth 范围 |

## 敏感 OAuth 范围（Microsoft）
| 范围 | 风险 |
|------|------|
| Mail.ReadWrite | 邮件访问 |
| Mail.Send | 代发邮件能力 |
| Files.ReadWrite.All | 完整文件访问 |
| Directory.ReadWrite.All | AD 修改 |
| Application.ReadWrite.All | 应用注册 |

## MITRE ATT&CK 映射
| 技术 | 描述 |
|------|------|
| T1528 | 窃取应用访问令牌 |
| T1550.001 | 应用访问令牌重用 |
| T1078.004 | 云账户 |
