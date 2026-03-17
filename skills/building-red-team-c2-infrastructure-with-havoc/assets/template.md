# Havoc C2 基础设施配置模板

## 演练详情

| 字段 | 值 |
|---|---|
| 演练 ID | RT-YYYY-XXX |
| 客户 | [组织名称] |
| 操作员 | [姓名] |
| 开始日期 | YYYY-MM-DD |
| 结束日期 | YYYY-MM-DD |
| 终止日期（Kill Date） | YYYY-MM-DD |

## 基础设施清单

### 团队服务器（Teamserver）

| 字段 | 值 |
|---|---|
| 云服务商 | [AWS/DigitalOcean/Linode] |
| IP 地址 | X.X.X.X |
| 操作系统 | Ubuntu 22.04 LTS |
| 端口 | 40056 |
| Havoc 版本 | 0.7 |
| 访问方式 | SSH Key：[密钥名称] |

### 重定向器

| 名称 | 云服务商 | IP | 域名 | SSL 证书 | 状态 |
|---|---|---|---|---|---|
| Redirector-1 | [服务商] | X.X.X.X | c2.domain.com | Let's Encrypt | 活跃 |
| Redirector-2 | [服务商] | X.X.X.X | cdn.domain2.com | Let's Encrypt | 备用 |

### 域名

| 域名 | 用途 | 注册时间 | 是否陈化 | 已分类 | SSL |
|---|---|---|---|---|---|
| c2.domain.com | 主 C2 | YYYY-MM-DD | 是（45 天） | 商业类 | 是 |
| cdn.domain2.com | 备用 C2 | YYYY-MM-DD | 是（60 天） | 技术类 | 是 |
| phish.domain3.com | 钓鱼 | YYYY-MM-DD | 是（30 天） | 未分类 | 是 |

## Havoc 配置文件

```yaml
Teamserver:
  Host: "0.0.0.0"
  Port: 40056

Operators:
  - Username: operator1
    Password: [REDACTED]
  - Username: operator2
    Password: [REDACTED]

Listeners:
  - Name: "Primary HTTPS"
    Type: HTTPS
    Host: c2.domain.com
    Port: 443
    URIs: ["/api/v2/auth", "/api/v2/status", "/content/images/gallery"]
    User-Agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    Jitter: 30%

  - Name: "SMB Pivot"
    Type: SMB
    PipeName: "\\ntsvcs"

Demon:
  Sleep: 10
  Jitter: 30
  Spawn64: "C:\\Windows\\System32\\notepad.exe"
  Spawn32: "C:\\Windows\\SysWOW64\\notepad.exe"
```

## Payload 清单

| Payload | 格式 | 监听器 | 架构 | 哈希（SHA256） | 投递方式 |
|---|---|---|---|---|---|
| stage1.bin | Shellcode | Primary HTTPS | x64 | [hash] | 自定义加载器 |
| beacon.dll | DLL | Primary HTTPS | x64 | [hash] | DLL 侧加载 |
| pivot.exe | Service EXE | SMB Pivot | x64 | [hash] | 横向移动 |

## 操作安全（OPSEC）检查清单

### 演练前
- [ ] 域名在演练开始前 30 天以上注册
- [ ] 域名已在 Bluecoat、Fortiguard、Palo Alto 中完成分类
- [ ] SSL 证书来自受信任 CA（非自签名）
- [ ] 团队服务器已加固（仅 SSH 密钥、fail2ban、UFW）
- [ ] 重定向器已过滤非 C2 流量至正常站点
- [ ] Malleable 配置文件已定制（URI、头部、User-Agent）
- [ ] Payload 已在隔离实验室中针对目标 AV/EDR 进行测试
- [ ] 所有 Payload 已配置终止日期（Kill Date）
- [ ] 操作员日志已启用并加密存储

### 演练中
- [ ] Beacon 休眠/抖动参数与当前操作阶段匹配
- [ ] 网络流量中无默认 Havoc 特征
- [ ] 后渗透工具仅在内存中加载
- [ ] Named Pipe 和服务名已随机化
- [ ] 优先使用 Token 操作而非凭据重放

### 演练后
- [ ] 所有 Demon 会话已终止
- [ ] 目标系统上所有持久化机制已清除
- [ ] 目标系统上所有 Payload 已删除
- [ ] 团队服务器日志已归档并加密
- [ ] VPS 实例已销毁
- [ ] 域名已释放或停放
- [ ] IOC 列表已提交给客户

## 应急处置

| 场景 | 处置措施 |
|---|---|
| 域名暴露 | 切换至备用重定向器 |
| 植入物被检测 | 将 Beacon 休眠延长至 24 小时，评估暴露情况 |
| 团队服务器被入侵 | 终止所有会话，轮换基础设施 |
| 客户紧急叫停 | 对所有活跃 Demon 执行 `killall` |
| 法律升级 | 联系 [法务联系人] 至 [电话] |

## 操作员通信

| 渠道 | 用途 |
|---|---|
| Signal 群组 | 实时协调 |
| 加密邮件 | 报告与文档 |
| Havoc Chat | 工具内会话协调 |
| 应急电话 | [电话号码]，用于严重问题 |
