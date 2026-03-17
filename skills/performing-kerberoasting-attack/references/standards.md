# 标准与框架参考

## MITRE ATT&CK — 凭据访问（Credential Access，TA0006）

| 技术 ID | 名称 | 描述 |
|-------------|------|-------------|
| T1558.003 | 窃取或伪造 Kerberos 票据：Kerberoasting（Steal or Forge Kerberos Tickets: Kerberoasting） | 请求 SPN 账户的 TGS 票据并离线破解 |
| T1558 | 窃取或伪造 Kerberos 票据（Steal or Forge Kerberos Tickets） | Kerberos 攻击父技术 |

## MITRE ATT&CK — 发现（Discovery，TA0007）

| 技术 ID | 名称 | 描述 |
|-------------|------|-------------|
| T1087.002 | 账户发现：域账户（Account Discovery: Domain Account） | 枚举具有 SPN 的域账户 |
| T1069.002 | 权限组发现：域组（Permission Groups Discovery: Domain Groups） | 识别 SPN 账户的组成员关系 |

## Kerberos 认证协议

### 正常 TGS 请求流程
1. 客户端向 KDC（域控制器）提交 TGT
2. KDC 验证 TGT 并颁发 TGS 票据
3. TGS 票据使用目标服务账户的长期密钥（NTLM 哈希）加密
4. 客户端向目标服务提交 TGS
5. 服务解密票据并验证 PAC

### Kerberoasting 利用过程
1. 任意域用户均可为任意 SPN 请求 TGS
2. TGS 使用服务账户密码哈希加密
3. RC4 加密（etype 23）直接使用 NTLM 哈希
4. AES 加密（etype 17/18）破解难度更高，但仍可行
5. 破解在离线状态下进行，不产生登录失败事件

## 加密类型

| Etype | 算法 | Hashcat 模式 | 破解难度 |
|-------|-----------|-------------|-----------------|
| 23 | RC4-HMAC (NTLM) | 13100 | 最易 |
| 17 | AES128-CTS-HMAC-SHA1 | 19700 | 难 |
| 18 | AES256-CTS-HMAC-SHA1 | 19800 | 最难 |

## NIST SP 800-63B — 认证指南
- 建议密码最短 8 个字符
- 服务账户应使用 25 个字符以上的密码
- 托管服务账户（MSA/gMSA）自动轮换密码

## CIS Benchmark — Kerberos 配置
- 确保"网络安全：配置 Kerberos 允许的加密类型"排除 RC4
- 监控事件 ID 4769，检测异常服务票据请求
- 对服务账户实施仅 AES 加密
- 尽可能使用组托管服务账户（Group Managed Service Accounts）

## 检测参考

| 事件 ID | 描述 | 相关性 |
|----------|-------------|-----------|
| 4769 | Kerberos 服务票据操作 | TGS 请求及 etype |
| 4770 | Kerberos 服务票据续期 | 票据续期 |
| 4768 | Kerberos 认证票据（TGT） | 初始认证 |

### Sigma 规则参考
```yaml
title: Kerberoasting Activity
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
    ServiceName: '*$'
  filter:
    ServiceName: 'krbtgt'
  condition: selection and not filter
```
