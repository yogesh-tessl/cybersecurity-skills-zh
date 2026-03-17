# API 参考：为零信任实现身份验证

## CISA 零信任成熟度模型 - 身份支柱

| 级别 | 描述 | 要求 |
|------|------|------|
| 传统级 | 基于密码的身份验证，静态策略 | 基本身份验证 |
| 初始级 | 已部署 MFA，基本条件访问 | 所有用户启用 MFA |
| 高级级 | 抗钓鱼 MFA，基于风险 | FIDO2，风险信号 |
| 最优级 | 持续验证，无密码 | 行为分析 |

## Azure AD 条件访问 API

```python
import requests
headers = {"Authorization": "Bearer <token>"}
policies = requests.get(
    "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies",
    headers=headers).json()
```

## FIDO2/WebAuthn 注册

```javascript
const credential = await navigator.credentials.create({
    publicKey: {
        rp: { name: "Example Corp" },
        user: { id: userId, name: email, displayName: name },
        challenge: serverChallenge,
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required" },
    }
});
```

## 条件访问信号

| 信号 | 来源 | 零信任级别 |
|------|------|----------|
| 设备合规性 | MDM/Intune | 初始级 |
| 位置/IP | 网络上下文 | 初始级 |
| 用户风险 | Identity Protection | 高级级 |
| 登录风险 | 实时分析 | 高级级 |
| 会话行为 | UEBA | 最优级 |

## Okta 身份验证策略 API

```bash
curl -X GET "https://DOMAIN.okta.com/api/v1/policies?type=ACCESS_POLICY" \
  -H "Authorization: SSWS <token>"
```

### 参考资料

- CISA 零信任成熟度模型: https://www.cisa.gov/zero-trust-maturity-model
- NIST SP 800-207: https://csrc.nist.gov/pubs/sp/800/207/final
- FIDO 联盟: https://fidoalliance.org/fido2/
