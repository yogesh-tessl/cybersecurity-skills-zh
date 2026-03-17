# API 参考：使用 FIDO2 实施无密码认证

## WebAuthn 注册流程

```javascript
// 1. 服务器生成挑战值
const options = await navigator.credentials.create({
  publicKey: {
    challenge: new Uint8Array(32),
    rp: { name: "Example Corp", id: "example.com" },
    user: { id: userId, name: "user@example.com", displayName: "User" },
    pubKeyCredParams: [
      { type: "public-key", alg: -7 },   // ES256
      { type: "public-key", alg: -257 }, // RS256
    ],
    authenticatorSelection: {
      authenticatorAttachment: "platform",  // 或 "cross-platform"
      residentKey: "required",              // 用于 Passkey
      userVerification: "required",
    },
    attestation: "direct",
  }
});
```

## WebAuthn 认证流程

```javascript
const assertion = await navigator.credentials.get({
  publicKey: {
    challenge: serverChallenge,
    rpId: "example.com",
    allowCredentials: [],  // 可发现凭据（Passkey）时留空
    userVerification: "required",
  }
});
```

## python-fido2 服务器库

```python
from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity

rp = PublicKeyCredentialRpEntity(id="example.com", name="Example")
server = Fido2Server(rp)

# 注册
registration_data, state = server.register_begin(user, credentials)
auth_data = server.register_complete(state, response)

# 认证
request_data, state = server.authenticate_begin(credentials)
server.authenticate_complete(state, credentials, credential_id, client_data, auth_data, signature)
```

## FIDO2 认证器类型

| 类型 | 示例 | 连接方式 | Passkey 支持 |
|------|---------|------------|-----------------|
| 平台认证器 | Windows Hello、Touch ID | platform | 是 |
| 漫游认证器 | YubiKey、Titan Key | cross-platform | 是（FIDO2） |
| 软件认证器 | 1Password、iCloud Keychain | platform | 是 |

## COSE 算法标识符

| COSE ID | 算法 | 用途 |
|---------|-----------|-----|
| -7 | ES256 (P-256) | FIDO2 首选 |
| -257 | RS256 | 旧式兼容性 |
| -8 | EdDSA (Ed25519) | 强度高、密钥紧凑 |
| -35 | ES384 (P-384) | 更高安全级别 |

## NIST SP 800-63B AAL 级别

| 级别 | 要求 | FIDO2 映射 |
|-------|-------------|---------------|
| AAL1 | 单因素 | 不适用 |
| AAL2 | 双因素 | FIDO2 + PIN/生物特征 |
| AAL3 | 硬件加密 + 抗验证方仿冒 | FIDO2 硬件密钥 |

## Azure AD FIDO2 配置

```powershell
# 在 Azure AD 中启用 FIDO2
Set-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
  -AuthenticationMethodConfigurationId "fido2" `
  -State "enabled" `
  -AdditionalProperties @{
    isSelfServiceRegistrationAllowed = $true
    isAttestationEnforced = $true
  }
```

### 参考资料

- WebAuthn 规范: https://www.w3.org/TR/webauthn-3/
- FIDO 联盟: https://fidoalliance.org/specifications/
- NIST SP 800-63B: https://pages.nist.gov/800-63-3/sp800-63b.html
- python-fido2: https://github.com/Yubico/python-fido2
