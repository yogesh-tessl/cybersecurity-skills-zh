# 证书颁发机构（Certificate Authority）配置模板

## CA 目录结构

```
pki/
  root-ca/
    private/root-ca.key
    certs/root-ca.crt
    serial.json
    index.json
  intermediate-ca/
    private/intermediate-ca.key
    certs/intermediate-ca.crt
    certs/ca-chain.crt
    certs/issued/
    crl/intermediate.crl
    serial.json
    index.json
```

## OpenSSL 配置模板（openssl.cnf）

```ini
[ca]
default_ca = CA_default

[CA_default]
dir               = ./ca
certs             = $dir/certs
new_certs_dir     = $dir/newcerts
database          = $dir/index.txt
serial            = $dir/serial
private_key       = $dir/private/ca.key
certificate       = $dir/certs/ca.crt
default_md        = sha256
default_days      = 365
policy            = policy_strict

[policy_strict]
countryName       = match
organizationName  = match
commonName        = supplied

[v3_ca]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[v3_intermediate_ca]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[server_cert]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
```

## 证书签发检查清单

- [ ] 验证 CSR 主题和 SAN 条目
- [ ] 校验密钥强度（最低 2048 位 RSA 或 P-256 ECDSA）
- [ ] 检查域名所有权或授权
- [ ] 设置适当的有效期
- [ ] 包含正确的扩展（EKU、约束）
- [ ] 使用中间 CA 签名（禁止直接使用根 CA）
- [ ] 记录到证书数据库
- [ ] 向申请方提供完整证书链
