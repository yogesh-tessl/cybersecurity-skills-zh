# API 参考 — 执行硬件安全模块集成

## 使用的库
- **python-pkcs11**：用于 HSM 密码学操作的 Python PKCS#11 包装器
- **json**：审计报告的 JSON 序列化

## CLI 接口
```
python agent.py --lib /usr/lib/softhsm/libsofthsm2.so --token MyToken --pin 1234 slots
python agent.py --lib /usr/lib/softhsm/libsofthsm2.so --token MyToken --pin 1234 objects
python agent.py --lib /usr/lib/softhsm/libsofthsm2.so --token MyToken --pin 1234 gen-rsa --label mykey --bits 2048
python agent.py --lib /usr/lib/softhsm/libsofthsm2.so --token MyToken --pin 1234 gen-ec --label myec
python agent.py --lib /usr/lib/softhsm/libsofthsm2.so --token MyToken --pin 1234 sign-verify --key-label mykey
python agent.py --lib /usr/lib/softhsm/libsofthsm2.so --token MyToken --pin 1234 mechanisms
python agent.py --lib /usr/lib/softhsm/libsofthsm2.so --token MyToken --pin 1234 full
```

## 核心函数

### `load_library(lib_path)` — 加载 PKCS#11 共享库
调用 `pkcs11.lib(lib_path)` 初始化 PKCS#11 提供程序。

### `enumerate_slots(lib)` — 列出插槽和令牌信息
遍历 `lib.get_slots(token_present=True)`。返回令牌标签、制造商、型号、序列号、初始化状态和支持的机制列表。

### `list_objects(lib, token_label, pin)` — 清点存储的密钥
打开认证会话，调用 `session.get_objects()`。返回对象类、标签、密钥类型、密钥长度和对象 ID。

### `generate_rsa_keypair(lib, token_label, pin, key_label, bits)` — RSA 密钥生成
调用 `session.generate_keypair(KeyType.RSA, bits, store=True, label=key_label)`。

### `generate_ec_keypair(lib, token_label, pin, key_label)` — EC P-256 密钥生成
通过 `encode_named_curve_parameters` 为 secp256r1 创建域参数，然后调用 `ecparams.generate_keypair()`。

### `sign_and_verify(lib, token_label, pin, key_label)` — 签名测试
使用 `priv.sign(data, mechanism=Mechanism.SHA256_RSA_PKCS)` 签名。
使用 `pub.verify(data, signature, mechanism=Mechanism.SHA256_RSA_PKCS)` 验证。

### `query_mechanisms(lib, token_label)` — 算法支持审计
从插槽枚举所有机制及其最小/最大密钥大小。

### `full_audit(lib, token_label, pin)` — 全面合规报告

## PKCS#11 对象类
| 类 | 描述 |
|----|------|
| PUBLIC_KEY | RSA/EC 公钥 |
| PRIVATE_KEY | RSA/EC 私钥（不可提取）|
| SECRET_KEY | 对称密钥（AES、DES3）|
| CERTIFICATE | X.509 证书 |

## FIPS 140-2 必需机制
RSA_PKCS, SHA256_RSA_PKCS, SHA384_RSA_PKCS, SHA512_RSA_PKCS,
ECDSA, ECDSA_SHA256, AES_CBC, AES_GCM, SHA256, SHA384, SHA512

## 常用 PKCS#11 库
| HSM | 库路径 |
|-----|--------|
| SoftHSM2 | `/usr/lib/softhsm/libsofthsm2.so` |
| AWS CloudHSM | `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so` |
| YubiHSM2 | `/usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so` |
| Thales Luna | `/usr/safenet/lunaclient/lib/libCryptoki2_64.so` |

## 依赖项
- `python-pkcs11` >= 0.7.0
- 目标 HSM 的 PKCS#11 共享库
- 已用用户 PIN 初始化的令牌
