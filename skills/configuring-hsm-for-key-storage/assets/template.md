# HSM 密钥存储配置模板

## HSM 选型矩阵

| HSM | FIPS 等级 | 云端 | 本地部署 | 成本 |
|-----|-----------|-------|-----------|------|
| SoftHSM2 | N/A（开发用） | N/A | 是 | 免费 |
| AWS CloudHSM | 140-2 L3 | 是 | 否 | 约 $1.60/小时 |
| Azure Dedicated HSM | 140-2 L3 | 是 | 否 | 约 $5,500/月 |
| Thales Luna | 140-2 L3 | 两者均支持 | 是 | 许可证 |
| YubiHSM 2 | 140-2 L3 | 否 | 是 | 约 $650 |

## PKCS#11 密钥属性

```
CKA_TOKEN = True          # 持久化存储
CKA_PRIVATE = True        # 需要登录
CKA_SENSITIVE = True      # 不可明文获取
CKA_EXTRACTABLE = False   # 不可导出
CKA_MODIFIABLE = False    # 不可修改属性
CKA_LABEL = "my-key"      # 可读标签
CKA_ID = <byte_string>    # 唯一标识符
```

## 密钥仪式（Key Ceremony）检查清单

- [ ] 准备带 HSM 的气隔离工作站
- [ ] 召集 M-of-N 密钥保管人（法定人数）
- [ ] 初始化 HSM 并设置 SO/User PIN
- [ ] 在 HSM 内生成根 CA 密钥（不可导出）
- [ ] 生成并签发根 CA 证书
- [ ] 导出根 CA 证书（仅公钥）
- [ ] 独立核验证书
- [ ] 将 HSM 存入物理保险库
- [ ] 在审计日志中记录仪式过程
- [ ] 分发密钥保管人令牌/智能卡
