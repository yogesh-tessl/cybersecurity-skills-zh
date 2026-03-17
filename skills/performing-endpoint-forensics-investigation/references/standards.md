# 标准与参考资料

## 主要标准

### NIST SP 800-86 - 数字取证技术集成指南
- **发布机构**：NIST
- **范围**：数字证据采集、检验和分析的取证流程

### ISO/IEC 27037 - 数字证据指南
- **发布机构**：ISO
- **范围**：数字证据的识别、采集、获取和保全

### RFC 3227 - 证据采集与存档指南
- **发布机构**：IETF
- **范围**：证据采集最佳实践，包括易失性顺序

## 合规映射

| 框架 | 要求 | 取证覆盖 |
|-----------|------------|-------------------|
| NIST 800-53 | IR-4 事件处置 | 取证调查程序 |
| NIST 800-53 | AU-10 不可否认性 | 通过哈希确保证据完整性 |
| PCI DSS 4.0 | 12.10.5 - 带取证的事件响应 | 事后取证分析 |
| HIPAA | 164.308(a)(6)(ii) - 响应与报告 | 违规行为的取证调查 |

## 工具参考

- **Volatility 3**：https://github.com/volatilityfoundation/volatility3
- **KAPE**：https://www.kroll.com/en/insights/publications/cyber/kroll-artifact-parser-extractor-kape
- **Eric Zimmerman 工具集**：https://ericzimmerman.github.io/
- **Autopsy**：https://www.autopsy.com/
- **SANS Windows 取证分析海报**：https://www.sans.org/posters/
