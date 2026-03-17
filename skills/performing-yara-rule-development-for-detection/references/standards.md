# YARA 规则开发标准（YARA Rule Development）

## 规则命名约定
- `Malware_Family_Variant`：用于特定恶意软件变种
- `APT_Group_Tool`：用于与威胁行为者关联的工具
- `Exploit_CVE_YYYY_NNNN`：用于漏洞利用载荷
- `Technique_Name`：用于通用技术检测

## 规则质量指标
| 指标 | 目标值 | 描述 |
|--------|--------|-------------|
| 真正例率（True Positive Rate） | >99% | 对已知样本的检测率 |
| 误报率（False Positive Rate） | <0.1% | 对干净文件的误匹配 |
| 扫描速度（Scan Speed） | >1000 文件/秒 | 处理性能 |
| 维护负担（Maintenance Burden） | 低 | 需要更新的频率 |

## 字符串类型参考
| 类型 | 语法 | 使用场景 |
|------|--------|----------|
| ASCII 文本 | `"text" ascii` | 纯文本字符串 |
| 宽字符文本 | `"text" wide` | UTF-16LE 编码字符串 |
| 大小写不敏感 | `"text" nocase` | 大小写可变 |
| 十六进制模式 | `{ AA BB CC }` | 字节序列 |
| 通配符十六进制 | `{ AA ?? CC }` | 单字节通配符 |
| 跳转十六进制 | `{ AA [2-4] CC }` | 可变长度间隔 |
| 正则表达式 | `/pattern/` | 复杂模式匹配 |

## MITRE ATT&CK 相关性
- T1027 — 混淆文件：规则检测加壳/编码恶意软件
- T1036 — 伪装：规则识别文件仿冒
- T1059 — 命令解释器：规则检测恶意脚本

## 参考资料
- [YARA 文档](https://yara.readthedocs.io/)
- [YARA 性能指南](https://yara.readthedocs.io/en/stable/writingrules.html)
