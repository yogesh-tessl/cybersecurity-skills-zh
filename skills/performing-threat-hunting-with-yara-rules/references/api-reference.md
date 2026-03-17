# API 参考：使用 YARA 规则进行威胁狩猎

## yara-python 库

### 安装
```bash
pip install yara-python
```

### 编译与扫描
```python
import yara

# 从源字符串编译
rules = yara.compile(source='rule test { strings: $a = "malware" condition: $a }')

# 从文件编译
rules = yara.compile(filepath='/path/to/rules.yar')

# 从目录编译（多个文件）
rules = yara.compile(filepaths={'ns1': '/rules/rule1.yar', 'ns2': '/rules/rule2.yar'})

# 扫描文件
matches = rules.match('/path/to/suspect.exe')
for m in matches:
    print(m.rule, m.meta, m.strings, m.tags)

# 扫描数据（字节）
matches = rules.match(data=open('/path/to/file', 'rb').read())

# 带超时扫描（秒）
matches = rules.match('/path/to/file', timeout=60)
```

## YARA CLI
```bash
# 使用单条规则扫描文件
yara rule.yar suspect.exe

# 递归扫描目录
yara -r rules.yar /path/to/directory/

# 显示匹配字符串
yara -s rule.yar suspect.exe

# 显示元数据
yara -e rule.yar suspect.exe

# 将规则编译为二进制
yarac rules.yar compiled.yarc
yara compiled.yarc suspect.exe

# 按标签过滤扫描
yara -t malware rules.yar /path/
```

## YARA 规则结构
```yara
rule Example_Rule {
    meta:
        author = "analyst"
        description = "Detects example pattern"
        severity = "high"
        reference = "https://example.com"
    strings:
        $text = "suspicious_string" ascii nocase
        $hex = { 4D 5A 90 00 }
        $regex = /eval\(base64_decode/
    condition:
        uint16(0) == 0x5A4D and 2 of ($text, $hex, $regex)
}
```

## 匹配对象字段
| 字段 | 描述 |
|------|------|
| rule | 匹配的规则名称 |
| meta | 元数据键值对字典 |
| strings | (偏移量, 标识符, 数据) 元组列表 |
| tags | 规则标签列表 |
| namespace | 规则命名空间 |

## 社区规则来源
| 来源 | URL |
|------|-----|
| YARA-Rules | https://github.com/Yara-Rules/rules |
| Elastic YARA | https://github.com/elastic/protections-artifacts |
| Malpedia | https://malpedia.caad.fkie.fraunhofer.de |
| ThreatHunting Keywords | https://github.com/mthcht/ThreatHunting-Keywords-yara-rules |
