# API 参考：为检测开发 YARA 规则

## yara-python API

| 方法 | 说明 |
|------|------|
| `yara.compile(filepath=path)` | 从文件编译规则 |
| `yara.compile(source=string)` | 从字符串编译规则 |
| `yara.compile(filepaths={ns: path})` | 带命名空间编译 |
| `rules.match(filepath=path)` | 对已编译规则扫描文件 |
| `rules.match(data=bytes)` | 在内存中扫描字节数据 |
| `rules.match(filepath, timeout=30)` | 带超时扫描 |

## Match 对象属性

| 属性 | 说明 |
|------|------|
| `match.rule` | 匹配规则的名称 |
| `match.namespace` | 规则命名空间 |
| `match.tags` | 规则标签列表 |
| `match.meta` | 规则元数据字典 |
| `match.strings` | （偏移量、标识符、数据）列表 |

## YARA 规则结构

```
rule RuleName : tag1 tag2 {
    meta:
        description = "..."
        author = "..."
        date = "2025-01-01"
        hash = "sha256_of_sample"
    strings:
        $s1 = "string" ascii
        $s2 = "wide_string" wide
        $h1 = { 4D 5A 90 00 }
        $r1 = /regex[0-9]+/
    condition:
        uint16(0) == 0x5A4D and 3 of ($s*)
}
```

## 条件运算符

| 运算符 | 说明 |
|--------|------|
| `X of ($s*)` | X 个或更多字符串匹配 |
| `all of ($s*)` | 所有字符串匹配 |
| `any of ($s*)` | 至少一个匹配 |
| `uint16(0) == 0x5A4D` | PE 文件魔术字节 |
| `filesize < 10MB` | 文件大小限制 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `yara-python` | >=4.3 | 编译和扫描 YARA 规则 |
| `hashlib` | 标准库 | 样本的 SHA256 计算 |
| `re` | 标准库 | 字符串提取 |

## 参考资料

- YARA 文档：https://yara.readthedocs.io/en/stable/
- yara-python：https://github.com/VirusTotal/yara-python
- YARA 规则仓库：https://github.com/Yara-Rules/rules
- VirusTotal 猎杀：https://www.virustotal.com/gui/hunting-overview
