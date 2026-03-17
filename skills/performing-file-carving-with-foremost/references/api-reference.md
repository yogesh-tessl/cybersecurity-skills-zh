# API 参考：使用 Foremost 执行文件雕刻

## Foremost CLI

| 命令 | 描述 |
|------|------|
| `foremost -t <types> -i <image> -o <output>` | 从镜像中雕刻指定类型的文件 |
| `foremost -c <config> -i <image> -o <output>` | 使用自定义配置文件进行雕刻 |
| `foremost -v -t all -i <image> -o <output>` | 以详细模式雕刻所有支持的类型 |

## Foremost 选项

| 参数 | 描述 |
|------|------|
| `-t` | 要雕刻的文件类型（jpg、png、pdf、doc、all） |
| `-i` | 输入磁盘镜像路径 |
| `-o` | 雕刻文件的输出目录 |
| `-c` | 自定义 foremost.conf 路径 |
| `-v` | 显示详细进度的详细模式 |

## Scalpel CLI

| 命令 | 描述 |
|------|------|
| `scalpel -c <config> -o <output> <image>` | 使用配置文件进行高性能雕刻 |

## foremost.conf 格式

```
# 扩展名  区分大小写  最大大小  文件头  文件尾
jpg    y    200000    \xff\xd8\xff    \xff\xd9
pdf    y    5000000   %PDF           %%EOF
```

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | 标准库 | 执行 foremost/scalpel 命令 |
| `hashlib` | 标准库 | SHA-256 哈希用于证据完整性验证 |
| `pathlib` | 标准库 | 遍历雕刻输出的文件系统 |

## 参考资料

- Foremost 源码: https://foremost.sourceforge.net/
- Scalpel 仓库: https://github.com/sleuthkit/scalpel
- Sleuth Kit（blkls、mmls）: https://sleuthkit.org/
- 文件签名数据库: https://www.garykessler.net/library/file_sigs.html
