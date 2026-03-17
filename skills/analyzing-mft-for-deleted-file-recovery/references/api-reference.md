# API 参考：NTFS MFT 分析

## MFT 条目结构（1024 字节）
| 偏移量 | 大小 | 字段 |
|--------|------|------|
| 0 | 4 | 签名（"FILE"） |
| 18 | 2 | 序列号 |
| 20 | 2 | 第一个属性偏移量 |
| 22 | 2 | 标志（0x01=使用中，0x02=目录） |

## MFT 属性类型
| 类型 ID | 名称 | 描述 |
|---------|------|------|
| 0x10 | $STANDARD_INFORMATION | 时间戳、标志、所有者 |
| 0x20 | $ATTRIBUTE_LIST | 其他条目中的属性列表 |
| 0x30 | $FILE_NAME | 文件名和父目录引用 |
| 0x40 | $OBJECT_ID | 唯一对象标识符 |
| 0x50 | $SECURITY_DESCRIPTOR | ACL 和所有权 |
| 0x60 | $VOLUME_NAME | 卷标 |
| 0x80 | $DATA | 文件内容（驻留型或非驻留型） |
| 0x90 | $INDEX_ROOT | 目录索引根 |
| 0xA0 | $INDEX_ALLOCATION | 目录索引条目 |
| 0xB0 | $BITMAP | 索引分配位图 |

## $STANDARD_INFORMATION 时间戳
| 偏移量 | 大小 | 字段 |
|--------|------|------|
| 0 | 8 | 创建时间（FILETIME） |
| 8 | 8 | 修改时间 |
| 16 | 8 | MFT 修改时间 |
| 24 | 8 | 访问时间 |

## $FILE_NAME 结构
| 偏移量 | 大小 | 字段 |
|--------|------|------|
| 0 | 8 | 父目录引用 |
| 64 | 1 | 文件名长度（字符数） |
| 65 | 1 | 命名空间（0=POSIX，1=Win32，2=DOS） |
| 66 | 可变 | 文件名（UTF-16LE） |

## FILETIME 转换
```python
FILETIME_EPOCH = datetime(1601, 1, 1)
dt = FILETIME_EPOCH + timedelta(microseconds=filetime // 10)
```

## 工具
```bash
# 使用 FTK Imager 或原始复制提取 MFT
icat /dev/sda1 0 > $MFT
# analyzeMFT
analyzeMFT.py -f $MFT -o mft.csv
# MFTECmd (Eric Zimmerman)
MFTECmd.exe -f $MFT --csv output/
```
