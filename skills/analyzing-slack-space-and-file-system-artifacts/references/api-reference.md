# API 参考：分析松弛空间和文件系统制品

## The Sleuth Kit（TSK）命令行工具

### blkls - 提取松弛空间

```bash
# 从偏移 2048 处的分区提取松弛空间
blkls -s -o 2048 evidence.dd > slack_space.raw
```

### fls - 列出文件和备用数据流

```bash
# 递归列出文件（含 ADS）
fls -r -o 2048 evidence.dd

# 过滤 ADS 条目（包含"："的行）
fls -r -o 2048 evidence.dd | grep ":"
```

### icat - 按 Inode 提取文件内容

```bash
# 提取 $MFT（inode 0）
icat -o 2048 evidence.dd 0 > MFT

# 提取 ADS 内容
icat -o 2048 evidence.dd 14523:Zone.Identifier
```

### istat - 显示 Inode 详情

```bash
istat -o 2048 evidence.dd 14523
```

## analyzeMFT（Python）

```bash
pip install analyzeMFT

analyzeMFT.py -f MFT -o mft_output.csv -c
```

## USN 日志解析

### 记录结构（USN_RECORD_V2）

| 偏移 | 大小 | 字段 |
|------|------|------|
| 0 | 4 | 记录长度 |
| 4 | 2 | 主版本号 |
| 8 | 8 | MFT 引用 |
| 16 | 8 | 父 MFT 引用 |
| 32 | 8 | 时间戳（FILETIME） |
| 40 | 4 | 原因标志 |
| 56 | 2 | 文件名长度 |
| 58 | 2 | 文件名偏移 |

### 原因标志

| 标志 | 含义 |
|------|------|
| `0x100` | FILE_CREATE（文件创建） |
| `0x200` | FILE_DELETE（文件删除） |
| `0x1000` | RENAME_OLD_NAME（重命名旧名） |
| `0x2000` | RENAME_NEW_NAME（重命名新名） |
| `0x80000000` | CLOSE（关闭） |

## bulk_extractor

```bash
bulk_extractor -o output_dir/ slack_space.raw
```

## MFTECmd（Eric Zimmerman）

```bash
MFTECmd.exe -f MFT --csv output/ --csvf mft_analysis.csv
MFTECmd.exe -f UsnJrnl_J --csv output/ --csvf usn_journal.csv
```

## foremost - 文件雕刻

```bash
foremost -t jpg,pdf,zip -i slack_space.raw -o carved_files/
```

### 参考资料

- The Sleuth Kit: https://sleuthkit.org/sleuthkit/
- analyzeMFT: https://pypi.org/project/analyzeMFT/
- MFTECmd: https://github.com/EricZimmerman/MFTECmd
- bulk_extractor: https://github.com/simsong/bulk_extractor
