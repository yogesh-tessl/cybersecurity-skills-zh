# API 参考：Autopsy 和 The Sleuth Kit (TSK)

## mmls - 分区布局

### 语法
```bash
mmls <image_file>
mmls -t dos <image_file>    # 强制使用 DOS 分区表
mmls -t gpt <image_file>    # 强制使用 GPT 分区表
```

### 输出格式
```
DOS Partition Table
Offset Sector: 0
     Slot    Start        End          Length       Description
     00:  00:00   0000002048   0001026047   0001024000   NTFS (0x07)
```

## fls - 文件列表

### 语法
```bash
fls -o <offset> <image>              # 列出根目录
fls -r -o <offset> <image>           # 递归列表
fls -rd -o <offset> <image>          # 仅显示已删除文件，递归
fls -m "/" -r -o <offset> <image>    # bodyfile 格式，用于 mactime
```

### 参数
| 参数 | 描述 |
|------|------|
| `-r` | 递归列表 |
| `-d` | 仅显示已删除条目 |
| `-D` | 仅显示目录 |
| `-m "/"` | 以挂载点的 bodyfile 格式输出 |
| `-o` | 分区扇区偏移量 |

## icat - 通过 Inode 提取文件

### 语法
```bash
icat -o <offset> <image> <inode> > recovered_file
icat -r -o <offset> <image> <inode> > file   # 恢复松弛空间
```

## istat - 文件元数据

### 语法
```bash
istat -o <offset> <image> <inode>
```

### 输出内容
- MFT 条目编号和序列号
- 文件创建、修改、访问、MFT 变更时间戳
- 文件大小和数据运行位置
- 属性列表（NTFS: $STANDARD_INFORMATION、$FILE_NAME、$DATA）

## mactime - 时间线生成

### 语法
```bash
mactime -b <bodyfile> -d > timeline.csv
mactime -b <bodyfile> -d 2024-01-15..2024-01-20 > filtered.csv
mactime -b <bodyfile> -z UTC -d > timeline_utc.csv
```

### 输出列
```
Date,Size,Type,Mode,UID,GID,Meta,File Name
```

## img_stat - 镜像信息

### 语法
```bash
img_stat <image_file>
```

## sigfind - 文件特征搜索

### 语法
```bash
sigfind -o <offset> <image> <hex_signature>
sigfind -o 2048 evidence.dd 25504446    # 查找 %PDF 头部
sigfind -o 2048 evidence.dd 504B0304    # 查找 ZIP/DOCX 头部
```

### 常用特征
| 十六进制 | 文件类型 |
|----------|---------|
| `FFD8FF` | JPEG |
| `89504E47` | PNG |
| `25504446` | PDF |
| `504B0304` | ZIP/DOCX/XLSX |
| `D0CF11E0` | OLE (DOC/XLS) |

## srch_strings - 关键词搜索

### 语法
```bash
srch_strings -a -o <offset> <image> | grep -i "keyword"
srch_strings -t d <image>    # 以十进制打印偏移量
```

## Autopsy GUI 摄取模块

| 模块 | 功能 |
|------|------|
| Recent Activity | 浏览器历史、下载记录、Cookie |
| Hash Lookup | NSRL 和已知恶意哈希匹配 |
| File Type Identification | 基于特征的文件类型检测 |
| Keyword Search | 全文内容索引 |
| Email Parser | PST/MBOX/EML 提取 |
| Extension Mismatch | 文件扩展名错误检测 |
| Embedded File Extractor | ZIP、Office、PDF 提取 |
| Encryption Detection | 加密容器识别 |
