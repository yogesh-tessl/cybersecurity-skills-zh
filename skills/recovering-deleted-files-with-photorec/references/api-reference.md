# API 参考：使用 PhotoRec 恢复已删除文件的 Agent

## 概述

通过子进程封装 PhotoRec，用于从磁盘镜像进行取证文件恢复，并提供自动化文件编目、SHA-256 哈希（证据完整性）和分类整理功能。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| hashlib | 标准库 | SHA-256 哈希计算以保证证据完整性 |
| subprocess | 标准库 | PhotoRec 命令执行 |
| pathlib | 标准库 | 文件扩展名处理 |

## 所需外部工具

| 工具 | 用途 |
|------|------|
| photorec | 从磁盘镜像进行文件雕刻和恢复 |
| file | 文件类型识别 |

## 核心函数

### `run_photorec(image_path, output_dir, file_types, partition)`
使用可选的文件类型过滤和分区选择执行 PhotoRec。
- **超时**：14400 秒（4 小时）
- **返回**：`dict`，包含 command、returncode、output_dir

### `catalog_recovered_files(output_dir)`
按扩展名、数量和大小编目所有恢复的文件。
- **返回**：`dict`，包含 `total_files`、`total_mb`、`by_extension`

### `hash_recovered_files(output_dir, extensions)`
为恢复的文件生成 SHA-256 哈希值，可按扩展名过滤。
- **返回**：`list[dict]`，包含文件路径、sha256、大小

### `sort_recovered_files(output_dir, sorted_dir)`
将恢复文件分类整理到以下目录：documents（文档）、images（图像）、databases（数据库）、archives（压缩包）、executables（可执行文件）、email（邮件）、web（网页）、other（其他）。
- **返回**：`dict[str, int]` — 类别到文件数量的映射

### `full_recovery_pipeline(image_path, output_dir, file_types)`
端到端流水线：镜像信息 -> PhotoRec 恢复 -> 编目 -> 分类整理。

## 文件分类

| 分类 | 扩展名 |
|------|--------|
| documents（文档） | .doc, .docx, .pdf, .xls, .xlsx, .ppt, .txt, .csv |
| images（图像） | .jpg, .png, .gif, .bmp, .tiff, .svg |
| databases（数据库） | .db, .sqlite, .mdb, .sql |
| archives（压缩包） | .zip, .rar, .7z, .tar, .gz |
| executables（可执行文件） | .exe, .dll, .bat, .ps1, .sh |
| email（邮件） | .eml, .msg, .pst, .ost |

## 使用方法

```bash
python agent.py /cases/evidence.dd /cases/recovered/ jpg,pdf,doc
```
