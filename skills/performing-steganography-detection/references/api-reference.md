# API 参考：隐写术检测 Agent

## 概述

使用 Pillow/numpy 进行 LSB 分析、尾部数据检测，以及 binwalk、zsteg 和 steghide 的子进程封装，检测图像和媒体中的隐藏数据。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| Pillow | >= 9.0 | 图像加载和像素操作 |
| numpy | >= 1.23 | 基于数组的 LSB 位提取和统计 |

## 外部工具（可选）

| 工具 | 用途 |
|------|------|
| binwalk | 嵌入文件和数据检测 |
| zsteg | PNG/BMP LSB 隐写检测 |
| steghide | 带密码的 JPEG/BMP/WAV/AU 数据提取 |

## 核心函数

### `check_trailing_data(filepath)`
检测 JPEG（FF D9）或 PNG（IEND）结束标记后附加的数据，以及嵌入的 ZIP/RAR 压缩包。
- **返回**：`dict`，包含 `trailing_bytes`、`embedded_zip`、`embedded_rar`

### `lsb_analysis(filepath)`
分析 RGB 通道的 LSB 位分布。标记 `NEAR_RANDOM`（可能存在隐写）或 `SIGNIFICANT_DEVIATION`。
- **返回**：`dict[str, dict]` - 每个通道的零值、一值、比率、异常

### `extract_lsb_data(filepath, output_path)`
提取红色通道 LSB 数据并检查已知文件签名（ZIP、PNG、JPEG、PDF、GIF）。
- **返回**：`dict`，包含 `output`、`header_hex`、`detected_format`

### `run_binwalk(filepath)`
binwalk 嵌入文件检测的子进程封装。
- **返回**：`dict`，包含 `tool` 和 `output`

### `run_zsteg(filepath)`
zsteg PNG/BMP LSB 分析的子进程封装。
- **返回**：`dict`，包含 `tool` 和 `output`

### `run_steghide_extract(filepath, passwords=None)`
使用密码列表尝试 steghide 提取。
- **默认密码**：空、password、secret、hidden、stego、test、123456
- **返回**：`list[dict]` - 包含密码和输出路径的成功提取结果

### `analyze_file(filepath, output_dir=None)`
结合所有检测方法的完整分析流水线。
- **返回**：`dict` - 包含发现列表的完整报告

## 发现类型

| 类型 | 描述 |
|------|------|
| `trailing_data` | 图像结束标记后的数据 |
| `embedded_archive` | 文件内发现 ZIP/RAR |
| `lsb_hidden_file` | LSB 数据中的已知文件格式 |
| `steghide_extraction` | 成功提取隐藏数据 |

## 使用方法

```bash
python agent.py suspect_image.png
```
