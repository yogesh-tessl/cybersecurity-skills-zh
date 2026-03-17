# 恶意 PDF 分析参考

## peepdf 安装

```bash
# Python 3 版本
pip install peepdf-3

# 从源码安装
git clone https://github.com/jesparza/peepdf.git
cd peepdf && pip install -r requirements.txt
```

## peepdf CLI 用法

```bash
# 基本分析（宽松模式，强制解析）
peepdf -f -l malicious.pdf

# 交互式模式
peepdf -i malicious.pdf

# 批量脚本执行
peepdf -s commands.txt malicious.pdf

# JSON 输出
peepdf -j malicious.pdf
```

## peepdf 交互式命令

| 命令 | 说明 |
|---------|-------------|
| `info` | 显示文档摘要和可疑元素 |
| `tree` | 显示对象树结构 |
| `object <id>` | 显示对象的原始内容 |
| `stream <id>` | 解码并显示流内容 |
| `rawstream <id>` | 显示原始（编码）流 |
| `js_analyse <id>` | 分析对象中的 JavaScript |
| `js_eval <id>` | 执行 JavaScript（需要 PyV8） |
| `vtcheck` | 在 VirusTotal 上检查文件哈希 |
| `extract uri` | 提取文档中的所有 URI |
| `search <string>` | 在对象中搜索字符串 |
| `offsets <id>` | 显示对象在文件中的字节偏移 |
| `metadata` | 显示文档元数据 |

## pdfid.py 用法

```bash
# 基本扫描
pdfid.py malicious.pdf

# 附加解除武装指标
pdfid.py -e malicious.pdf

# 扫描目录
pdfid.py -r /samples/
```

### pdfid 可疑关键词

| 关键词 | 风险 | 说明 |
|---------|------|-------------|
| /JS | 高 | JavaScript 对象引用 |
| /JavaScript | 高 | JavaScript 操作 |
| /OpenAction | 高 | 打开时自动执行 |
| /AA | 高 | 附加操作触发器 |
| /Launch | 严重 | 启动外部应用程序 |
| /EmbeddedFile | 高 | 嵌入文件（投放器） |
| /XFA | 高 | XML 表单架构（漏洞利用面） |
| /JBIG2Decode | 中 | 图像解码器（CVE-2009-0658） |
| /AcroForm | 中 | 交互式表单（潜在漏洞利用） |
| /ObjStm | 低 | 对象流（可隐藏对象） |
| /URI | 低 | 外部 URL 引用 |

## pdf-parser.py 用法

```bash
# 文档统计
pdf-parser.py --stats malicious.pdf

# 提取特定对象
pdf-parser.py -o 10 malicious.pdf

# 提取并解码过滤器
pdf-parser.py -o 10 -f malicious.pdf

# 将解码流转储到文件
pdf-parser.py -o 10 -f -d extracted.bin malicious.pdf

# 搜索关键词
pdf-parser.py --search "/JavaScript" malicious.pdf

# 按类型搜索
pdf-parser.py --type "/Action" malicious.pdf
```

## PDF 漏洞利用中的常见 CVE

| CVE | 组件 | 说明 |
|-----|-----------|-------------|
| CVE-2009-0658 | JBIG2 | JBIG2 解码器中的缓冲区溢出 |
| CVE-2009-4324 | Doc.media | newplayer 导致的释放后使用 |
| CVE-2010-0188 | LibTIFF | TIFF 图像处理溢出 |
| CVE-2013-0640 | XFA | XFA 中的内存损坏 |
| CVE-2017-11882 | Equation Editor | 栈缓冲区溢出 |

## Shellcode 检测模式

| 模式 | 指标 |
|---------|-----------|
| `%u9090%u9090` | NOP sled（Unicode） |
| `\x90\x90\x90` | NOP sled（十六进制） |
| `unescape()` | Shellcode 解码 |
| `String.fromCharCode` | 字符码组装 |
| `eval()` | 动态代码执行 |
| `new ActiveXObject` | COM 对象实例化 |
| `spray` 变量名 | 堆喷射技术 |

## 通过 peepdf 检查 VirusTotal

```
PPDF> vtcheck
MD5: abc123...
Detections: 45/72
```
