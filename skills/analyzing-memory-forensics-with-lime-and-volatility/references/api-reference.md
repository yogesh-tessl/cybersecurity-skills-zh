# API 参考：使用 LiME 和 Volatility 进行内存取证分析

## LiME（Linux Memory Extractor）

```bash
# 编译 LiME 模块
cd LiME/src && make

# 采集内存（lime 格式——包含元数据）
insmod lime-$(uname -r).ko "path=/evidence/mem.lime format=lime"

# 采集内存（raw 格式）
insmod lime-$(uname -r).ko "path=/evidence/mem.raw format=raw"

# 通过网络采集
insmod lime.ko "path=tcp:4444 format=lime"
# 在取证工作站执行：nc target 4444 > mem.lime
```

## Volatility 3 Linux 插件

| 插件 | 描述 |
|--------|-------------|
| `linux.pslist` | 通过 task_struct 链表列出进程 |
| `linux.psscan` | 暴力扫描 task_struct（可发现隐藏进程） |
| `linux.bash` | 从内存中恢复 bash 命令历史 |
| `linux.sockstat` | 网络连接列表 |
| `linux.lsmod` | 已加载的内核模块 |
| `linux.malfind` | 检测注入代码 |
| `linux.check_afinfo` | 检测网络钩子（network hooking） |
| `linux.tty_check` | 检测 TTY 钩子 |
| `linux.proc.Maps` | 进程内存映射 |

## Volatility 3 命令行

```bash
vol3 -f memory.lime linux.pslist
vol3 -f memory.lime linux.bash
vol3 -f memory.lime linux.sockstat
vol3 -f memory.lime linux.malfind
vol3 -f memory.lime linux.lsmod
vol3 -f memory.lime linux.check_afinfo
```

## 隐藏进程检测

```bash
# 对比 pslist（链表遍历）与 psscan（暴力扫描）的结果
vol3 -f mem.lime linux.pslist > pslist.txt
vol3 -f mem.lime linux.psscan > psscan.txt
diff pslist.txt psscan.txt
```

### 参考资料

- LiME: https://github.com/504ensicsLabs/LiME
- Volatility 3: https://github.com/volatilityfoundation/volatility3
- Volatility 3 文档: https://volatility3.readthedocs.io/
