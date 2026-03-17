# API 参考 — 在 CI/CD 中使用 AFL++ 实施模糊测试

## 使用的库
- **subprocess**：执行 AFL++ 工具链命令（afl-clang-fast、afl-fuzz、afl-cmin）
- **pathlib**：语料库和崩溃管理的文件系统操作

## CLI 接口

```
python agent.py compile --source target.c --output target_fuzz [--compiler afl-clang-fast]
python agent.py fuzz --binary ./target_fuzz --input seeds/ --output findings/ [--duration 300]
python agent.py triage --binary ./target_fuzz --crashes-dir findings/default/crashes/
python agent.py stats --stats-file findings/default/fuzzer_stats
```

## 核心函数

### `compile_target(source_file, output_binary, compiler)`
使用 AFL++ 插桩编译目标。设置 `AFL_HARDEN=1` 启用内存清理器。

### `run_fuzzer(binary, input_dir, output_dir, duration_seconds, memory_limit)`
以无头模式（`AFL_NO_UI=1`）运行 `afl-fuzz`，时间限制通过 `-V` 标志设置。

**设置的环境变量：**
| 变量 | 值 | 用途 |
|----------|-------|---------|
| `AFL_SKIP_CPUFREQ` | 1 | 跳过 CPU 频率检查（CI/CD） |
| `AFL_NO_UI` | 1 | CI 环境的无头模式 |
| `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES` | 1 | 崩溃目录问题时继续运行 |

### `parse_fuzzer_stats(stats_file)`
解析 AFL++ `fuzzer_stats` 文件。关键指标：`execs_per_sec`、`paths_total`、`saved_crashes`、`bitmap_cvg`。

### `triage_crashes(binary, crashes_dir)`
通过二进制文件重新运行崩溃输入并按信号（SIGSEGV、SIGABRT 等）分类。

### `minimize_corpus(binary, input_dir, output_dir, timeout)`
运行 `afl-cmin` 从语料库中删除冗余种子。

## 使用的 AFL++ 命令

| 命令 | 用途 |
|---------|---------|
| `afl-clang-fast` | 使用 LLVM 插桩编译 |
| `afl-fuzz -i <in> -o <out> -- <binary>` | 主模糊测试循环 |
| `afl-cmin -i <in> -o <out> -- <binary>` | 语料库最小化 |
| `afl-tmin -i <crash> -o <min> -- <binary>` | 测试用例最小化 |

## 依赖
必须安装 AFL++：`apt install aflplusplus` 或从源码构建。
```
pip install  # 除标准库外无需其他 Python 包
```
