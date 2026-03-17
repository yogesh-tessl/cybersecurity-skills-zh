# API 参考：使用 AFL++ 执行模糊测试

## 安装

```bash
apt install afl++                    # Ubuntu/Debian
# 或从源码构建：
git clone https://github.com/AFLplusplus/AFLplusplus && cd AFLplusplus && make all
```

## AFL++ CLI 工具

| 工具 | 描述 |
|------|------|
| `afl-cc` / `afl-clang-fast` | 编译时插桩编译器包装器 |
| `afl-fuzz` | 主模糊器——覆盖率引导变异引擎 |
| `afl-cmin` | 语料库最小化——删除冗余种子 |
| `afl-tmin` | 测试用例最小化——缩减单个输入 |
| `afl-whatsup` | 多实例活动状态摘要 |
| `afl-plot` | 生成模糊测试进度图表 |
| `afl-showmap` | 显示单个输入的覆盖率映射 |

## afl-fuzz 关键参数

| 参数 | 描述 |
|------|------|
| `-i <dir>` | 输入种子语料库目录 |
| `-o <dir>` | 输出目录（存放发现结果） |
| `-m <MB>` | 内存限制（ASAN 时使用 `none`） |
| `-t <ms>` | 每个测试用例的执行超时时间 |
| `-x <dict>` | 可选的模糊测试字典 |
| `-p <sched>` | 能量调度策略：fast、coe、explore、rare、mmopt |
| `-l <level>` | CMPLOG 插桩级别（2=变换，3=全部） |
| `-c <bin>` | 用于输入到状态的 CMPLOG 二进制 |
| `-M <name>` | 主模糊器实例（并行模式） |
| `-S <name>` | 辅助模糊器实例（并行模式） |
| `-Q` | QEMU 模式（纯二进制模糊测试） |
| `-U` | Unicorn 模式 |

## fuzzer_stats 文件字段

| 字段 | 描述 |
|------|------|
| `execs_done` | 已完成的总执行次数 |
| `execs_per_sec` | 当前执行速度 |
| `corpus_count` | 语料库中的总路径数 |
| `saved_crashes` | 发现的唯一崩溃数 |
| `saved_hangs` | 发现的唯一挂起数 |
| `stability` | 执行稳定性百分比 |
| `bitmap_cvg` | 代码覆盖率位图密度 |

## 崩溃分类工具

| 工具 | 用途 |
|------|------|
| `casr-afl` | 针对 AFL++ 的 CASR 崩溃严重性分析 |
| `afl-tmin` | 最小化崩溃输入 |
| `gdb --batch -ex run` | 在调试器下复现崩溃 |

## 外部参考

- [AFL++ 文档](https://aflplus.plus/docs/)
- [AFL++ GitHub](https://github.com/AFLplusplus/AFLplusplus)
- [CASR 崩溃分类](https://github.com/ispras/casr)
