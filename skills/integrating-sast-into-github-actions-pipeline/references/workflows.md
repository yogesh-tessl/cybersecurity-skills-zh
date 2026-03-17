# 工作流程参考：在 GitHub Actions 流水线中集成 SAST（静态应用安全测试）

## 端到端 SAST 集成工作流程

```
开发者推送/PR
       │
       ▼
┌──────────────────┐
│ GitHub Actions    │
│ 触发器            │
└──────┬───────────┘
       │
       ├──────────────────────┐
       ▼                      ▼
┌──────────────┐    ┌──────────────┐
│ CodeQL 初始化 │    │ Semgrep CI   │
│ + 自动构建    │    │ + 自定义     │
│ + 分析        │    │   规则       │
└──────┬───────┘    └──────┬───────┘
       │                    │
       ▼                    ▼
┌──────────────┐    ┌──────────────┐
│ SARIF 上传   │    │ SARIF 上传   │
│（CodeQL）    │    │（Semgrep）   │
└──────┬───────┘    └──────┬───────┘
       │                    │
       └──────────┬─────────┘
                  ▼
       ┌──────────────────┐
       │ GitHub Security  │
       │ 选项卡 / 仪表盘  │
       └──────┬───────────┘
              │
              ▼
       ┌──────────────────┐
       │ 分支保护规则      │
       │ 质量门禁          │
       └──────┬───────────┘
              │
    ┌─────────┴──────────┐
    ▼                    ▼
 通过：允许合并        失败：阻止
                      + 通知开发者
```

## CodeQL 分析深度解析

### 数据库创建阶段
1. CodeQL 将源代码提取为关系数据库
2. 对于编译型语言（Java、C++、C#、Go），构建过程会被拦截
3. 对于解释型语言（Python、JavaScript、Ruby），直接解析源文件
4. 数据库捕获程序完整的 AST（抽象语法树）、数据流和控制流

### 查询执行阶段
1. 安全查询对数据库进行已知漏洞模式分析
2. 污点追踪跟踪数据从不可信来源流向危险接收点
3. 数据流分析跨方法边界追踪变量赋值
4. 结果按置信度和严重级别去重并排序

### 查询套件
- **default**：核心安全查询，高精度、低误报率
- **security-extended**：覆盖更多漏洞类型的附加查询
- **security-and-quality**：所有安全查询加代码质量检查

## Semgrep 规则编写流程

### 规则开发生命周期
1. 从近期安全事件或代码审查中识别漏洞模式
2. 使用 `pattern`、`pattern-either`、`pattern-not` 编写 Semgrep 语法规则
3. 对已知易漏洞代码和安全代码样本测试规则
4. 添加元数据：CWE ID、OWASP 分类、严重级别、修复指导
5. 通过 `.semgrep/` 目录或 Semgrep App 注册表部署
6. 监控误报率并优化模式

### 模式运算符参考
| 运算符 | 用途 |
|----------|---------|
| `pattern` | 匹配单个代码模式 |
| `pattern-either` | 匹配多个模式之一（OR）|
| `pattern-not` | 从匹配中排除特定模式 |
| `pattern-inside` | 仅匹配包含模式内部 |
| `pattern-not-inside` | 排除包含模式内部的匹配 |
| `metavariable-regex` | 用正则约束元变量值 |
| `metavariable-comparison` | 数值比较元变量值 |

## SARIF 处理流水线

### SARIF 结构
```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "Semgrep",
          "rules": []
        }
      },
      "results": [
        {
          "ruleId": "hardcoded-database-url",
          "level": "error",
          "message": { "text": "..." },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/config.py" },
                "region": { "startLine": 42 }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

## 分诊与修复工作流程

### 基于严重级别的 SLA
| 严重级别 | 分诊 SLA | 修复 SLA | 升级对象 |
|----------|-----------|-----------------|------------|
| 严重 | 1 个工作日 | 3 个工作日 | 安全负责人 + VP 工程 |
| 高 | 3 个工作日 | 10 个工作日 | 安全负责人 |
| 中 | 5 个工作日 | 30 个工作日 | 团队负责人 |
| 低 | 10 个工作日 | 90 个工作日 | 待办列表 |

### 发现状态
1. **Open（未处理）**：新发现，尚未审查
2. **Confirmed（已确认）**：发现已验证为真阳性
3. **False Positive（误报）**：发现已带理由关闭
4. **Fixed（已修复）**：修复已提交并通过重新扫描验证
5. **Won't Fix（不修复）**：已接受风险，附有书面理由和风险负责人
