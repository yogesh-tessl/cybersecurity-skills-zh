# API 参考：分析以太坊智能合约漏洞

## Slither CLI

```bash
# 基础分析
slither contracts/

# JSON 输出
slither contracts/ --json slither-report.json

# 仅运行特定检测器
slither contracts/ --detect reentrancy-eth,unprotected-upgrade

# 列出所有检测器
slither --list-detectors

# 打印合约摘要
slither contracts/ --print human-summary

# 生成继承关系图
slither contracts/ --print inheritance-graph
```

## Mythril CLI

```bash
# 分析单个合约
myth analyze contracts/Token.sol

# JSON 输出
myth analyze contracts/Token.sol -o json

# 设置执行超时时间
myth analyze contracts/Token.sol --execution-timeout 300

# 分析已部署的字节码
myth analyze --address 0x1234... --rpc infura

# 增加分析深度
myth analyze contracts/Token.sol --max-depth 50 --transaction-count 3
```

## Slither 检测器严重程度级别

| 影响 | 置信度 | 示例检测器 |
|--------|------------|-------------------|
| High | High | reentrancy-eth, suicidal, arbitrary-send-eth |
| High | Medium | controlled-delegatecall, reentrancy-no-eth |
| Medium | High | locked-ether, incorrect-equality |
| Medium | Medium | uninitialized-state, shadowing-state |
| Low | High | naming-convention, solc-version |
| Informational | High | pragma, dead-code |

## SWC 注册表（关键条目）

| SWC ID | 标题 | 工具覆盖 |
|--------|-------|---------------|
| SWC-101 | 整数溢出/下溢 | Mythril |
| SWC-104 | 未检查调用返回值 | Slither + Mythril |
| SWC-106 | 无保护的 SELFDESTRUCT | Slither + Mythril |
| SWC-107 | 重入攻击 | Slither + Mythril |
| SWC-110 | Assert 违规 | Mythril |
| SWC-112 | Delegatecall 到不可信被调用者 | Slither |
| SWC-115 | tx.origin 身份验证 | Slither |
| SWC-116 | 区块时间戳依赖 | Mythril |
| SWC-120 | 弱随机数来源 | Slither |

## 安装

```bash
# Slither（需要 solc）
pip install slither-analyzer
solc-select install 0.8.20
solc-select use 0.8.20

# Mythril
pip install mythril
```

## Slither JSON 输出结构

```json
{
  "success": true,
  "results": {
    "detectors": [{
      "check": "reentrancy-eth",
      "impact": "High",
      "confidence": "Medium",
      "description": "Reentrancy in Contract.withdraw()",
      "elements": [{"source_mapping": {"filename_short": "Contract.sol", "lines": [42, 43]}}]
    }]
  }
}
```

### 参考资料

- Slither: https://github.com/crytic/slither
- Mythril: https://github.com/Consensys/mythril
- SWC 注册表: https://swcregistry.io/
- Solidity 安全考量: https://docs.soliditylang.org/en/latest/security-considerations.html
