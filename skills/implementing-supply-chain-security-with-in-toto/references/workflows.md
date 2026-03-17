# 工作流程 - 使用 in-toto 实现供应链安全

## 实施工作流程

### 阶段 1：布局设计
1. 绘制 CI/CD 流水线步骤（源码、构建、测试、扫描、打包、推送）
2. 确定每个步骤的功能执行者（functionary）（CI Runner、扫描器、审核人）
3. 定义步骤间的制品流转关系（输入/输出内容）
4. 为每个功能执行者生成签名密钥
5. 创建并签署供应链布局文件

### 阶段 2：流水线集成
1. 用 `in-toto-run` 包装每个 CI/CD 步骤，生成链接元数据
2. 配置密钥管理（Vault、KMS 或 Sigstore 无密钥签名）
3. 将链接元数据与构建制品一同存储
4. 在流水线末尾推送镜像前验证供应链完整性
5. 通过 cosign 将证明（attestation）附加到容器镜像

### 阶段 3：部署验证
1. 部署准入 Webhook 进行 in-toto 验证
2. 配置策略引擎以要求有效的证明链
3. 使用已知正常和已知异常的证明链进行测试
4. 启用强制模式以阻止未经验证的镜像
5. 监控验证失败情况并对异常发出告警

## CI/CD 流水线集成

### GitHub Actions 示例
```yaml
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - name: Record checkout step
        run: |
          in-toto-run --step-name checkout \
            --key ${{ secrets.BUILDER_KEY }} \
            --products Dockerfile src/* \
            -- echo "checkout complete"
      - name: Build and record
        run: |
          in-toto-run --step-name build \
            --key ${{ secrets.BUILDER_KEY }} \
            --materials Dockerfile src/* \
            --products image-digest.txt \
            -- docker build -t app:${{ github.sha }} .
      - name: Scan and record
        run: |
          in-toto-run --step-name scan \
            --key ${{ secrets.SCANNER_KEY }} \
            --materials image-digest.txt \
            --products vuln-report.json sbom.json \
            -- trivy image app:${{ github.sha }}
      - name: Verify chain
        run: |
          in-toto-verify --layout root.layout \
            --layout-key keys/owner.pub
```

## 密钥轮换工作流程

1. 为功能执行者生成新密钥对
2. 使用新公钥更新供应链布局文件
3. 用所有者密钥对布局重新签名
4. 通过密钥管理器将新私钥分发给功能执行者
5. 过渡期结束后撤销旧密钥
6. 验证后续构建使用了新密钥

## 事件响应工作流程

### 检测到供应链入侵（Supply Chain Attack）时
1. 确定哪个步骤的证明无效或缺失
2. 检查功能执行者密钥是否已被泄露
3. 审查受影响步骤的链接元数据
4. 将制品哈希值与已知正常构建进行对比
5. 确认入侵后：撤销受影响密钥，从已验证源代码重新构建
6. 更新布局文件，增加额外的验证要求
