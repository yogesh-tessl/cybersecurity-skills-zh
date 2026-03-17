# 工作流程 - Distroless 容器镜像（Container Images）

## 迁移工作流程
1. 识别当前基础镜像及其软件包体积
2. 为运行时选择合适的 distroless 变体
3. 创建包含构建阶段和运行阶段的多阶段 Dockerfile
4. 使用 distroless 基础镜像测试应用程序功能
5. 扫描新旧镜像，对比 CVE 数量
6. 更新调试流程（临时容器、debug 变体镜像）
7. 部署至预发环境并验证
8. 发布至生产环境

## 镜像构建流水线
1. 在构建阶段使用完整 SDK 镜像编译应用程序
2. 仅将运行时制品复制到 distroless 阶段
3. 通过 `:nonroot` 标签设置非 root 用户
4. 使用 Trivy/Grype 扫描最终镜像
5. 使用 cosign 对镜像进行签名
6. 以摘要固定（digest pinning）方式推送至镜像仓库
