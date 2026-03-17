# 工作流程：Havoc C2 基础设施部署

## 基础设施部署工作流程

```
┌─────────────────────────────────────────────────────────────────┐
│              HAVOC C2 部署工作流程                                │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  1. 域名与基础设施准备（提前 4 周）                               │
│     ├── 注册域名（使用前需老化 30 天以上）                        │
│     ├── 提交域名分类（Bluecoat、Fortiguard）                     │
│     ├── 部署 VPS 实例（Teamserver + Redirector）                │
│     ├── 获取 SSL 证书（Let's Encrypt）                           │
│     └── 配置 DNS A 记录                                          │
│                                                                  │
│  2. 团队服务器（Teamserver）搭建（第 1 天）                       │
│     ├── 在 Ubuntu VPS 上安装依赖                                 │
│     ├── 从源码克隆并构建 Havoc                                   │
│     ├── 创建团队服务器配置（havoc.yaotl）                        │
│     │   ├── 配置操作员凭据                                       │
│     │   ├── 定义监听器（HTTPS、SMB）                             │
│     │   ├── 设置 Demon Agent 参数                                │
│     │   └── 配置可塑性流量 Profile                               │
│     ├── 加固团队服务器（iptables、fail2ban）                     │
│     └── 启动团队服务器并启用详细日志                             │
│                                                                  │
│  3. 重定向器（Redirector）配置（第 1-2 天）                       │
│     ├── 在重定向器 VPS 上安装 Nginx                              │
│     ├── 配置 SSL 终止                                            │
│     ├── 设置反向代理规则                                         │
│     │   ├── 将 C2 URI 转发到团队服务器                           │
│     │   └── 将不匹配流量重定向到合法站点                         │
│     ├── 配置访问日志                                             │
│     └── 测试端到端连通性                                         │
│                                                                  │
│  4. 载荷（Payload）开发（第 2-3 天）                             │
│     ├── 通过 Havoc Client 生成 Demon Shellcode                  │
│     ├── 开发自定义加载器（C/Rust/Nim）                           │
│     │   ├── AES 加密 Shellcode                                   │
│     │   ├── 实现睡眠混淆                                         │
│     │   ├── 添加沙箱检测                                         │
│     │   └── 使用间接系统调用                                     │
│     ├── 在实验室中对抗 AV/EDR 测试                               │
│     └── 打包用于投送载体                                         │
│                                                                  │
│  5. 作战测试（第 3-4 天）                                        │
│     ├── 测试 Beacon 通过完整链路的回调                           │
│     ├── 验证重定向器过滤                                         │
│     ├── 测试睡眠/抖动行为                                        │
│     ├── 验证后渗透模块                                           │
│     └── 确认自毁开关功能                                         │
│                                                                  │
│  6. 作战使用（交战期间）                                         │
│     ├── 通过已批准向量部署载荷                                   │
│     ├── 通过 Havoc Client 管理会话                               │
│     ├── 执行后渗透任务                                           │
│     ├── 维护操作员日志                                           │
│     └── 监控基础设施健康状况                                     │
│                                                                  │
│  7. 清理撤场（交战结束后）                                       │
│     ├── 从目标系统移除所有植入体                                 │
│     ├── 归档交战日志                                             │
│     ├── 销毁 VPS 实例                                            │
│     ├── 释放域名                                                  │
│     └── 向客户提供 IOC 用于去冲突（Deconfliction）               │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## Havoc 监听器配置决策树

```
选择监听器类型
│
├── 外部（面向互联网的目标）？
│   ├── HTTPS 监听器
│   │   ├── 使用有效 SSL 证书
│   │   ├── 配置可塑性 URI
│   │   ├── 将 User-Agent 设置为匹配目标
│   │   └── 通过重定向器路由
│   └── HTTP 监听器（仅实验室）
│       └── 永远不在生产作战中使用
│
├── 内部（初始访问后）？
│   ├── SMB 监听器（命名管道）
│   │   ├── 用于工作站到工作站的横向移动
│   │   └── 无需直接互联网连接
│   └── TCP 监听器
│       └── 用于直接内部连接
│
└── 高级？
    └── 外部 C2 监听器
        ├── 通过 DNS 自定义协议
        ├── 通过 CDN 进行域前置
        └── 第三方服务通道
```

## Terraform 部署模板

```hcl
# main.tf - 自动化 Havoc C2 基础设施
provider "aws" {
  region = "us-east-1"
}

resource "aws_instance" "teamserver" {
  ami           = "ami-0c7217cdde317cfec"  # Ubuntu 22.04
  instance_type = "t3.medium"
  key_name      = var.ssh_key_name

  vpc_security_group_ids = [aws_security_group.teamserver_sg.id]

  user_data = file("scripts/install_havoc.sh")

  tags = {
    Name = "havoc-teamserver"
  }
}

resource "aws_instance" "redirector" {
  ami           = "ami-0c7217cdde317cfec"
  instance_type = "t3.micro"
  key_name      = var.ssh_key_name

  vpc_security_group_ids = [aws_security_group.redirector_sg.id]

  user_data = file("scripts/install_redirector.sh")

  tags = {
    Name = "havoc-redirector"
  }
}

resource "aws_security_group" "teamserver_sg" {
  name = "havoc-teamserver-sg"

  ingress {
    from_port   = 40056
    to_port     = 40056
    protocol    = "tcp"
    cidr_blocks = [var.operator_ip]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [aws_instance.redirector.public_ip]
  }
}

resource "aws_security_group" "redirector_sg" {
  name = "havoc-redirector-sg"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

## 作战安全（OPSEC）检查清单

- [ ] 域名使用前老化 30 天以上
- [ ] 域名已在 Web 代理中完成分类
- [ ] 已安装有效 SSL 证书
- [ ] 团队服务器端口（40056）已对操作员 IP 设置防火墙
- [ ] 重定向器已配置过滤非 C2 流量
- [ ] 可塑性 C2 Profile 已定制（URI、头部、User-Agent）
- [ ] Demon 睡眠设置 10 秒以上，抖动 30% 以上
- [ ] 载荷已在实验室中对抗目标 AV/EDR 测试
- [ ] 所有载荷已设置失效日期（Kill Date）
- [ ] 操作员日志已启用并加密
- [ ] 紧急去冲突流程已记录
