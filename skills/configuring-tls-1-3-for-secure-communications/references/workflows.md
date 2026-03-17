# 工作流 — 配置 TLS 1.3

## 工作流 1：TLS 1.3 握手（1-RTT）

```
客户端                              服务器
  |                                    |
  |--- ClientHello ------------------>|
  |    (supported_versions: TLS 1.3)  |
  |    (key_share: x25519)            |
  |    (signature_algorithms)         |
  |    (cipher_suites)                |
  |                                    |
  |<-- ServerHello -------------------|
  |    (选定的密码套件)               |
  |    (key_share: x25519)            |
  |<-- {EncryptedExtensions} ---------|
  |<-- {Certificate} -----------------|
  |<-- {CertificateVerify} -----------|
  |<-- {Finished} --------------------|
  |                                    |
  |--- {Finished} ------------------->|
  |                                    |
  |<== 应用数据 ======================>|
```

## 工作流 2：nginx TLS 1.3 配置

```
1. 检查 OpenSSL 版本（>= 1.1.1）
   $ openssl version

2. 生成 ECDSA 证书
   $ openssl ecparam -genkey -name prime256v1 -out server.key
   $ openssl req -new -x509 -key server.key -out server.crt -days 365

3. 配置 nginx
   编辑 /etc/nginx/nginx.conf

4. 测试配置
   $ nginx -t

5. 重新加载 nginx
   $ systemctl reload nginx

6. 验证 TLS 1.3
   $ openssl s_client -connect localhost:443 -tls1_3
```

## 工作流 3：TLS 配置验证

```
[服务器] --> [openssl s_client 测试]
                  |
          [检查协议版本]
          [检查密码套件]
          [检查证书链]
                  |
          [testssl.sh 全面扫描]
                  |
          [检查漏洞]
          - BEAST、POODLE、Heartbleed
          - ROBOT、DROWN、FREAK
          - 弱密码、过期证书
                  |
          [SSL Labs 评级评估]
          目标：A+ 评级
```

## 工作流 4：证书生命周期

```
[生成密钥对]
      |
[创建 CSR] --> [提交至 CA]
                       |
               [CA 签发证书]
                       |
               [安装证书]
                       |
               [配置 OCSP Stapling]
                       |
               [设置自动续期]
               （certbot / ACME）
                       |
               [监控到期时间]
```
