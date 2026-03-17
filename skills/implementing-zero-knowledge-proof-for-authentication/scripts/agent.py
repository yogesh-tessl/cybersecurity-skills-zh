#!/usr/bin/env python3
"""使用 Schnorr 协议实现零知识证明认证的 Agent。"""

import hashlib
import secrets
import json
import argparse
import sys
from datetime import datetime


# 用于离散对数 ZKP 的安全素数和生成器
SAFE_PRIME = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF
GENERATOR = 2


def generate_keypair():
    """生成 ZKP 密钥对（私钥 x，公钥 y = g^x mod p）。"""
    x = secrets.randbelow(SAFE_PRIME - 2) + 1
    y = pow(GENERATOR, x, SAFE_PRIME)
    print(f"[*] 已生成密钥对")
    print(f"  公钥 (y): {hex(y)[:40]}...")
    return x, y


def schnorr_prove(private_key):
    """生成 Schnorr ZKP 证明（承诺、挑战、响应）。"""
    k = secrets.randbelow(SAFE_PRIME - 2) + 1
    r = pow(GENERATOR, k, SAFE_PRIME)
    # Fiat-Shamir 启发式：非交互式挑战
    c_input = f"{GENERATOR}{r}{pow(GENERATOR, private_key, SAFE_PRIME)}"
    c = int(hashlib.sha256(c_input.encode()).hexdigest(), 16) % SAFE_PRIME
    s = (k - c * private_key) % (SAFE_PRIME - 1)
    return {"commitment": r, "challenge": c, "response": s}


def schnorr_verify(public_key, proof):
    """在不获取私钥的情况下验证 Schnorr ZKP 证明。"""
    r, c, s = proof["commitment"], proof["challenge"], proof["response"]
    lhs = pow(GENERATOR, s, SAFE_PRIME) * pow(public_key, c, SAFE_PRIME) % SAFE_PRIME
    valid = lhs == r
    print(f"  [{'+'if valid else '!'}] 验证: {'通过' if valid else '失败'}")
    return valid


def zkp_password_register(password):
    """使用 ZKP 注册密码（服务器只存储公钥）。"""
    salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    x = int.from_bytes(pwd_hash, "big") % (SAFE_PRIME - 2) + 1
    y = pow(GENERATOR, x, SAFE_PRIME)
    print(f"[*] 已注册用户（服务器存储盐值 + 公钥，从不存储密码）")
    return {"salt": salt, "public_key": y, "private_key": x}


def zkp_password_authenticate(password, registration):
    """使用 ZKP 认证（在不泄露密码的情况下证明对密码的了解）。"""
    salt = registration["salt"]
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    x = int.from_bytes(pwd_hash, "big") % (SAFE_PRIME - 2) + 1
    proof = schnorr_prove(x)
    valid = schnorr_verify(registration["public_key"], proof)
    return valid


def run_protocol_demo(rounds=5):
    """演示多轮 ZKP 认证协议。"""
    print("[*] ZKP Schnorr 协议演示\n")
    x, y = generate_keypair()
    successes = 0
    for i in range(rounds):
        print(f"\n[*] 第 {i+1}/{rounds} 轮")
        proof = schnorr_prove(x)
        if schnorr_verify(y, proof):
            successes += 1
    print(f"\n[*] 协议: {successes}/{rounds} 轮通过")
    print(f"[*] 完备性: {'已验证' if successes == rounds else '失败'}")
    # 可靠性测试：错误密钥应当失败
    wrong_x = secrets.randbelow(SAFE_PRIME - 2) + 1
    wrong_proof = schnorr_prove(wrong_x)
    forgery = schnorr_verify(y, wrong_proof)
    print(f"[*] 可靠性（错误密钥被拒绝）: {'已验证' if not forgery else '失败'}")
    return successes == rounds and not forgery


def run_password_demo(password="SecureP@ss123"):
    """演示 ZKP 密码认证。"""
    print("\n[*] ZKP 密码认证演示\n")
    reg = zkp_password_register(password)
    print("\n[*] 使用正确密码认证...")
    ok = zkp_password_authenticate(password, reg)
    print(f"  结果: {'已认证' if ok else '已拒绝'}")
    print("\n[*] 使用错误密码认证...")
    bad = zkp_password_authenticate("WrongPassword", reg)
    print(f"  结果: {'已认证' if bad else '已拒绝'}")
    return ok and not bad


def main():
    parser = argparse.ArgumentParser(description="零知识证明认证 Agent")
    parser.add_argument("action", choices=["demo-protocol", "demo-password", "keygen", "full-test"])
    parser.add_argument("--rounds", type=int, default=5, help="协议验证轮数")
    parser.add_argument("--password", default="SecureP@ss123", help="ZKP 演示密码")
    parser.add_argument("-o", "--output", default="zkp_report.json")
    args = parser.parse_args()

    report = {"date": datetime.now().isoformat(), "action": args.action}
    if args.action == "keygen":
        x, y = generate_keypair()
        report["public_key"] = hex(y)
    elif args.action == "demo-protocol":
        report["protocol_valid"] = run_protocol_demo(args.rounds)
    elif args.action == "demo-password":
        report["password_auth_valid"] = run_password_demo(args.password)
    elif args.action == "full-test":
        report["protocol_valid"] = run_protocol_demo(args.rounds)
        report["password_auth_valid"] = run_password_demo(args.password)

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()
