#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sign_exe.py - 给 LogAlyzer.exe 做 Authenticode 代码签名，消除
"Windows 已保护你的 PC / 未知发布者" 的安全警告，让它像正规软件一样双击即开。

为什么需要它：
    没有代码签名的 exe，Windows SmartScreen 会把它当成"来路不明"的程序弹警告。
    只有用受信任 CA 颁发的代码签名证书（EV / OV）签过名，且带上时间戳，
    系统才会把它当作可信发布者。

你需要先准备：
    1) 一张代码签名证书（PFX 文件 + 密码），来自 DigiCert / Sectigo(Comodo) /
       GlobalSign / Certum / Entrust 等公开 CA。
       - EV(扩展验证)证书：插上硬件 token 即获 SmartScreen 即时信任，双击不报警。
       - OV(组织验证)证书：较便宜，但需积累下载量后 SmartScreen 才会信任。
    2) 签名工具：Windows 上用 signtool.exe（装 Visual Studio / Windows SDK 自带）；
       或跨平台用 osslsigncode（pip install osslsigncode 或包管理器安装）。

用法示例：
    # 方式 A：用 PFX 文件 + 密码
    python sign_exe.py --pfx mycert.pfx --password "你的密码"

    # 方式 B：证书已导入本机证书存储（按发布者名称 CN 选）
    python sign_exe.py --subject "Your Company Name"

    # 指定要签的 exe（默认 dist/LogAlyzer.exe，不存在则退回 LogAlyzer.exe）
    python sign_exe.py --pfx mycert.pfx --password "x" --exe dist/LogAlyzer.exe

注意：务必带时间戳（-tr / -t），这样即使证书未来过期，已发布的 exe 依旧可信。
"""
import argparse
import os
import shutil
import subprocess
import sys

DEFAULT_EXE_CANDIDATES = ["dist/LogAlyzer.exe", "LogAlyzer.exe"]
TIMESTAMP_RFC3161 = "http://timestamp.digicert.com"
TIMESTAMP_RFC3161_ALT = "http://sha256timestamp.ws.symantec.com/sha256/timestamp"
TIMESTAMP_LEGACY = "http://timestamp.digicert.com"

# 常见 signtool.exe 位置（Windows SDK / Visual Studio 随附）
SIGNT00L_CANDIDATES = [
    r"C:\Program Files (x86)\Windows Kits\10\bin\x64\signtool.exe",
    r"C:\Program Files (x86)\Windows Kits\10\bin\x86\signtool.exe",
    r"C:\Program Files\Windows Kits\10\bin\x64\signtool.exe",
    r"C:\Program Files (x86)\Microsoft SDKs\Windows\v7.1A\Bin\signtool.exe",
    r"C:\Program Files\Microsoft SDKs\Windows\v7.1\Bin\signtool.exe",
]


def find_signtool():
    on_path = shutil.which("signtool.exe") or shutil.which("signtool")
    if on_path:
        return on_path
    for p in SIGNT00L_CANDIDATES:
        if os.path.isfile(p):
            return p
    return None


def find_osslsigncode():
    return shutil.which("osslsigncode") or shutil.which("osslsigncode.exe")


def resolve_exe(arg):
    if arg:
        if not os.path.isfile(arg):
            sys.exit("找不到 exe: %s" % arg)
        return arg
    for c in DEFAULT_EXE_CANDIDATES:
        if os.path.isfile(c):
            return c
    sys.exit("找不到要签名的 exe，请用 --exe 指定路径。")


def sign_with_signtool(tool, exe, args):
    cmd = [tool, "sign", "/fd", "SHA256", "/tr", TIMESTAMP_RFC3161, "/td", "SHA256"]
    if args.pfx:
        cmd += ["/f", args.pfx]
        if args.password:
            cmd += ["/p", args.password]
    elif args.subject:
        cmd += ["/n", args.subject]
    else:
        sys.exit("必须提供 --pfx 或 --subject 之一。")
    cmd.append(exe)
    print("执行:", " ".join(cmd))
    rc = subprocess.call(cmd)
    if rc != 0:
        # 回退到备用时间戳服务器
        print("首次时间戳失败，尝试备用服务器...")
        cmd[cmd.index("/tr") + 1] = TIMESTAMP_RFC3161_ALT
        rc = subprocess.call(cmd)
    return rc


def sign_with_osslsigncode(tool, exe, args):
    if not args.pfx or not args.password:
        sys.exit("osslsigncode 方式需要 --pfx 和 --password。")
    out = exe + ".signed.tmp"
    cmd = [
        tool, "sign",
        "-pkcs12", args.pfx,
        "-pass", args.password,
        "-t", TIMESTAMP_LEGACY,
        "-h", "sha256",
        "-in", exe,
        "-out", out,
    ]
    print("执行:", " ".join(cmd))
    rc = subprocess.call(cmd)
    if rc == 0:
        os.replace(out, exe)
        print("已用 osslsigncode 签名并覆盖原文件。")
    else:
        if os.path.exists(out):
            os.remove(out)
    return rc


def verify(tool_kind, exe):
    if tool_kind == "signtool":
        st = shutil.which("signtool.exe") or find_signtool()
        if st:
            subprocess.call([st, "verify", "/pa", "/v", exe])
    print("提示：可在文件属性 -> 数字签名 中查看签名详情。")


def main():
    ap = argparse.ArgumentParser(description="签名 LogAlyzer.exe（Authenticode）")
    ap.add_argument("--exe", help="要签名的 exe 路径")
    ap.add_argument("--pfx", help="代码签名证书 PFX 文件路径")
    ap.add_argument("--password", help="PFX 密码")
    ap.add_argument("--subject", help="已导入证书存储的发布者名称(CN)")
    args = ap.parse_args()

    exe = resolve_exe(args.exe)
    print("目标 exe:", os.path.abspath(exe))

    tool = find_signtool()
    if tool:
        print("使用 signtool:", tool)
        rc = sign_with_signtool(tool, exe, args)
        if rc == 0:
            verify("signtool", exe)
        sys.exit(rc)

    ossl = find_osslsigncode()
    if ossl:
        print("使用 osslsigncode:", ossl)
        rc = sign_with_osslsigncode(ossl, exe, args)
        sys.exit(rc)

    sys.exit(
        "未找到签名工具。请安装 Windows SDK(signtool) 或 osslsigncode，"
        "并把 signtool 所在目录加入 PATH。"
    )


if __name__ == "__main__":
    main()
