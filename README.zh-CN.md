# nonce-audit —— 你的旧比特币钱包，在漏私钥吗？

[English](README.md) · **简体中文**

![CI](https://github.com/guozejie/nonce-audit/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

每条 ECDSA 签名里都藏着一个随机数 `k`（nonce）。
如果钱包曾经把同一个 `k` 用了两次，或者生成 `k` 的方式有偏置，
**任何人**都能只用链上公开数据把私钥解出来。
不用黑客、不用木马，纯数学。这事真实发生过，币就这么没了。

`nonce-audit` 查的就是：一个比特币地址在链上留下的签名，
有没有留下这种证据。它**只做判定**：不输出私钥、不构造交易、不广播。

## 它查什么

| 检查 | 需要私钥 | 说明 |
|---|---|---|
| **r 复用**（nonce 重复） | 否 | 两条签名共享同一个 `r` ⇒ `k` 相同 ⇒ 私钥可由任何持公开数据的人直接解出。**出现即 CRITICAL** |
| **nonce 偏置** | 是（本地） | 逐条算 `k=(z+r·d)/s`，看位长分布；大量 `k<2^248` 说明签名实现有偏置，签名够多时会被格基约减判读 |
| **签名面** | 否 | 该地址在链上暴露了多少条签名（暴露面越大，被撞概率越高） |

## 快速开始

零依赖，Python 3.8+ 标准库即可。

```bash
git clone https://github.com/guozejie/nonce-audit.git
cd nonce-audit

# 1) 自测（不联网，9 项，含 ECDSA 验签链路）
python3 nonce_audit.py --selftest

# 2) 查一个地址（公开数据，默认 Blockstream API）
python3 nonce_audit.py --address 1BoatSLRHtKNngkdXEeobR76b53LETtpyT --report out.md

# 3) 看一次 CRITICAL 长什么样（自带演示数据，离线）
python3 nonce_audit.py --sigs demo_biased.json

# 4) 持钥人自检 nonce 偏置（私钥只在本地内存，不落盘、不出网）
python3 nonce_audit.py --address <你的地址> --privkey-prompt --report mine.md

# 5) JSON 输出（接你自己的系统/告警）
python3 nonce_audit.py --address <addr> --json
```

退出码：`0` = PASS/WARN，`2` = CRITICAL，可以直接接告警。

> ⚠️ 推荐 `--privkey-prompt` 而不是 `--privkey <hex>`：
> 命令行参数会留在 shell 历史里。

## 报告长什么样

```markdown
# 地址签名风险自查 · 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
- 地址类型：`p2pkh`
- 采集签名：13 条（ECDSA 验签通过 13 条）

## ✅ PASS：未发现可利用的签名缺陷
```

命中时是 `## ⛔ CRITICAL：检测到 r 复用（nonce 重复）` + 关联签名列表
+ 处置建议（立刻转币到新钱包生成的新地址）。

## 覆盖范围

- **地址类型**：P2PKH（`1...`）、P2WPKH（`bc1q...`，20 字节程序）
- **sighash**：legacy（P2PKH）、BIP143（P2WPKH，金额取 prevout）
- **暂不覆盖**：P2SH/多签、P2TR（`bc1p...`）、罕见 hashtype ——
  这些输入只会被跳过，不会误判

## 判定凭什么可信

1. **内置 9 项自测**：地址解码对标准向量（创世地址 hash160、BIP173
   bech32 向量）、签名生成/抽取/验签、r 复用检出、偏置检出、无误报；
2. **主网回归**：对 `1BoatSLRHtKNngkdXEeobR76b53LETtpyT` 抓 13 条真实
   签名，**13/13 通过 ECDSA 验签**（DER 解析、sighash、曲线运算全对）；
3. 报告里会写"验签通过 N 条"，这个数字就是数据可信度。

## 离线签名数据格式（`--sigs`）

```json
{"sigs": [
  {"txid": "...", "r": "0x...", "s": "0x...", "z": "0x...", "hashtype": 1}
]}
```

`r/s` 用十六进制字符串即可（带不带 `0x` 都行）；`z` 是该输入的 sighash。

## 安全边界

- 只做风险判定：不输出私钥、不构造交易、不广播；
- 偏置自检只用你本地输入的私钥，不存储、不传输；
- 请只审计你自己拥有或已获授权评估的地址。

## 路线图

- [ ] P2SH / 多签与 P2TR 覆盖
- [ ] 自建 electrs / mempool.space 数据源选项
- [ ] 批量模式 + CSV 导出
- [ ] 英文报告输出

## 参与贡献

欢迎 issue 和 PR，尤其欢迎真实钱包的测试向量和更多地址类型覆盖。
提交前请跑一遍 `python3 nonce_audit.py --selftest`。

## 许可证

[MIT](LICENSE)
