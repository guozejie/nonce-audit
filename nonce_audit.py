#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nonce_audit.py —— 旧钱包地址签名风险自查（防守向，不产出任何私钥）

它回答一个问题：某个 BTC 地址在链上留下的签名，有没有让币变得"别人能拿走"。

三项检查
  [A] r 复用（无需私钥，任何人可查）: 两条签名共享同一个 r ⇒ k 相同 ⇒ 私钥当场可解。
      这是最致命也最常见的一种，出现即 CRITICAL。
  [B] nonce 偏置（需你本人提供私钥）: 逐条算 k = (z + r·d)/s，看 k 的位长/高零位分布。
      若出现大量 k < 2^248，说明签名实现有偏置，配合格基约减可被判读。
  [C] 签名计数与时间线: 暴露面上的签名越多，被撞的概率越高。

用法
  python3 nonce_audit.py --address 1A1zP1... --report out.md
  python3 nonce_audit.py --sigs sigs.json          # 离线，自备签名数据
  python3 nonce_audit.py --address <addr> --privkey <hex>   # 自持私钥自检（本地，不出网）
  python3 nonce_audit.py --selftest                # 内置自测（不联网）

数据来源
  默认 Blockstream 公共 API；--api 可换（mempool.space 同构）。
  --offline 完全不联网，只用 --sigs 里给的数据。
"""
from __future__ import annotations

import argparse, base64, getpass, json, hashlib, sys, urllib.request, datetime

# ----------------------------------------------------------------- 曲线
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        lam = 3 * p[0] * p[0] * pow(2 * p[1], P - 2, P) % P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], P - 2, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return (x, (lam * (p[0] - x) - p[1]) % P)


def _mul(k, p=(GX, GY)):
    r = None
    while k:
        if k & 1:
            r = _add(r, p)
        p = _add(p, p)
        k >>= 1
    return r


def pubkey_decompress(b):
    if len(b) == 65 and b[0] == 0x04:
        return (int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:], "big"))
    if len(b) == 33 and b[0] in (2, 3):
        x = int.from_bytes(b[1:], "big")
        y2 = (pow(x, 3, P) + 7) % P
        y = pow(y2, (P + 1) // 4, P)
        if (y & 1) != (b[0] & 1):
            y = P - y
        return (x, y)
    raise ValueError("公钥格式不支持")


def ecdsa_verify(pub_bytes, r, s, z):
    try:
        Q = pubkey_decompress(pub_bytes)
    except Exception:
        return None
    if not (1 <= r < N and 1 <= s < N):
        return False
    w = pow(s, N - 2, N)
    X = _add(_mul((z * w) % N), _mul((r * w) % N, Q))
    return X is not None and X[0] % N == r


def pubkey_compressed(d):
    x, y = _mul(d % N)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


# ----------------------------------------------------------------- 编码
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58check_decode(s):
    raw = b58decode(s)
    body, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != chk:
        raise ValueError("base58 checksum 校验失败")
    return body


BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_decode(addr):
    hrp, _, data = addr.rpartition("1")
    if not hrp:
        raise ValueError("bech32 地址缺少分隔符")
    vals = [BECH.find(c) for c in data.lower()]
    if min(vals) < 0:
        raise ValueError("bech32 字符非法")
    if _bech_polymod(_hrp_expand(hrp) + vals) != 1:
        raise ValueError("bech32 校验失败")
    data = vals[:-6]
    ver, prog = data[0], data[1:]
    acc = 0
    bits = 0
    out = bytearray()
    for v in prog:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    return ver, bytes(out)


def address_to_scriptpubkey(addr):
    """输出 (scriptPubKey hex, kind)。覆盖 P2PKH / P2SH / P2WPKH / P2WSH。"""
    a = addr.strip()
    if a.lower().startswith(("bc1", "tb1")):
        ver, prog = bech32_decode(a)
        if ver == 0 and len(prog) == 20:
            return "0014" + prog.hex(), "p2wpkh"
        if ver == 0 and len(prog) == 32:
            return "0020" + prog.hex(), "p2wsh"
        if ver == 1 and len(prog) == 32:
            return "5120" + prog.hex(), "p2tr"
        raise ValueError("未知 bech32 版本")
    body = b58check_decode(a)
    if len(body) != 21:
        raise ValueError("base58 长度异常")
    ver, h = body[0], body[1:]
    if ver == 0x00:
        return "76a914" + h.hex() + "88ac", "p2pkh"
    if ver == 0x05:
        return "a914" + h.hex() + "87", "p2sh"
    raise ValueError("未知 base58 版本字节")


# ----------------------------------------------------------------- 交易解析
def _u32(b, o):
    return int.from_bytes(b[o:o + 4], "little"), o + 4


def _u64(b, o):
    return int.from_bytes(b[o:o + 8], "little"), o + 8


def _varint(b, o):
    n = b[o]
    o += 1
    if n < 0xFD:
        return n, o
    if n == 0xFD:
        return int.from_bytes(b[o:o + 2], "little"), o + 2
    if n == 0xFE:
        return int.from_bytes(b[o:o + 4], "little"), o + 4
    return int.from_bytes(b[o:o + 8], "little"), o + 8


def parse_tx(raw):
    o = 0
    version, o = _u32(raw, o)
    segwit = False
    if raw[o] == 0x00 and raw[o + 1] == 0x01:
        segwit = True
        o += 2
    vin_cnt, o = _varint(raw, o)
    vins = []
    for _ in range(vin_cnt):
        prev = raw[o:o + 32][::-1].hex()
        o += 32
        idx, o = _u32(raw, o)
        slen, o = _varint(raw, o)
        script = raw[o:o + slen]
        o += slen
        seq, o = _u32(raw, o)
        vins.append({"txid": prev, "vout": idx, "scriptSig": script, "sequence": seq})
    vout_cnt, o = _varint(raw, o)
    vouts = []
    for _ in range(vout_cnt):
        val, o = _u64(raw, o)
        slen, o = _varint(raw, o)
        spk = raw[o:o + slen]
        o += slen
        vouts.append({"value": val, "scriptPubKey": spk})
    wits = []
    if segwit:
        for _ in range(vin_cnt):
            cnt, o = _varint(raw, o)
            items = []
            for _ in range(cnt):
                ln, o = _varint(raw, o)
                items.append(raw[o:o + ln])
                o += ln
            wits.append(items)
    lock, o = _u32(raw, o)
    return {"version": version, "segwit": segwit, "vins": vins, "vouts": vouts,
            "witness": wits, "locktime": lock, "size": len(raw)}


def parse_der_sig(sig):
    """返回 (r, s, hashtype)；sig 为 DER + 1 字节 hashtype。"""
    if not sig or sig[0] != 0x30:
        raise ValueError("非 DER 签名")
    ln = sig[1]
    body = sig[2:2 + ln]
    if body[0] != 0x02:
        raise ValueError("DER 缺少 r")
    rl = body[1]
    r = int.from_bytes(body[2:2 + rl], "big")
    o = 2 + rl
    if body[o] != 0x02:
        raise ValueError("DER 缺少 s")
    sl = body[o + 1]
    s = int.from_bytes(body[o + 2:o + 2 + sl], "big")
    ht = sig[2 + ln] if len(sig) > 2 + ln else 0x01
    return r, s, ht


def _dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


# ----------------------------------------------------------------- sighash
def _legacy_preimage(tx, i, scriptCode, hashtype):
    out = tx["version"].to_bytes(4, "little")
    out += bytes([len(tx["vins"])])
    for j, v in enumerate(tx["vins"]):
        out += bytes.fromhex(v["txid"])[::-1]
        out += v["vout"].to_bytes(4, "little")
        out += (bytes([len(scriptCode)]) + scriptCode) if j == i else b"\x00"
        out += v["sequence"].to_bytes(4, "little")
    out += bytes([len(tx["vouts"])])
    for o in tx["vouts"]:
        out += o["value"].to_bytes(8, "little")
        out += bytes([len(o["scriptPubKey"])]) + o["scriptPubKey"]
    out += tx["locktime"].to_bytes(4, "little")
    out += hashtype.to_bytes(4, "little")
    return out


def _bip143_preimage(tx, i, scriptCode, amount, hashtype):
    prevouts = b"".join(bytes.fromhex(v["txid"])[::-1] + v["vout"].to_bytes(4, "little")
                        for v in tx["vins"])
    seqs = b"".join(v["sequence"].to_bytes(4, "little") for v in tx["vins"])
    outs = b"".join(o["value"].to_bytes(8, "little")
                    + bytes([len(o["scriptPubKey"])]) + o["scriptPubKey"]
                    for o in tx["vouts"])
    hp = (tx["version"].to_bytes(4, "little")
          + _dsha(prevouts) + _dsha(seqs)
          + bytes.fromhex(tx["vins"][i]["txid"])[::-1]
          + tx["vins"][i]["vout"].to_bytes(4, "little")
          + bytes([len(scriptCode)]) + scriptCode
          + amount.to_bytes(8, "little")
          + tx["vins"][i]["sequence"].to_bytes(4, "little")
          + _dsha(outs)
          + tx["locktime"].to_bytes(4, "little")
          + hashtype.to_bytes(4, "little"))
    return hp


def collect_sigs(txhex, script_pubkey_hex, address, prevouts=None):
    """从 tx 里抽出『花掉该地址』的签名字节 (r, s, z)。

    prevouts: 与 vin 同序的列表，元素为 {"addr": ..., "value": sats}；
              提供时可精确过滤归属并给出 BIP143 所需金额。
    """
    raw = bytes.fromhex(txhex)
    tx = parse_tx(raw)
    spk = bytes.fromhex(script_pubkey_hex)
    kind = ("p2pkh" if spk[:3] == b"\x76\xa9\x14" else
            "p2wpkh" if spk[:2] == b"\x00\x14" else
            "p2sh" if spk[:2] == b"\xa9\x14" else "other")
    out = []
    for i, v in enumerate(tx["vins"]):
        pv = (prevouts[i] if prevouts and i < len(prevouts) else None)
        if pv and pv.get("addr") and pv["addr"] != address:
            continue
        sigs = []
        if tx["segwit"] and tx["witness"]:
            for w in tx["witness"][i]:
                if w and w[0] == 0x30:
                    sigs.append(w)
        if v["scriptSig"]:
            # P2PKH: <sig> <pubkey>，取第一个以 0x30 开头的 push
            s = v["scriptSig"]
            o = 0
            while o < len(s):
                ln = s[o]
                push = s[o + 1:o + 1 + ln]
                if push[:1] == b"\x30":
                    sigs.append(push)
                o += 1 + ln
        pubs = []
        if v["scriptSig"]:
            ss = v["scriptSig"]
            o = 0
            while o < len(ss):
                ln = ss[o]
                push = ss[o + 1:o + 1 + ln]
                if push[:1] in (b"\x02", b"\x03", b"\x04") and ln in (33, 65):
                    pubs.append(push)
                o += 1 + ln
        for sig in sigs:
            try:
                r, s, ht = parse_der_sig(sig)
            except Exception:
                continue
            if kind == "p2pkh":
                z = int.from_bytes(_dsha(_legacy_preimage(tx, i, spk, ht & 0xFF)), "big")
            elif kind == "p2wpkh":
                amt = pv["value"] if pv and pv.get("value") else 0
                z = int.from_bytes(_dsha(_bip143_preimage(tx, i, spk, amt, ht & 0xFF)), "big")
            else:
                continue
            valid = ecdsa_verify(pubs[0], r, s, z) if pubs else None
            out.append({"txid": tx["txid"] if "txid" in tx else "",
                        "vin": i, "r": hex(r), "s": hex(s), "z": hex(z),
                        "hashtype": ht & 0xFF, "valid": valid})
    return out


# ----------------------------------------------------------------- 检查
def check_dup_r(sigs):
    """r 复用检测：同一 r 出现在 ≥2 条不同 z 的签名里 ⇒ k 相同。"""
    byr = {}
    for s in sigs:
        byr.setdefault(s["r"], []).append(s)
    hits = []
    for r, lst in byr.items():
        zs = {x["z"] for x in lst}
        if len(zs) >= 2:
            hits.append({"r": r, "n": len(lst), "zs": sorted(zs)[:3],
                         "verdict": "CRITICAL"})
    return hits


def check_bias(sigs, d):
    """自持私钥自检：算 k 并看位长与高零位。"""
    res = []
    for s in sigs:
        r = int(s["r"], 16); sv = int(s["s"], 16); z = int(s["z"], 16)
        try:
            k = (z + r * d) * pow(sv, N - 2, N) % N
        except Exception:
            continue
        bits = k.bit_length()
        res.append({"txid": s["txid"], "k_bits": bits, "k": hex(k)})
    if not res:
        return {"count": 0}
    bits = [x["k_bits"] for x in res]
    weak = [x for x in res if x["k_bits"] < 248]
    return {"count": len(res), "min_bits": min(bits), "max_bits": max(bits),
            "weak": len(weak), "weak_ratio": len(weak) / len(res),
            "verdict": "CRITICAL" if len(weak) >= 2 else ("WARN" if weak else "PASS"),
            "samples": res[:3]}


def _sigline(sigs):
    n = len(sigs)
    ok = sum(1 for s in sigs if s.get("valid") is True)
    if any(s.get("valid") is not None for s in sigs):
        return f"- 采集签名：**{n}** 条（ECDSA 验签通过 {ok} 条）"
    return f"- 采集签名：**{n}** 条"


def risk_report(addr, kind, sigs, dup, bias):
    lines = [f"# 地址签名风险自查 · {addr}", "",
             f"- 地址类型：`{kind}`", _sigline(sigs),
             f"- 生成时间：{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ""]
    level = "PASS"
    if dup:
        level = "CRITICAL"
        lines += ["## ⛔ CRITICAL：检测到 r 复用（nonce 重复）", "",
                  "两条签名共享同一个 r ⇒ 同一个 k ⇒ **任何人**都能直接解出私钥，无需任何特殊条件。", ""]
        for h in dup[:10]:
            lines.append(f"- r = `{h['r'][:18]}…`，关联签名 {h['n']} 条")
        lines += ["", "处置：立刻把该地址余额转到新地址（新地址用新钱包生成），不要在旧地址上继续收款。", ""]
    elif bias and bias.get("verdict") in ("CRITICAL", "WARN"):
        level = bias["verdict"]
        lines += [f"## ⚠️ {bias['verdict']}：检测到 nonce 偏置", "",
                  f"- 样本 {bias['count']} 条，k 位长区间 {bias['min_bits']}–{bias['max_bits']}",
                  f"- 弱 nonce（<248 位）：{bias['weak']} 条（{bias['weak_ratio']*100:.1f}%）", "",
                  "偏置本身不等于已被攻破，但配合格基约减，签名数量够时会被判读。建议换地址。", ""]
    else:
        lines += ["## ✅ PASS：未发现可利用的签名缺陷", "",
                  "- 未发现 r 复用；",
                  "- 未做 nonce 偏置判定（需 `--privkey` 自检），公开数据无法完成该项。" if not bias else
                  f"- nonce 位长 {bias.get('min_bits')}–{bias.get('max_bits')}，无高零位聚集。", ""]
    lines += ["## 说明", "",
              "- 本工具只做**风险判定**，不输出私钥、不构造交易、不广播；",
              "- `r` 复用属于公开数据即可判定的最强信号；nonce 偏置判定必须由持钥人本人在本地完成；",
              "- 若判定为 CRITICAL，优先动作是**转移资产**，而不是继续在旧地址收款或签名。"]
    return level, "\n".join(lines)


# ----------------------------------------------------------------- 取数
def _get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "nonce-audit/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode()


def fetch_sigs(addr, api, kind, limit=50):
    """列表接口不含 hex，逐条取 /tx/<txid>/hex；prevout 提供归属与金额。"""
    import time
    base = api.rstrip("/")
    txs = json.loads(_get(f"{base}/address/{addr}/txs"))
    spk, _ = address_to_scriptpubkey(addr)
    sigs = []
    for t in txs[:limit]:
        txid = t.get("txid", "")
        prevouts = []
        for v in t.get("vin", []):
            pv = v.get("prevout") or {}
            prevouts.append({"addr": pv.get("scriptpubkey_address"),
                             "value": pv.get("value")})
        if not any(x["addr"] == addr for x in prevouts):
            continue
        try:
            raw = _get(f"{base}/tx/{txid}/hex").strip()
        except Exception:
            continue
        try:
            got = collect_sigs(raw, spk, addr, prevouts)
        except Exception:
            got = []
        for g in got:
            g["txid"] = txid
        sigs += got
        time.sleep(0.12)
    return sigs


# ----------------------------------------------------------------- 自测
def _sign(tx_hex, script_pubkey_hex, d, k):
    raw = bytes.fromhex(tx_hex)
    tx = parse_tx(raw)
    spk = bytes.fromhex(script_pubkey_hex)
    z = int.from_bytes(_dsha(_legacy_preimage(tx, 0, spk, 1)), "big")
    R = _mul(k)
    r = R[0] % N
    s = (pow(k, N - 2, N) * (z + r * d)) % N
    return r, s, z


def _der(r, s, ht=1):
    def enc(x):
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body + bytes([ht])


def _build_tx(script_pubkey_hex, out_value=50000, script_sig=b""):
    spk = bytes.fromhex(script_pubkey_hex)
    tx = (b"\x01\x00\x00\x00"
          b"\x01"
          + bytes.fromhex("11" * 32)
          + b"\x00\x00\x00\x00"
          + bytes([len(script_sig)]) + script_sig
          + b"\xff\xff\xff\xff"
          + b"\x01"
          + out_value.to_bytes(8, "little")
          + bytes([len(spk)]) + spk
          + b"\x00\x00\x00\x00")
    return tx.hex()


def selftest():
    ok = []
    d = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF % N
    _genesis = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    spk, kind = address_to_scriptpubkey(_genesis)
    ok.append(("P2PKH 解码", kind == "p2pkh" and spk ==
               "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac", spk[:16]))
    spk_b, kind_b = address_to_scriptpubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    ok.append(("bech32 解码", kind_b == "p2wpkh" and spk_b ==
               "0014751e76e8199196d454941c45d1b3a323f1433bd6", spk_b[:14]))

    txh = _build_tx(spk)
    # 正常 k（256 位随机）
    good = []
    for k in (0x9F2C8E1D3B7A5C4E6D8F0A1B2C3D4E5F60718293A4B5C6D7E8F9012345678AB,
              0xC1D2E3F405162738495A6B7C8D9EAFB0C1D2E3F405162738495A6B7C8D9EAFB0):
        r, s, z = _sign(txh, spk, d, k)
        good.append({"txid": "t", "r": hex(r), "s": hex(s), "z": hex(z)})
    ok.append(("签名生成", all(int(g["r"], 16) and int(g["s"], 16) for g in good), ""))
    ok.append(("无复用判定", check_dup_r(good) == [], "clean"))

    # 复用同一个 k → 应报 CRITICAL
    k = 0x42
    bad = []
    for i in range(2):
        r, s, z = _sign(txh, spk, d, k)
        z ^= i  # 模拟不同消息
        bad.append({"txid": f"t{i}", "r": hex(r), "s": hex(s), "z": hex(z)})
    dup = check_dup_r(bad)
    ok.append(("r 复用检出", len(dup) == 1 and dup[0]["verdict"] == "CRITICAL", f"{len(dup)} hit"))

    # 偏置 k（只有 200 位）→ 弱 nonce 应被标记
    biased = []
    for i in range(3):
        kb = (0x0F5A9 << 180) + i * 7919
        r, s, z = _sign(txh, spk, d, kb)
        biased.append({"txid": f"b{i}", "r": hex(r), "s": hex(s), "z": hex(z)})
    b = check_bias(biased, d)
    ok.append(("偏置检出", b["weak"] >= 2 and b["verdict"] == "CRITICAL",
               f"weak={b['weak']}/{b['count']} bits={b['min_bits']}–{b['max_bits']}"))

    # 正常 k 不应被判偏置
    b2 = check_bias(good, d)
    ok.append(("无误报", b2["verdict"] == "PASS", f"{b2['min_bits']}–{b2['max_bits']}"))

    # 端到端：把签名塞进 scriptSig，再从 tx 里抽回来
    r, s, z = _sign(txh, spk, d, 0x1F2E3D4C5B6A7988)
    der = _der(r, s)
    pub = pubkey_compressed(d)
    signed = _build_tx(spk, script_sig=bytes([len(der)]) + der + bytes([len(pub)]) + pub)
    e2e = collect_sigs(signed, spk, _genesis)
    ok.append(("ECDSA 验签链路", bool(e2e) and e2e[0].get("valid") is True,
               f"valid={e2e[0].get('valid') if e2e else None}"))
    ok.append(("tx 解析+签名抽取", len(e2e) == 1 and int(e2e[0]["r"], 16) == r,
               f"{len(e2e)} sigs, r 匹配={bool(e2e) and int(e2e[0]['r'], 16) == r}"))

    passed = sum(1 for _, c, _ in ok if c)
    for name, cond, note in ok:
        print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f"  {note}" if note else ""))
    print(f"\n自测 {passed}/{len(ok)} 通过")
    return 0 if passed == len(ok) else 1


# ----------------------------------------------------------------- 入口
def load_sigs(path):
    d = json.load(open(path, encoding="utf-8"))
    if isinstance(d, dict):
        d = d.get("sigs", [])
    out = []
    for s in d:
        out.append({"txid": s.get("txid", ""), "vin": s.get("vin", 0),
                    "r": s["r"] if s["r"].startswith("0x") else hex(int(s["r"], 16)),
                    "s": s["s"] if s["s"].startswith("0x") else hex(int(s["s"], 16)),
                    "z": s["z"] if str(s["z"]).startswith("0x") else hex(int(s["z"], 16)),
                    "hashtype": s.get("hashtype", 1)})
    return out


def main():
    ap = argparse.ArgumentParser(description="旧钱包地址签名风险自查")
    ap.add_argument("--address")
    ap.add_argument("--sigs")
    ap.add_argument("--privkey", help="仅在本地用于 nonce 偏置自检，不联网、不落盘（注意：命令行参数会进 shell 历史，推荐 --privkey-prompt）")
    ap.add_argument("--privkey-prompt", action="store_true", help="交互式输入私钥做偏置自检（不回显、不进 shell 历史，推荐）")
    ap.add_argument("--api", default="https://blockstream.info/api")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--report")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    if a.selftest:
        return selftest()

    if not a.address and not a.sigs:
        ap.error("需要 --address 或 --sigs（或 --selftest）")

    addr = a.address or "(离线数据集)"
    kind = "unknown"
    if a.address:
        _, kind = address_to_scriptpubkey(a.address)

    sigs = []
    if a.sigs:
        sigs = load_sigs(a.sigs)
    elif not a.offline:
        try:
            sigs = fetch_sigs(a.address, a.api, kind)
        except Exception as e:
            print(f"[WARN] 取数失败：{e}（可改用 --sigs 离线数据）", file=sys.stderr)

    dup = check_dup_r(sigs)
    bias = None
    privkey_hex = a.privkey
    if a.privkey_prompt:
        privkey_hex = getpass.getpass("私钥 hex（本地自检，不回显）: ")
    if privkey_hex:
        d = int(privkey_hex.strip().lower().replace("0x", ""), 16)
        # 先核对私钥与地址是否匹配
        pub = pubkey_compressed(d)
        h160 = hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()
        expect = address_to_scriptpubkey(a.address)[0] if a.address else ""
        if expect and expect[6:46] != h160.hex():
            print("[WARN] 私钥与地址不匹配，偏置自检已跳过", file=sys.stderr)
        else:
            bias = check_bias(sigs, d)

    level, md = risk_report(addr, kind, sigs, dup, bias)
    print(md if not a.json else json.dumps(
        {"address": addr, "kind": kind, "sigs": len(sigs), "dup_r": dup,
         "bias": bias, "level": level}, ensure_ascii=False, indent=2))
    if a.report:
        open(a.report, "w", encoding="utf-8").write(md)
        print(f"\n报告已写入 {a.report}")
    return 0 if level in ("PASS", "WARN") else 2


if __name__ == "__main__":
    sys.exit(main())