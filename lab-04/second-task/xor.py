data = [
    ("26017af0", "05418440242c4a1f228c29"),
    ("916399d6", "064284f746cf6c930658f2"),
    ("c8edfd93", "054384aec8ab29b5a26552"),
    ("50ac606e", "064c84368936d4b75e949c"),
    ("9cc3868a", "054d84fae6d030273873b6"),
    ("9e94ef6c", "064e84f8b1b9d60937a33f"),
    ("adba8d48", "054f84cb9fdbf2602f927e"),
]
for ch, fr in data:
    ch = bytes.fromhex(ch)
    fr = bytes.fromhex(fr)
    k = bytes(a ^ b for a, b in zip(fr[3:7], ch))
    print(k.hex())