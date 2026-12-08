data = [
    (820, "05418440242c4a1f228c29"),
    (821, "064284f746cf6c930658f2"),
    (822, "054384aec8ab29b5a26552"),
    (823, "064c84368936d4b75e949c"),
    (824, "054d84fae6d030273873b6"),
    (825, "064e84f8b1b9d60937a33f"),
    (826, "054f84cb9fdbf2602f927e"),
]
for counter_letto, fr in data:
    fr = bytes.fromhex(fr)
    counter_usato = counter_letto + 1
    counter_bytes = counter_usato.to_bytes(2, "little")
    k = bytes(a ^ b for a, b in zip(fr[1:3], counter_bytes))
    print(k.hex())