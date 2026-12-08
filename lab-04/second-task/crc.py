import zlib

key0 = 0x07

data = [
    (820, "26017af0", "05418440242c4a1f228c29"),
    (821, "916399d6", "064284f746cf6c930658f2"),
    (822, "c8edfd93", "054384aec8ab29b5a26552"),
    (823, "50ac606e", "064c84368936d4b75e949c"),
    (824, "9cc3868a", "054d84fae6d030273873b6"),
    (825, "9e94ef6c", "064e84f8b1b9d60937a33f"),
    (826, "adba8d48", "054f84cb9fdbf2602f927e"),
]

for counter_letto, challenge, fr in data:
    challenge = bytes.fromhex(challenge)
    fr = bytes.fromhex(fr)

    op = fr[0] ^ key0
    counter_usato = (counter_letto + 1) & 0xFFFF
    counter_bytes = counter_usato.to_bytes(2, "little")

    plaintext = bytes([op]) + counter_bytes + challenge
    crc = zlib.crc32(plaintext) & 0xFFFFFFFF
    crc_bytes = crc.to_bytes(4, "little")

    k = bytes(a ^ b for a, b in zip(fr[7:11], crc_bytes))
    print(k.hex())