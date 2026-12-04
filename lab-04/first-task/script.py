import subprocess

PCAP = "capture-6.pcap"

filter = ("btle.access_address == 0xe8d59fc2 && "
          "btatt.opcode == 0x1b && btatt.handle == 0x002e")

out = subprocess.run(
    ["tshark", "-r", PCAP, "-Y", filter, "-T", "fields", "-e", "btatt.value"],
    capture_output=True, text=True, check=True,
).stdout

items = {}
total = 0
for riga in out.splitlines():
    riga = riga.strip().replace(":", "")
    if not riga:
        continue
    dati = bytes.fromhex(riga)
    seq = int.from_bytes(dati[:2], "little")
    testo = dati[2:]
    total += 1
    if seq in items and items[seq] != testo:
        print(f"seq {seq} ha due testi diversi")
    items.setdefault(seq, testo)

print(f"number of items: {total}, unique: {len(items)}, duplicates: {total - len(items)}")

log = b"".join(items[k] for k in sorted(items)).decode(errors="replace")
print("\n" + log)