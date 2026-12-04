# Task 1 - GATT log: Wireshark filters

Capture: `capture-6.pcap`. Goal: rebuild the log of the sensor named `ENV-MeetingRoom` and find the flag.

## 1. Find the device names

```
btcommon.eir_ad.entry.device_name
```

Shows the `ADV_IND` packets that carry a device name. Four devices advertise: two Tile (decoys), `ENV-MeetingRoom` (source `TelinkSemico_2a:61:2c`) and `ENV-Kitchen`.

## 2. Find the connection to the sensor

```
btle.advertising_header.pdu_type == 5
```

PDU type 5 is `CONNECT_IND`: the phone asks the sensor to connect and picks a new access address. Two packets are shown (one per sensor). The one whose destination is `TelinkSemico_2a:61:2c` (ENV-MeetingRoom) is the one needed. In *Link Layer Data* the access address is `0xe8d59fc2`.

Note: `0x8e89bed6` is the access address of all advertising packets, not of the connection.

## 3. Isolate the connection

```
btle.access_address == 0xe8d59fc2
```

All packets of the ENV-MeetingRoom connection, in both directions (phone to sensor and sensor to phone).

```
btle.access_address == 0xe8d59fc2 && btatt
```

Keeps only the ATT packets and removes the empty keep-alive packets and link-layer control packets (103 packets).

## 4. GATT discovery: find the Log Data handle

```
btle.access_address == 0xe8d59fc2 && btatt.opcode == 0x09
```

`0x09` is *Read By Type Response*, which lists the characteristics with their UUIDs and handles. Two packets:

- Packet 25: 16-bit standard UUIDs (Device Name, Battery Level, Temperature). Not the one.
- Packet 29: 128-bit custom UUIDs. This is the one.

In packet 29 the first attribute has UUID bytes `7941dc240ee5a9e093f3a3b50100406e`. They are shown as on the air (little-endian). Reversed, they give `6e400001-b5a3-f393-e0a9-e50e24dc4179`, which is **Log Data**. Its *Characteristic Value Handle* is `0x002e`.

(The second attribute ends with `0200406e`, which is `6e400002-...`, a different characteristic with Notify and Write properties.)

Optional filter by UUID:

```
btle.access_address == 0xe8d59fc2 && btatt.uuid128 == 6e400001-b5a3-f393-e0a9-e50e24dc4179
```

## 5. Isolate the log notifications

```
btle.access_address == 0xe8d59fc2 && btatt.opcode == 0x1b && btatt.handle == 0x002e
```

- `btatt.opcode == 0x1b`: Handle Value Notification
- `btatt.handle == 0x002e`: the Log Data characteristic

Result: 75 notifications. Each one is `seq (2 bytes, little-endian) | text`. The pieces are out of order and some are sent twice.

## 6. Export the notification values (tshark)

```
tshark -r capture-6.pcap -Y "btle.access_address == 0xe8d59fc2 && btatt.opcode == 0x1b && btatt.handle == 0x002e" -T fields -e btatt.value
```

## 7. Rebuild the log (script)

1. Read `seq` from the first 2 bytes (little-endian) and the text from the rest.
2. Keep one text per `seq` (duplicates are ignored).
3. Sort by `seq` and concatenate the texts.

Result: 75 notifications, 64 unique, 11 duplicates, no gaps. The log has one line per hour, plus one line that is different from the others:

```
2026-11-24T12:13Z MeetingRoom NOTE HDMI adapter (Rossi), code netsec{14094d8b8184d80882628671f2193e62}
```
