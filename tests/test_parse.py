import os, struct, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import radar

AP = bytes.fromhex("3c846a112233")
STA = bytes.fromhex("dab0c0010203")
OTHER = bytes.fromhex("001122334455")

def radiotap(sig, ext=False, tsft=True):
    present = (1 << 0 if tsft else 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)
    words = [present | (0x80000000 if ext else 0)] + ([0x00000020] if ext else [])
    hdr = struct.pack("<BBH", 0, 0, 0) + b"".join(struct.pack("<I", w) for w in words)
    body = b""
    off = len(hdr)
    if tsft:
        pad = (-off) % 8; body += b"\0" * pad + struct.pack("<Q", 1); off += pad + 8
    body += b"\x10" + b"\x0c"; off += 2          # flags (FCS present), rate
    pad = (-off) % 2; body += b"\0" * pad + struct.pack("<HH", 5200, 0x140); off += pad + 4
    body += struct.pack("<b", sig)
    full = hdr + body
    return struct.pack("<BBH", 0, 0, len(full)) + full[4:]

def data(to_ds, from_ds, a1, a2, a3):
    fc = bytes([0x08, (1 if to_ds else 0) | (2 if from_ds else 0)])
    return fc + b"\0\0" + a1 + a2 + a3 + b"\0\0" + b"payload"

class T(unittest.TestCase):
    def test_radiotap(self):
        for ext in (False, True):
            for tsft in (False, True):
                buf = radiotap(-57, ext, tsft) + b"x" * 30
                hlen, flags, sig = radar.parse_radiotap(buf)
                self.assertEqual(sig, -57, (ext, tsft))
                self.assertEqual(flags, 0x10)
    def test_station_to_ap(self):
        self.assertEqual(radar.transmitter_for_bss(data(1, 0, AP, STA, OTHER), {AP}), (STA, False))
    def test_ap_to_station(self):
        self.assertEqual(radar.transmitter_for_bss(data(0, 1, STA, AP, OTHER), {AP}), (AP, True))
    def test_other_bss(self):
        self.assertIsNone(radar.transmitter_for_bss(data(1, 0, OTHER, STA, AP), {AP}))
    def test_rts(self):
        rts = bytes([0xb4, 0]) + b"\0\0" + AP + STA
        self.assertEqual(radar.transmitter_for_bss(rts, {AP}), (STA, False))
    def test_ack_ignored(self):
        self.assertIsNone(radar.transmitter_for_bss(bytes([0xd4, 0]) + b"\0\0" + STA, {AP}))
    def test_beacon(self):
        beacon = bytes([0x80, 0]) + b"\0\0" + b"\xff" * 6 + AP + AP + b"\0\0"
        self.assertEqual(radar.transmitter_for_bss(beacon, {AP}), (AP, True))
    def test_probe_req_other(self):
        pr = bytes([0x40, 0]) + b"\0\0" + b"\xff" * 6 + OTHER + b"\xff" * 6 + b"\0\0"
        self.assertIsNone(radar.transmitter_for_bss(pr, {AP}))

STATION_DUMP = """Station 5e:d4:dd:b5:ee:53 (on wlo1)
	inactive time:	304 ms
	rx bytes:	18816
	rx packets:	173
	tx packets:	34
	signal:  	-54 [-54, -56] dBm
	signal avg:	-53 [-53, -55] dBm
	connected time:	83 seconds
Station 24:b2:b9:78:98:1d (on wlo1)
	inactive time:	12000 ms
	rx packets:	9
	signal:  	-71 dBm
"""

class Hotspot(unittest.TestCase):
    def test_station_dump(self):
        self.assertEqual(radar.parse_station_dump(STATION_DUMP), [
            ("5e:d4:dd:b5:ee:53", -54, 173, 304),
            ("24:b2:b9:78:98:1d", -71, 9, 12000),
        ])
    def test_empty(self):
        self.assertEqual(radar.parse_station_dump(""), [])

if __name__ == "__main__":
    unittest.main()
