# Wi-Fi Radar

Shows roughly **how many metres away** each device on your Wi-Fi is from your laptop, estimated from its signal strength.

Standard library only: no `pip install` needed.

## Run

Demo mode (no root, simulated devices):

```bash
python3 radar.py --demo
```

Real scan:

```bash
sudo python3 radar.py
```

Then open http://127.0.0.1:8780 in your browser.
Press `Ctrl+C` to stop; the Wi-Fi card returns to normal mode and reconnects to your network.

## Hotspot mode (recommended)

If the laptop's hotspot is on, the program detects it and shows the distance of every device connected to the hotspot. No `sudo` or monitor mode is needed, because the driver itself reports the signal strength of each connected station.

```bash
nmcli connection up Hotspot
```

```bash
python3 radar.py
```

To turn the hotspot off and go back to your home Wi-Fi:

```bash
nmcli connection up "<your-wifi-connection>"
```

## How it works (normal mode, no hotspot)

1. The Wi-Fi card (`wlo1`) is put into **monitor mode** on the router's channel, and the signal strength (RSSI) of every frame sent by devices on your network is read from its radiotap header.
2. Over your other connection (Ethernet), the local subnet is pinged every 2 seconds so sleeping phones keep transmitting, and the ARP table maps MAC to IP and hostname.
3. Distance comes from the log-distance path-loss model: `d = 10 ^ ((RSSI_at_1m - RSSI) / (10 * n))`

## Notes

- **The laptop's Wi-Fi is disconnected while the program runs.** Internet stays up over Ethernet.
- **Accuracy is approximate.** Walls, bodies and phone orientation can shift the estimate by a factor of 2. For better results, place a device at a known distance and enter it in the calibration box of the details panel.
- **The direction on the radar is not real.** A single antenna can tell distance, not direction.
- Only devices on the **same band and channel** as the laptop are seen. Devices on 2.4 GHz or on cable appear in the "no signal" section.
- If the router has several BSSIDs on the same channel: `--extra-bssid aa:bb:cc:dd:ee:ff`

## If the program crashed and Wi-Fi did not come back

```bash
sudo ip link set wlo1 down && sudo iw dev wlo1 set type managed && sudo ip link set wlo1 up && sudo nmcli device set wlo1 managed yes
```

> Replace `wlo1` with your Wi-Fi interface name (`ip link` shows it).

## Tests

```bash
python3 tests/test_parse.py
```

## Responsible use

Only run this on a network you own or are allowed to inspect.

## License

[MIT](LICENSE)
