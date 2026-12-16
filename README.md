# esp-focusdns

DNS blocker for the whole network, running on an ESP32-S3. It applies the same
rules as focusdns on my laptop. Porn and anything that gets around the DNS is
blocked all day. Distractions (video, social, news, betting) are blocked from
02:00 to 18:00, Italian time.

Written for an ESP32-S3 N16R8 (16 MB flash, 8 MB octal PSRAM) on ESP-IDF 6.1.

## Setup

```sh
idf.py set-target esp32s3
idf.py menuconfig   # focusdns: Wi-Fi, static IP
idf.py build flash
```

The Wi-Fi password ends up in `sdkconfig`, which is gitignored.

Then put the ESP's address as the only DNS server in the router's DHCP (LAN)
settings. Don't put it in the WAN DNS: the ESP forwards to the router, so
that's a loop. If the router has to point at it anyway, set
`FOCUSDNS_UPSTREAM` to something else.

## What gets blocked

| When | What |
| --- | --- |
| always | `lists/always.txt` + HaGeZi `nsfw` + `doh-vpn-proxy-bypass`, minus `lists/always-except.txt` |
| 02:00 to 18:00 in Italy | `lists/custom.txt` + HaGeZi `gambling.medium`, minus `lists/allow.txt` |

Every entry also covers its subdomains, and the most specific match wins.
`always-except.txt` and `allow.txt` only take exact entries out of their lists:
a subdomain of something still on a list stays blocked.

The files in `lists/` are built into the firmware. The HaGeZi lists get
downloaded on the device once a week and saved to flash. A list that fails
to download, or comes back with 5000 domains or fewer, keeps its previous
version, and the download is retried in 15 minutes. Before the first download
only the built-in files are used.

Until NTP syncs the clock, it acts like it's focus time.

Domains are stored as 64-bit hashes, sorted, in PSRAM: ~240k domains take
about 2 MB, and a lookup is a binary search per label.

## Answers

They're the same bytes dnsmasq sends for `address=/domain/#`, so nothing
changes for the devices:

- A, AAAA and ANY for a blocked name get `0.0.0.0` / `::`, TTL 0,
  authoritative. Other types go upstream, like dnsmasq does.
- `use-application-dns.net` (Firefox's DoH canary) and `mask.icloud.com`
  (iCloud Private Relay) get NXDOMAIN. `mask.icloud.com` is also on the
  bypass list, so it ends up like dnsmasq answers it: `0.0.0.0` for A/AAAA, an
  empty answer for the rest.
- The question goes back exactly as it came, case included. If the query
  had EDNS, the answer carries an OPT with 1232.

Everything else is forwarded to the gateway, over UDP or TCP, the same way it
came in. There's no cache here and blocked answers have TTL 0, so the switch
at 02:00 and 18:00 hits the next lookup. Devices may still hold answers they
got before the switch, for as long as those answers' TTL.

## Status

`http://<ip>/` says which mode it's in and how many domains are on each list.
It's read only.

## Checking it against the laptop

`tools/compare.py` sends the same ~10k queries to both resolvers and diffs
the answers. The queries use random case and include EDNS, every type above
and a bit of TCP:

```sh
tools/compare.py 127.0.0.1:53 192.168.1.250:5300
```

The laptop's firewall doesn't let normal users send DNS anywhere but
localhost, so set `FOCUSDNS_TEST_PORT` for this. The two resolvers rarely
have the same version of the downloaded lists, so names that differ only for
that reason are counted separately.

## What it doesn't do

The laptop version also locks things down on the machine itself, with a
firewall, browser policies, Tor and files that can't be changed. None of that
can be done from a DNS server on the network, so the laptop keeps running its
own copy.
