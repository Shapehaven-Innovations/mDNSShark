## mDNSShark

mDNSShark is an **open-source** iPhone app that shows what is on your local network. It uses Multicast DNS (mDNS), DNS-SD, and SSDP to find printers, media servers, IoT gadgets, and other services on your Wi-Fi, with no setup.

**Quick links:** [Features](#core-features) · [Security](#security-assessment) · [TLS Inspection setup](#setting-up-tls-inspection) · [Contribute](#contribute-and-collaborate)

## Simplicity and Privacy

Every scan runs on your phone, with **no external servers**. The one exception is a button you tap yourself: **Refresh CISA Data** on the Security tab downloads CISA's public vulnerability catalog and asks NIST's National Vulnerability Database (NVD) about specific device vendors. **View filing** on a device's FCC ID card opens fccid.io in an in-app Safari view, which sends that ID to the site. A request you write in Requests goes only to the address you typed. Your device list and scan results are never uploaded, but those NVD queries do name vendors seen on your network (see [Security Assessment](#security-assessment)). There is no telemetry, no analytics, and no trackers. Discovery needs only local network access; Packet Capture also asks you to allow a VPN configuration. If you deny local network access, scans find little beyond your router and the app shows a banner with an Open Settings button. Bluetooth scanning runs only while the app is in front and only after you tap Allow Bluetooth; the app never connects to a device unless you tap Read device info on it, and nothing about nearby devices leaves your phone.

<details>
<summary><strong>Terms in a Hurry</strong></summary>

- **TCP**: reliable, ordered connections (web pages, SSH). **UDP**: fire-and-forget packets (DNS, video calls).
- **SYN / SYN-ACK / ACK**: the three steps of a TCP handshake. **FIN**: "I'm done sending." **RST**: "abort now."
- **MSS**: the largest TCP payload per packet (1460 bytes here).
- **DNS**: turns names into IP addresses. **mDNS**: the same, for `.local` names on your LAN, with no server.
- **TLS**: the encryption behind HTTPS. **SNI**: the hostname a client announces at the start of a TLS handshake.
- **CA**: a certificate authority, whose signature makes a certificate trusted.
- **MITM**: a middle party that terminates TLS and re-encrypts it. That is what TLS Inspection does, with your consent.
- **QUIC**: HTTP/3, encrypted web traffic over UDP.
- **VPN / packet tunnel**: an iOS extension that receives the IP packets iOS routes into it. Here nothing leaves for a remote server.
- **pcap**: the standard packet capture file format, openable in Wireshark.
- **LAN**: your local Wi-Fi network.

</details>

## Core Features

- **Bonjour/mDNS (DNS-SD)**: Finds AirPlay receivers, printers, file sharing, and more. Every service is listed under the host that advertises it, keyed by that host's LAN address, so one device is one row even when it advertises many services or answers from a link-local or IPv6 address.
- **SSDP**: Finds UPnP devices such as smart TVs and internet gateways.
- **Local Subnet Scans**: Always sweeps the /24 subnet on TCP port 80; other ports are probed only on hosts already found.
- **FCC ID**: Type or scan the FCC ID on a device's label, see the registrant from a bundled copy of FCC grantee registrations (to March 2021), and open the public filing. Scanning reads text on the phone and saves no image.
- **OUI Lookups**: Matches a device's MAC-like address to its manufacturer.
- **Saved LAN devices**: Name devices, pick an icon, add notes, a type and a status (Known or Unrecognized), and choose the list order. Devices you saved but that are not in the current scan appear under Saved in the LAN list. Saved on the device only, in backups, and deletable in Settings, LAN Devices.
- **Device details**: Shows what each device answered, as received: HTTP status, Server, page title and login realm, SSH and RTSP replies, and model, firmware or serial from UPnP and router discovery. For HTTPS ports it also shows the certificate (names, dates, SHA-256) and whether iOS trusts its issuer.
- **Change history**: Compares each scan with the last one on the same network: new devices, devices not seen this scan, devices that returned, ports that opened or closed, and changed certificates. A port counts as closed only when the device refused the connection. A shortened scan, such as one from the widget, never marks a device as new, missing or returned. Not seen and returned need a network the app can recognise by its router or, once the capture profile is installed, by its Wi-Fi name. The last 60 scans are kept on the device beside the saved devices and are deleted with them. The latest scan's changes are free to read; earlier scans are part of Toolkit and are only hidden without it, never deleted.
- **Device list export**: Shares the scanned devices as text, or with Toolkit as CSV or JSON, with saved and network names, addresses, open ports and whether each device was probed. CSV cells that a spreadsheet could run as a formula start with an apostrophe.
- **Bluetooth LE nearby devices**: Lists nearby Bluetooth Low Energy devices from their advertisements inside Devices (filter LAN, Bluetooth; Bluetooth scans only when you tap its scan button), guesses their type from public Bluetooth SIG, Matter, Eddystone, Fast Pair, Swift Pair and Apple Continuity tables. A Bluetooth device is linked to a device on your Wi-Fi only when it broadcasts the same hardware address or HomeKit ID; the two rows stay separate. Company names and service owners come from the Bluetooth SIG assigned numbers, Apple model names from AppleDB (MIT), and product patterns from Home Assistant (Apache-2.0) and xiaomi-ble (Apache-2.0); service names come from Nordic Semiconductor's bluetooth-numbers-database (BSD-3-Clause). All of it is bundled and read on the device, and `scripts/update_ble_data.py` (run monthly by `.github/workflows/update-ble-data.yml`, which opens a pull request) refreshes it. During a read, a Heart Rate device also reports one heart rate measurement. Values that sensors broadcast in the open (BTHome, SwitchBot, Xiaomi MiBeacon, Ruuvi, Shelly, Govee) and the battery level of some earbuds are shown without connecting; a sensor that encrypts its values says so.
- **Security Assessment**: Flags risky exposed services and checks each manufacturer against CISA's Known Exploited Vulnerabilities (KEV) catalog and the NVD.
- **Sites contacted**: Analysis lists the sites your phone contacted during the current capture, with connections, data and last contact, and marks connections that repeat on a timer. Names come from DNS answers and TLS handshakes in the capture, so a site reached through cached or encrypted DNS can appear as an address, some sites can be missed, and iOS does not say which app made a connection. The list stays on the phone and is removed with the capture.
- **Requests** (in Packets): Write an HTTP request to a device on your network or to any HTTPS address, send it, and read the status, headers, body and timing of the reply. Start from an open web port in device details, from a captured request (Edit and resend, with Pro), or from a pasted cURL command. Plain HTTP goes only to addresses on your network. Redirects are followed only when you tap, methods that can change data ask first, and a certificate iOS does not trust can be approved only for a device on your network. iOS writes some headers itself, such as Host and Content-Length, and the editor marks them. Unsent requests stay in Drafts, and the last 50 sent are kept for 7 days, on the phone only.
- **TLS Inspection**: A local HTTPS proxy, built on a PacketTunnel extension, that decrypts and logs HTTPS traffic for analysis. Part of Pro.

## Security Assessment

The Security tab opens with the number of critical findings and warnings, in three lists: Warnings, Info and Accepted. The same finding on several devices is one row that opens to them. Each finding has its own page with what to do and what was seen. Check again asks only that device, and a device that does not answer keeps its earlier results. Accept marks something you run on purpose: it stops counting, and reports still list it as accepted. Acceptances are kept on the phone and deleted with the saved devices. Findings are exportable as a plain-text report or, with Toolkit, as a PDF. The report says how many devices were checked and how many were not probed. Everything is computed on-device from what the scan found.

### What it checks

Each device is assessed in four layers (code: `mDNSShark/Security/SecurityViewModel.swift`):

- **Exposed ports.** Every device is tried on 18 TCP ports, listed under Ports checked. NetBIOS, SMB, RDP and the VNC web page are only connected to and sent nothing. Telnet and FTP (cleartext logins) are Critical. VNC, RDP, SMB, NetBIOS, SSH, RTSP, and an admin or login page over plain HTTP are Warnings. UPnP, other HTTP, and HTTPS are Informational. From an SSH port the app also reads the version and the algorithm lists the server sends before any login, and names the ones that are weak by current standards. On the finding of an open SSH port, Check login methods asks the server which methods it accepts, without sending a password. Each finding shows its evidence, when it was first recorded, and what was not verified. Only ports confirmed by a successful TCP connection count as open; a port a device merely advertises over Bonjour or SSDP does not.
- **Changed certificate.** An HTTPS port whose certificate has a different name or issuer than in the last scan is a Warning. A new certificate with the same name and issuer is Informational, since many devices renew their own.
- **Bonjour services.** Services a device announces over mDNS (`_telnet._tcp`, `_ssh._tcp`, `_smb._tcp`, and so on) are Informational, since an advertisement does not confirm an open port.
- **Manufacturer advisories.** The device's manufacturer, as identified by the scan, is matched by whole word against 28 vendors in `mDNSShark/Resources/nist_cpe_map.json` (`vendorAdvisories`). A matched vendor is then checked against:
  - **CISA KEV** for 19 vendors (ASUS, NETGEAR, D-Link, TP-Link, Zyxel, QNAP, MikroTik, Ubiquiti, Hikvision, Dahua, DrayTek, Tenda, Reolink, TerraMaster, Netis, Edimax, Arcadyan, DZS, Apple).
  - **NVD** for 10 vendors that KEV barely covers, mostly ISP gateway makers (Arris/CommScope, Technicolor/Vantiva, Sagemcom, Humax, Sercomm, Askey, Hitron, Calix, GL.iNet, DZS). Rejected and Low-rated CVEs are dropped.

A manufacturer match means the vendor has known vulnerabilities somewhere in its product line, **not** that this device does. The app doesn't know the model or firmware version. So each device gets at most one grouped vendor finding, rated **Warning** (any KEV entry, or any NVD Critical/High) or **Informational** (NVD Medium only), and these are listed apart as "Vendor advisories" and left out of the "Devices with warnings" count. CVEs appear as tappable capsules by tier, and each expands into a list linking to nvd.nist.gov.

<details>
<summary>Where the data comes from, and limitations</summary>

- **Bundled KEV snapshot.** `mDNSShark/Resources/cisa_kev_snapshot.json` holds the KEV entries for the vendors above. Regenerate it with `python3 scripts/update_kev_snapshot.py`. NVD data is never bundled.
- **Refresh.** Only the **Refresh CISA Data** button starts one. `ThreatDatabase` runs two phases:
  1. **KEV.** Downloads the catalog from cisa.gov, checks it looks complete, filters it to the vendor table, and merges it over the bundled snapshot. An older cached catalog never overrides a newer bundled one.
  2. **NVD.** Queries only vendors on the current scan or seen in the last 30 days, skipping any fetched in the last 24 hours. Requests are spaced 6.5 seconds apart to respect NVD's rate limit, and each vendor's result is saved as it finishes. Most home networks have zero or one such vendor.
- **Cache.** Refreshed data lives in `Application Support/ThreatData/`, excluded from backups. The Security tab shows whether CISA and NVD data is bundled or refreshed, and flags anything over 30 days old.
- **Not during capture.** Refresh is disabled while the capture tunnel is up, and starting a capture cancels a refresh in progress. Otherwise the download would pass through the capture, and be decrypted by the app's own interceptor if TLS Inspection is on.

This product uses the NVD API but is not endorsed or certified by the NVD.

### Limitations

- Vendor-level only. Devices with an unidentified or unlisted manufacturer get no advisory finding.
- The port scanner captures SSH and HTTP banners that often include software versions, but they are not yet matched against NVD. Per-device version matching is tracked in `todo.md`.

</details>

## TLS Inspection

TLS Inspection makes mDNSShark a local man-in-the-middle proxy for HTTPS traffic through the device. It runs in a `PacketTunnel` Network Extension, entirely on-device.

To turn it on, jump to [Setting Up TLS Inspection](#setting-up-tls-inspection).

### Which Mode Do I Want?

Two Settings toggles combine: **Include LAN traffic** and **Enable TLS Inspection**. Internet works in all four modes.

| Mode | What is captured | What is not | Use it for |
| ---- | ---------------- | ----------- | ---------- |
| LAN off, TLS off | This phone's internet traffic, encrypted | Decrypted HTTPS, LAN traffic | Seeing who the phone talks to (DNS names, IP addresses, ports; SNI is visible when the pcap is opened in Wireshark) |
| LAN off, TLS on | Same, plus decrypted HTTPS requests and responses. UDP/QUIC on 443 is dropped so apps fall back to TCP | LAN traffic | Reading what apps send over HTTPS |
| LAN on, TLS off | Adds this phone's IPv4 traffic to other devices on the Wi-Fi subnet, router included. The app's own scan is left out unless you turn off "Leave out my scan traffic" in the Packets menu | Decrypted HTTPS | Seeing what this phone sends on the LAN, or, with that switch off, what a scan sends |
| LAN on, TLS on | Everything above, plus decrypted HTTPS to a LAN host by IP on port 443, with no certificate warning (tested with one self-signed host) | Nothing extra | Inspecting a device's web interface |

Apart from the multicast announcements every device on the Wi-Fi receives, only this phone's own traffic is seen, never what other devices send through the router.

### What a Capture Cannot Hold

- **ARP:** iOS hands the app IP packets only, so ARP frames never reach it. To record them, connect the iPhone to a Mac by cable, run `rvictl -s <UDID>`, then `sudo tcpdump -i rvi0 -w trace.pcap`. See [Apple's packet trace guide](https://developer.apple.com/documentation/network/recording-a-packet-trace).
- **IPv6:** the tunnel carries IPv4 only. IPv6 traffic goes out as usual without being captured, except mDNS, which the multicast listener records.

If a scan finds almost nothing, the network may be keeping devices apart. Guest networks and routers with client isolation or multicast filtering do this. Try your main Wi-Fi.

### Pricing

Discovery, subnet scans, device details, the latest changes, the text report, the text device list, PCAP export and sending requests, with 10 saved, are free. Two things are paid:

- **Toolkit**, a monthly or yearly subscription, also included in Pro: the device list as CSV or JSON, the security report as a PDF, change history older than the latest scan, unlimited saved requests, and requests pasted or copied as cURL commands.
- **Pro**, a monthly or yearly subscription with a **free trial**, or a one-time purchase: TLS Inspection and everything in Toolkit. Subscriptions can be canceled any time in Settings > Apple Account > Subscriptions.

Prices are set in App Store Connect and shown live in the app. TLS Inspection funds safe maintenance of an on-device certificate-generating proxy. If you'd rather contribute code, see [Contribute and Collaborate](#contribute-and-collaborate).

<details>
<summary>How it works, and diagnostics (for contributors)</summary>

`NEPacketTunnelProvider` hands the extension raw IPv4 packets with no socket API. So the extension acts as the device's TCP peer, its TLS server, and a TLS client to the real site. Code: `PacketTunnel/` (`PacketForwarder.swift`, `TLSInterceptor.swift`, `ChecksumHelpers.swift`).

Each connection takes one of two paths:

- **Plain relay** (TCP and UDP): the extension opens an `NWConnection` to the real server, sends SYN-ACK once it is ready, and relays bytes both ways.
- **Intercept**: used for TCP 443 when TLS Inspection is on and a CA key and certificate are present. The extension sends SYN-ACK at once, reads the SNI from the ClientHello, completes TLS with the device using a freshly minted leaf certificate, opens TLS to the real server, logs the decrypted requests, then flushes the response and closes.

Replies are hand-built IPv4/TCP packets with real checksums and segments up to the 1460-byte MSS.

Implementation notes:

- **MSS:** without the 1460 option the kernel sent 512-byte segments, so the SNI parser accepts a split `ClientHello`.
- **Sequence numbers:** only in-window segments advance `clientSeq`. Acking unsent bytes makes the kernel discard everything we send (RFC 9293 §3.10.7.4).
- **FIN:** ack `deviceFINSeq + 1`. One short and the device retransmits its FIN for about 18 seconds.
- **TLS bridge:** device and upstream TLS are joined through an `NWListener` pinned to `127.0.0.1`. A wildcard listener timed out on device.
- **Upstream trust:** verification is skipped only for private-IP destinations with no SNI, an IP SNI, a `.local` name, or a dotless name.
- **Timeouts:** 5 seconds for listener, loopback connect, and accept, and 10 for upstream, since Network.framework reports establishment failures as `.waiting`, not `.failed`.
- **Leaf certs:** EC P-256, valid for 25 hours starting one hour back, issued by the CA subject, with keys in the shared keychain access group and a 200-domain cache purged when the tunnel stops.

### Diagnostics

Console access to a network extension on a real iPhone is unreliable, so the extension reports on itself. These are intentional; do not remove them as dead code.

- **Error banner** (`tlsInterceptorLastError`): the app shows the extension's last non-benign drop reason in a dismissible banner. `tlsInterceptorDropCount` still counts drops, but its Settings line is disabled.
- **Unified log:** `log stream --level debug --predicate 'subsystem == "com.mDNSShark.PacketTunnel"'`. Key lines: `sendSYNACK to ...`, `device-facing TLS READY` (the device trusted the leaf), and `first write to device`. Hosts and addresses are logged as hashes, so lines of one flow can be matched without naming the site.
- **Packet capture:** the `.pcap` export includes the extension's own synthetic packets, tagged `[reconstructed]` in the capture view. The packet page lists the IP, TCP, UDP and DNS fields. The type of a payload is read from its bytes; HTTP and HTTPS say "by port number" when nothing in the packet shows it. A row carries a name when the TLS handshake of its connection, or a DNS reply for its address, gave one. A packet to or from a device of the last scan carries that device's name instead, when it was captured within an hour of the scan. Every inbound packet has headers the relay wrote, and with TLS Inspection on, TCP 443 is answered and encrypted by the app itself. Decrypted HTTPS requests are numbered `D-1`, `D-2`, ... on their own sequence and are neither written to the pcap nor counted in `totalPackets` (they appear as `decryptedRequests` in `capture-meta.json`), so frame N in the app is frame N in Wireshark. mDNS frames come from the extension's multicast listener and are counted in `totalPackets` and `reconstructedPackets`; `capture-meta.json` has an `mdnsListener` object with the listener status, interface, frame counts and whether TTLs and timestamps came from the kernel. Its `state` is `running` from the start of a capture and `complete` once the capture stopped normally, so `running` in an export means the extension was still going or was ended early. `availableMemoryAtStart` and `availableMemoryAtStop` are the bytes the extension could still use. Paired requests and responses are written to `exchanges.log` and shown under TCP > Decrypted; they are never written to the pcap. The sites on Analysis come from `sites.json`, written every two seconds while a capture runs. "Leave out my scan traffic" in the Packets menu is on by default: during a capture with LAN traffic on Wi-Fi, port, SSH and UDP probes go straight over Wi-Fi and are in neither the list nor the files. Device page requests, SSDP and mDNS stay in the capture. The page requests, and probes captured with the switch off, are hidden from the list while the switch is on, never from the files; the app knows those sent since it was launched.
- **Phone address in captures:** this phone appears as `100.64.0.1`, the capture tunnel's own address, not its Wi-Fi IP. `capture-meta.json` records both as `tunnelIP` and `deviceWiFiIP` (the first Wi-Fi address of the capture). When the phone joins another network during a capture, `lanRouteStatus` lists the time, the new subnet, its router and the new address.
- **Wireshark TCP warnings:** inbound TCP sequence numbers and window sizes are approximate, so Wireshark can report retransmissions and uncaptured ACKs that did not happen on the network. The display filter `!tcp.analysis.flags` hides the flagged packets.
- **Signposts:** each plain relay flow is an `OSSignposter` interval (`relayFlow`) in Instruments.

</details>

### Setting Up TLS Inspection

TLS Inspection needs a CA certificate that iOS trusts as a root. This has two halves, and the second is easy to miss: getting the CA into mDNSShark's keychain (so the extension can sign leaves), and installing the same CA as a trusted profile in iOS (so Safari and other apps accept those leaves). `Generate CA…` only does the first half. Until the second is done, every intercepted connection fails its handshake.

Settings offers three ways to get a CA:

| Option                 | When to use                                                   |
| ---------------------- | ------------------------------------------------------------- |
| **Import from Files…** | You have an existing `.cer`, `.pem`, or `.p12` / `.pfx` file  |
| **Paste PEM / P12…**   | You want to paste raw PEM certificate and/or private key text |
| **Generate CA…**       | You want mDNSShark to create a new CA key pair on-device      |

`Generate CA…` creates a P-256 key pair and a self-signed CA (`CN=mDNSShark CA`, valid three years), stores both in the keychain, and exports `mDNSShark-CA.cer` through the share sheet. If you import or paste a CA, include the **private key**; a certificate alone cannot sign leaves.

**Installing and trusting the CA:**

1. In mDNSShark, go to **Settings → TLS Inspection**, subscribe (the free trial starts here), then tap **Generate CA…**. The certificate buttons appear once you have access.
2. In the share sheet, choose **Save to Files**.
3. In the **Files** app, tap the saved `mDNSShark-CA.cer`. iOS shows "Profile Downloaded".
4. Go to iOS **Settings → General → VPN & Device Management**, tap the mDNSShark CA profile, and tap **Install**.
5. Go to **Settings → General → About → Certificate Trust Settings** and turn on **Enable Full Trust for Root Certificates** for the mDNSShark CA.
6. Back in mDNSShark Settings, turn on **Enable TLS Inspection**.

A warning sheet appears the first time you enable the feature.

The iOS trust profile survives rebuilds and reinstalls. If Settings shows "Install a CA certificate to enable" after a reinstall, generate or import again and repeat from step 3. A new CA is a different certificate, and the old profile won't trust its leaves.

### TLS Bypass List

Apps that use certificate pinning (banking, health, government) fail if intercepted. Add their domains to the **TLS Bypass List** in Settings:

- Enter a domain suffix (e.g. `bank.com`) and tap **+**.
- Any connection whose SNI matches a listed domain or one of its subdomains is passed through uninspected. In 1.9 the connection is closed instead, so the app or site fails to load while inspection is on. This is fixed in 1.10 (see issue #6).
- Swipe left to delete an entry.

**Apple's own services are bypassed by default.** The list ships with `mask.icloud.com` and `mask-h2.icloud.com` (Private Relay egress, which rejects inspecting proxies with `-9830`) and `gateway.icloud.com` (certificate-pinned, fails with `-9825`). This is not a bug in `TLSInterceptor.swift`; these services resist MITM by design. These defaults are pre-filled. In 1.9, Private Relay and iCloud traffic fails during an inspected capture (fixed in 1.10, see #6). Other pinned Apple hosts, such as `push.apple.com` (APNs) or a host named in the error banner, can be added the same way. The bypass list **can be cleared by a rebuild or reinstall**, which restores the three defaults.

### DNS Server

The extension uses configurable upstream DNS resolvers, a primary and a secondary. Settings has quick-select chips for Cloudflare (`1.1.1.1`), Quad9 (`9.9.9.9`), and Google (`8.8.8.8`). The default is Google Public DNS (`8.8.8.8`, `8.8.4.4`), so that provider sees lookups made during a capture. Only IPv4 addresses are accepted, and if none are valid the defaults are used. Changes apply on the next tunnel restart.

Reverse lookups of private addresses (PTR or ANY over UDP, such as `1.1.168.192.in-addr.arpa`) are answered inside the tunnel with "no such name", so a public resolver does not learn your local subnet from them. A resolver on the local network still receives them. Other record types and DNS over TCP are forwarded unchanged.

### Capture Filters

The **Capture** section in Settings has a chip for each protocol the capture view can show: `DNS`, `mDNS`, `HTTPS`, `HTTP`, `TCP`, `UDP`, `ICMP`. Tap a chip to turn it on or off. All are on by default. mDNS is multicast that iOS keeps on Wi-Fi and never routes into the tunnel, so the extension runs its own multicast listener on 224.0.0.251:5353 while the `mDNS` chip is on; those frames get IP and UDP headers rebuilt from socket metadata (payloads verbatim), are tagged `[reconstructed]`, and land in the same pcap with ordinary frame numbers. Only traffic to the joined group is received (no unicast mDNS replies to other hosts). The listener's last status shows under the chips. ARP is not captured.

**Delete Capture** removes the last capture's log, pcap and meta file from the app. Temporary export copies are not removed.

<details>
<summary>Shared settings and certificate storage (for contributors)</summary>

TLS settings live in a shared `UserDefaults` suite (`group.beta.mDNSShark`) so the app and the extension read the same configuration:

| Key                       | Type            | Default       |
| ------------------------- | --------------- | ------------- |
| `tlsInspectionEnabled`    | Bool            | `false`       |
| `tlsSubscriptionExpiry`   | Date?           | `nil`         |
| `tlsBypassList`           | JSON `[String]` | `["mask.icloud.com","mask-h2.icloud.com","gateway.icloud.com"]` |
| `dnsPrimary`              | String          | `8.8.8.8`     |
| `dnsSecondary`            | String          | `8.8.4.4`     |
| `captureFilterProtocols`  | JSON `[String]` | all protocols |
| `tlsInterceptorDropCount` | Int             | `0`           |
| `tlsInterceptorLastError` | String          | `""`          |

`PurchaseManager` mirrors the subscription or trial end date from StoreKit into `tlsSubscriptionExpiry`, since the extension has no StoreKit access. The extension checks it every 60 seconds, so an expired subscription or a refund turns interception off without a restart.

`tlsInterceptorDropCount` and `tlsInterceptorLastError` flow the other way, from the extension to Settings. They are the [Diagnostics](#diagnostics) channel and are meant to stay.

### Certificate Storage

CA and leaf material is stored in the iOS Keychain under the shared access group `group.beta.mDNSShark`:

| Item                              | Keychain class                            |
| --------------------------------- | ----------------------------------------- |
| CA certificate (`SecCertificate`) | `kSecClassCertificate`                    |
| CA private key (`SecKey`)         | `kSecClassKey`                            |
| Per-domain leaf private keys      | `kSecClassKey` (tag `mdns.leaf.<domain>`) |
| Per-domain leaf certificates      | `kSecClassCertificate`                    |

Every item uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: the extension can mint leaves while the phone is locked, and the CA private key is not included in backups. The first launch of 2.0 moves an existing CA to that class in place; it never deletes the CA, and tries again at the next launch if a step fails.

**Remove Certificate** in Settings asks for confirmation, then purges all CA items and disables inspection. It cannot remove the iOS profile, so an alert offers an Open Settings button (iOS opens the app's own Settings page); delete "mDNSShark CA" under Settings > General > VPN & Device Management yourself. Stopping the tunnel calls `LeafCertCache.purge()`, which deletes leaf items.

</details>

## System Requirements

1. **Device**: iPhone only.
2. **iOS**: 17.0 or later, for the app and the `PacketTunnel` extension.
3. **Network**: Wi-Fi is recommended for full scanning.
4. **Development (optional)**: a recent **Xcode** (verified with 26.5). TLS Inspection can't be tested in the Simulator; the extension and the CA trust flow need a real device.

## License

mDNSShark is released under the [Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE) and in the app under Settings > About > Acknowledgements.

## Contribute and Collaborate

- **Open Issues**: Report bugs or request features.
- **Pull Requests**: Share improvements or experiments.
- **Discussions**: Suggest changes or ask questions.
- **Code Comments**: Found a rough edge or a "why is this here" moment? Comment on a PR or open an issue. Annotating existing code is a low-friction way to help.

You don't need to be a Swift expert. Reporting a confusing UI flow, testing on a device we don't have, or asking "why does it work this way?" all help.

**No data collection, no lengthy setups, just on-device network discovery.**
