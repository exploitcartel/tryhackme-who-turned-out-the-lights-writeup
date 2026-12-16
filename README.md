<div align="center">

<img src="assets/banner.svg" alt="A city skyline going dark from left to right, with a power line cut between two poles" width="100%"/>

# TryHackMe: Who Turned Out the Lights? (Advent of Cyber 2026, Day 15): Write-up

**One Wireshark capture, one User-Agent, and a beacon with a flag hidden in a longer reply**

![room](https://img.shields.io/badge/room-Who%20Turned%20Out%20the%20Lights%3F-ffd23f?style=for-the-badge&labelColor=0e0c0a)
![flag](https://img.shields.io/badge/flag-1%20of%201-ee7b30?style=for-the-badge&labelColor=0e0c0a)
![category](https://img.shields.io/badge/category-Network%20Traffic%20Analysis-9ad7ff?style=flat-square&labelColor=0e0c0a)
![tools](https://img.shields.io/badge/tools-Wireshark%20only-fff4d6?style=flat-square&labelColor=0e0c0a)

</div>

**Room:** [TryHackMe | Who Turned Out the Lights?](https://tryhackme.com/room/networktrafficanalysis-aoc2026-f9nsphgbrg)
**Category:** Network Traffic Analysis (Wireshark)
**Tools:** Wireshark only: no command line, no scripting, just filtering, clicking, and reading.

> [!IMPORTANT]
> **The whole case in one line:** the attacker sent three requests to the admin panel (refused, accepted with `gridops:black0ut`, then `POST /admin/blackout`), and every request of theirs carries the User-Agent `GET-Bandits/1.0`. The same User-Agent leads to a beacon whose one longer reply hides the flag.

> [!NOTE]
> **About the images.** Every step carries a real screenshot from the session, in order, including the intermediate ones that show no new information on their own (the raw packet-details/hex views next to their matching Follow Stream windows). One image (`12_cyberchef_gridops_decode.png`) is a reconstructed CyberChef render of the second base64 decode. It was built in the same tool and style as the first real CyberChef screenshot, and the input and output strings are the real values from the capture. The coloured figures in `assets/` are drawings made by `assets/make_assets.py` from the values in this write-up (the decoded credentials, byte counts and time gaps are computed there and checked against the screenshots).

## Scenario

The GET Bandits cut the power to Wareville. In the final minutes before the blackout, the SOC captured every packet crossing the network to `blackout.pcapng`. The job is to read that capture, confirm how the attackers took the grid offline, and pull out their signature and the flag they left behind. A second file, `training.pcapng`, is provided first to practise the exact same Wireshark skills on harmless traffic before touching the real case.

<div align="center">
<img src="assets/network-map.svg" alt="Three groups of hosts, a sieve labelled with the attacker User-Agent, and two groups kept" width="100%"/>
</div>

> **Figure 1.** The case as a map. The capture holds three groups of plain HTTP talkers: health checks (`10.10.44.x` to `198.51.100.45`, browser-style User-Agent), the attack (`10.80.106.200` to the admin panel `10.80.74.54`) and a beacon (`10.10.44.77` to `203.0.113.66:8080`). The attacker's User-Agent works like a sieve: the health checks do not carry it, while the attack and the beacon do. That is what makes the traffic separable.

---

## Task 2: What Is Network Traffic

Three definitional questions, answered directly:

| Question | Answer |
|---|---|
| What do we call a single "envelope" of data sent across a network? | **packet** |
| What piece of information acts like the "from" and "to" address on that envelope? | **IP address** |
| What is the name for a saved recording of network traffic? (four-letter term) | **PCAP** |

---

## Task 3: Getting Started With Wireshark (`training.pcapng`)

Opened `training.pcapng` and applied the first filter from McSkidy's sticky note:

```
http
```

![training.pcapng with the http filter applied](images/01_training_http_filter.png)

> **Figure 2.** `training.pcapng` as it first opens (the filter bar still shows `Apply a display filter`). Packets 1 to 3 are the TCP handshake from `172.16.99.10` to `172.16.99.60` on port 80, packet 4 is `GET / HTTP/1.1`, packet 8 is the `200 OK (text/html)` answer, and packet 16 is the next request, `GET /login`. The `http` filter keeps only the HTTP rows of this list. The capture type is `Linux cooked capture v2`.

**Follow HTTP Stream** on the first `GET /` request reassembles the full request/response in plain text. The page title is right there in the response body:

```html
<title>welcome</title>
```

![Follow HTTP Stream — page title "welcome"](images/02_training_stream_title.png)

> **Figure 3.** Follow HTTP Stream on `tcp.stream eq 0` (767 bytes). Red is the request (`Host: 172.16.99.60`, a Chrome-style `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` User-Agent), blue is the answer from `Werkzeug/3.1.8 Python/3.12.3` with `Content-Length: 468`. The body holds `<title>welcome</title>` and the heading `welcome to the wareville town portal`.

Next, filtering for the staff login page:

```
http.request.uri == "/login"
```

Two requests show up — one rejected, one accepted:

![Filtered to /login requests](images/03_training_login_filter.png)

> **Figure 4.** The filter bar turns green (valid expression) and two rows remain: packet 16 (202 bytes) and packet 28 (253 bytes), both `GET /login`. The second is 51 bytes longer, and that is exactly one extra header line: `Authorization: Basic ` (21 characters), the 28-character base64 value and the line break (2 bytes).

Clicking the accepted request and expanding **Hypertext Transfer Protocol → Authorization** shows the raw, base64-encoded `Authorization: Basic` header:

![Authorization header, base64-encoded, in the packet details/hex pane](images/04_training_login_auth_hex.png)

> **Figure 5.** Packet 28 selected, with the HTTP layer expanded: `Authorization: Basic dG93bmhhbGw6Z2luZ2VyYnJlYWQ=`. In the hex pane on the right the same text is highlighted byte by byte (`Authorization: Basic dG93bmhhbGw6...`). The TCP payload is 181 bytes.

Base64 is not encryption, just an encoding — decoded in CyberChef with a single `From Base64` operation:

![CyberChef — decoding the training login credentials](images/05_cyberchef_townhall_decode.png)

> **Figure 6.** CyberChef with one recipe step, `From Base64` (alphabet `A-Za-z0-9+/=`). The input is 28 characters, the output is `townhall:gingerbread`, 20 characters.

```
dG93bmhhbGw6Z2luZ2VyYnJlYWQ=  →  townhall:gingerbread
```

**Task 3 answers:**

| Question | Answer |
|---|---|
| Display filter for web traffic | `http` |
| Column showing which computer a packet was sent to | Destination |
| Single word in the training page's `<title>` | Welcome |
| Accepted staff login credentials | `townhall:gingerbread` |

---

## Task 4: Practical: Catching the GET Bandits (`blackout.pcapng`)

Opened `blackout.pcapng` and applied the same `http` filter:

![blackout.pcapng with the http filter applied](images/06_blackout_http_filter.png)

> **Figure 7.** The `http` filter on `blackout.pcapng`. Rows 4 to 32 are the health checks (`10.10.44.20`, `.21` and `.23` ask `198.51.100.45` for `GET /`, 198 bytes, and get `200 OK`, 185 bytes). Packet 41 is the first request to `10.80.74.54` (`GET /`, answered with 889 bytes). Then comes the sequence of the case: 55 and 59 (`/admin`, 401), 67 and 71 (`/admin`, 200), 79 and 83 (`POST /admin/blackout`, 200), and from packet 91 the `/checkin?id=N` requests. The selected row is packet 4, a health check, whose hex pane shows the ordinary `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` User-Agent.

Most of the early traffic is ordinary health-check polling between internal hosts (`10.10.44.x ↔ 198.51.100.45`, plain `GET /` → `200 OK`) — background noise, consistent with the rest of the network behaving normally. The traffic that stands out starts at packet 55: `10.80.106.200` hitting `/admin` on `10.80.74.54`, first rejected, then succeeding.

### Identifying the attacker

Clicking the second `/admin` request (the one that succeeds) and expanding the HTTP layer shows a non-browser `User-Agent`:

![Packet details — User-Agent: GET-Bandits/1.0](images/07_admin_useragent_details.png)

> **Figure 8.** The HTTP layer of an `/admin` request: `Host: 10.80.74.54`, `User-Agent: GET-Bandits/1.0`, `Accept: */*`. In this shot the selected row is packet 55 (the first `/admin` request, its link reads `Response in frame: 59`); the second request, packet 67, carries the very same User-Agent.

```
User-Agent: GET-Bandits/1.0
```

This string becomes the attacker's signature — every malicious request in the capture carries it, which is what makes the rest of the hunt possible.

The first `/admin` attempt, Follow HTTP Stream, is rejected outright:

![Follow Stream — first /admin attempt, 401 Unauthorized](images/08_admin_401_stream.png)

> **Figure 9.** Follow HTTP Stream on the first attempt. The request has no `Authorization` header at all. The answer is `401 UNAUTHORIZED` with `WWW-Authenticate: Basic realm="Wareville Power Grid Admin"`, the server clock reads `05:19:54 GMT`, and the 23-byte body is `Authentication required`.

```
HTTP/1.1 401 UNAUTHORIZED
WWW-Authenticate: Basic realm="Wareville Power Grid Admin"
```

The second attempt, same stream view, succeeds and returns the Grid Control Panel:

![Follow Stream — second /admin attempt, 200 OK, Grid Control Panel](images/09_admin_200_stream.png)

> **Figure 10.** The second attempt is `tcp.stream eq 5` (1338 bytes). The request now carries `Authorization: Basic Z3JpZG9wczpibGFjazB1dA==`, the server answers `200 OK` one second after the refusal (`05:19:55 GMT`), and the page is titled `Wareville Power Grid - Admin`, with the heading `Grid Control Panel`, the zone `Wareville Central` and the status `ONLINE`.

Scrolling the same stream further down shows the panel's shutdown form, the exact mechanism later used to cut the power:

![Grid Control Panel HTML — the Trigger Blackout form](images/10_admin_200_stream_cont.png)

> **Figure 11.** The end of the same page. The form posts to `/admin/blackout` with two hidden fields, `zone=all` and `action=shutdown`, and a button labelled `Trigger Blackout`. The page's style sheet already defines `.status-offline` in red: the panel is ready to show the OFFLINE state.

```html
<form method="POST" action="/admin/blackout">
<input type="hidden" name="zone" value="all">
<input type="hidden" name="action" value="shutdown">
<button type="submit">Trigger Blackout</button>
</form>
```

### Decoding the attacker's admin credentials

The successful request carries its own `Authorization: Basic` header, visible in the packet details/hex pane:

![Packet details — Authorization: Basic, base64-encoded](images/11_admin_auth_hex.png)

> **Figure 12.** The packet details of the successful request: `Authorization: Basic Z3JpZG9wczpibGFjazB1dA==`, the highlighted bytes in the hex pane, a TCP payload of 131 bytes and a link `Response in frame: 71`. The tab at the bottom, `Basic Credentials (16 bytes)`, is Wireshark's own decoded view of the header.

Decoded in CyberChef the same way as the training exercise:

![CyberChef — decoding the attacker's admin credentials](images/12_cyberchef_gridops_decode.png)

> **Figure 13.** `From Base64` turns `Z3JpZG9wczpibGFjazB1dA==` into `gridops:black0ut`, 16 bytes, the same count Wireshark shows. This image was reconstructed with the real input and output strings (see the note at the top).

```
Z3JpZG9wczpibGFjazB1dA==  →  gridops:black0ut
```

<div align="center">
<img src="assets/auth-decoder.svg" alt="Two rows of base64 groups, each group of four characters decoding into three coloured bytes" width="100%"/>
</div>

> **Figure 14.** What `From Base64` does, drawn out. Every group of four characters becomes three bytes, and the colours split the result into user, colon and password. The top row is the training login, the bottom row is the attacker's. The decoding is computed by the script that draws the figure, and its checks match the screenshots: 28 characters in and 20 bytes out for `townhall:gingerbread`, 16 bytes for `gridops:black0ut`.

### Confirming the blackout

Packet 79 is the `POST /admin/blackout` itself, carrying the same `Authorization` and `User-Agent`:

![Packet details — POST /admin/blackout](images/13_post_blackout_details.png)

> **Figure 15.** Packet 79 (306 bytes on the wire). The HTTP layer shows `POST /admin/blackout`, the same `Authorization` and `User-Agent: GET-Bandits/1.0`, `Content-Length: 24` and `Content-Type: application/x-www-form-urlencoded`. Wireshark decodes the body as an HTML form (`File Data: 24 bytes`) and links the answer in frame 83.

Follow HTTP Stream on that request shows the full exchange and the server's confirmation:

![Follow Stream — POST /admin/blackout, Grid Shutdown Confirmed](images/14_post_blackout_stream.png)

> **Figure 16.** `tcp.stream eq 6` (872 bytes). The request body `zone=all&action=shutdown` is 24 bytes, the `Content-Length` of the request. It has no trailing newline, so Follow Stream prints it glued to the first line of the answer. The answer is `200 OK` at `05:19:56 GMT`, again one second later, with `Grid Shutdown Confirmed`, `Zone: all` and `Current status: OFFLINE`.

```
POST /admin/blackout HTTP/1.1
Authorization: Basic Z3JpZG9wczpibGFjazB1dA==
User-Agent: GET-Bandits/1.0

zone=all&action=shutdown

HTTP/1.1 200 OK
<h1>Grid Shutdown Confirmed</h1>
<p>Zone: all</p>
<p>Current status: OFFLINE</p>
```

This is the packet that turned the lights off.

<div align="center">
<img src="assets/blackout-storyboard.svg" alt="Three panels: a refused request, an accepted request, and the blackout request with the bulb switched off" width="100%"/>
</div>

> **Figure 17.** The three requests as a storyboard, with the packet numbers and texts from Figures 9 to 16. The first is refused (`401`), the second returns the control panel (`ONLINE`), and the third switches the zone off (`OFFLINE`). No exploit was needed: the panel did what an authenticated admin asked.

<div align="center">
<img src="assets/packet-timeline.svg" alt="Three lanes on a 24 second axis: health checks, the attack and the beacon" width="100%"/>
</div>

> **Figure 18.** The whole capture on one axis, with times read from the packet list. The health checks are at 0, 1 and 2 seconds. The attack takes about three seconds: `GET /` at 3.04 s, the refused `/admin` at 4.06 s, the accepted one at 5.08 s and the `POST` at 6.09 s, each one about a second after the last. The first beacon leaves at 8.11 s, two seconds after the blackout reply, and the sixth and last at 23.19 s.

### Finding the flag

Later in the capture, `10.10.44.77` repeatedly polls `203.0.113.66:8080` on `/checkin?id=N`, carrying the same `GET-Bandits/1.0` User-Agent — this is the attacker's own command-and-control beacon, checking in from wherever they are actually operating from. The first beacon response is a plain acknowledgement:

![Follow Stream — /checkin?id=1, plain {"status":"ack"}](images/15_checkin_ack_stream.png)

> **Figure 19.** `tcp.stream eq 7`, the first check-in. The request is `GET /checkin?id=1` to `Host: 203.0.113.66:8080` with the attacker's User-Agent. The server is a different one (`BaseHTTP/0.6 Python/3.12.3`, speaking HTTP/1.0), the clock reads `05:19:58 GMT`, and the body is the 16-character `{"status":"ack"}`.

```json
{"status":"ack"}
```

Filtering down to every response from that host (`ip.addr == 203.0.113.66 && http.response`) shows five identical 88-byte acknowledgements and one outlier at 130 bytes — the response worth opening:

![Filtered responses from 203.0.113.66 — one response longer than the rest](images/16_checkin_responses_filtered.png)

> **Figure 20.** Six rows: packets 95, 108, 120, 132 and 144 are all 88 bytes, and packet 156, at 23.19 s, is 130 bytes. The beacon is not regular either: the gaps between replies are about 3, 4, 2, 2 and 4 seconds.

Follow HTTP Stream on that longer response reveals the flag riding alongside the usual acknowledgement:

![Follow Stream — the response carrying the flag](images/17_flag_stream.png)

> **Figure 21.** `tcp.stream eq 12`, the sixth check-in (`GET /checkin?id=6`). The server clock reads `05:20:13 GMT`, fifteen seconds after the first check-in, and `Content-Length` is 58 instead of 16. The body is the acknowledgement with the flag added in front.

```json
{"flag":"THM{gr1d_g03s_d4rk_1n_w4r3v1ll3}","status":"ack"}
```

<div align="center">
<img src="assets/beacon-heartbeat.svg" alt="A heartbeat trace with five equal beats and one taller beat, and the two reply bodies compared" width="100%"/>
</div>

> **Figure 22.** The beacon as a heartbeat: each spike is one reply, placed by time and drawn as tall as its frame (88 or 130 bytes). The last spike is the odd one. Below, the two bodies are compared by character count: `{"status":"ack"}` has 16 characters and the flag version has 58, which is 42 more, the same 42 bytes by which 130 exceeds 88. The extra part is the `"flag":"THM{...}",` insert.

**Task 4 answers:**

| Question | Answer |
|---|---|
| Attacker's User-Agent | `GET-Bandits/1.0` |
| Page requested to cut the power | `/admin/blackout` |
| Power Grid admin credentials | `gridops:black0ut` |
| Flag | `THM{gr1d_g03s_d4rk_1n_w4r3v1ll3}` |

---

## Task 5: Conclusion

No technical answer required — the final question is informational only (`Check` to complete), followed by an optional recommendation rating.

---

## Summary: full attack chain

1. **Reconnaissance / brute force on `/admin`** — `10.80.106.200` probes the Power Grid admin panel on `10.80.74.54`, first unauthenticated (`401`), then authenticated (`200`) with stolen/guessed credentials `gridops:black0ut`.
2. **Abuse of a legitimate admin function** — the attacker uses the panel's own shutdown form (`POST /admin/blackout`, `zone=all&action=shutdown`) to take the entire grid offline. No exploit was needed; this is valid admin functionality used by an unauthorized party.
3. **Attribution** — every malicious request shares the signature `User-Agent: GET-Bandits/1.0`, which is what made the traffic separable from the network's ordinary health-check noise.
4. **Command and control** — a separate, ongoing beacon from `10.10.44.77` to `203.0.113.66:8080` (`/checkin?id=N`), using the same User-Agent, is how the attacker checks in — and where the flag was ultimately planted.

### Defensive takeaways

- **HTTP Basic over plain HTTP gives the credentials away.** The password is only base64 encoded, so anyone who can read the traffic can read it. Use HTTPS, and prefer stronger authentication with a second factor for admin panels.
- **Sensitive admin actions need more than one login.** A single request was enough to switch off the whole zone. Add confirmation steps, rate limits and alerts on actions such as `POST /admin/blackout`.
- **A custom User-Agent is a cheap detection.** `GET-Bandits/1.0` stood out against the browser-style health checks. Alert on User-Agents that do not match known clients, knowing that an attacker can change it.
- **Watch for regular check-ins and odd reply sizes.** The beacon repeated against one external host, and the only reply that differed in size was the one that carried the data.

### About the images

Every step above carries a real screenshot from the session, in order, including the intermediate ones that show no new information on their own (the raw packet-details/hex views alongside their matching Follow Stream windows) — kept in so the full reasoning trail is visible, not just the conclusions. One image (`12_cyberchef_gridops_decode.png`) is a reconstructed CyberChef render of the second base64 decode, built in the same tool and style as the first real CyberChef screenshot, for visual consistency — the input and output strings are the real values taken directly from the capture.

> [!WARNING]
> The captures in this room are training material. Use these techniques only on traffic and systems you have permission to analyse.

---

<div align="center">

**exploitcartel ⚡ read the packets, find the signature**

</div>
