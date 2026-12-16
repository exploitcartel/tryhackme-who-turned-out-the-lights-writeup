"""Generates the figures of this write-up with the Python standard library only.
usage: python make_assets.py
Writes banner.svg, network-map.svg, auth-decoder.svg, blackout-storyboard.svg, packet-timeline.svg, beacon-heartbeat.svg.
The decoded credentials, byte counts and time gaps are computed here and checked with assert against the values
visible in the screenshots. Palette: warm graphite, bulb gold, copper, ice blue, alarm red and sage."""
import base64
import html
import math
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SANS = "'Segoe UI','Helvetica Neue',Arial,sans-serif"
MONO = "Consolas,'SFMono-Regular','Courier New',monospace"
BG1, BG2 = '#0e0c0a', '#26201a'
INK, MUTE, DIM = '#fff4d6', '#b9ad98', '#6e6556'
GOLD, COPPER, ICE, RED, SAGE = '#ffd23f', '#ee7b30', '#9ad7ff', '#ff4057', '#9fe8a3'
CARD = '#16120e'
MK = {GOLD: 'gd', RED: 'rd', ICE: 'ic', SAGE: 'sg', COPPER: 'cp'}

# ---- facts read from the screenshots, checked below
TRAINING_B64 = 'dG93bmhhbGw6Z2luZ2VyYnJlYWQ='
ATTACK_B64 = 'Z3JpZG9wczpibGFjazB1dA=='
assert base64.b64decode(TRAINING_B64).decode() == 'townhall:gingerbread'
assert base64.b64decode(ATTACK_B64).decode() == 'gridops:black0ut'
assert len(TRAINING_B64) == 28 and len('townhall:gingerbread') == 20      # CyberChef: 28 in, 20 out
assert len(base64.b64decode(ATTACK_B64)) == 16                             # Wireshark: Basic Credentials (16 bytes)
POST_BODY = 'zone=all&action=shutdown'
assert len(POST_BODY) == 24                                                # Content-Length: 24
ACK = '{"status":"ack"}'
FLAG = 'THM{gr1d_g03s_d4rk_1n_w4r3v1ll3}'
FLAG_JSON = '{"flag":"%s","status":"ack"}' % FLAG
assert len(ACK) == 16 and len(FLAG_JSON) == 58                             # Content-Length 16 and 58
assert 130 - 88 == len(FLAG_JSON) - len(ACK) == 42                         # frame sizes differ by the same 42 bytes
T_401, T_200, T_POST, T_POST_REPLY, T_BEACON1 = 4.060806, 5.075834, 6.094497, 6.098085, 8.110459
assert round(T_200 - T_401, 3) == 1.015 and round(T_POST - T_200, 3) == 1.019 and round(T_BEACON1 - T_POST_REPLY, 3) == 2.012


def esc(s):
    return html.escape(str(s), quote=False)


def T(x, y, s, size=14, fill=INK, weight='normal', anchor='start', fam=SANS, op=1):
    return ('<text x="%.1f" y="%.1f" font-family="%s" font-size="%s" font-weight="%s" fill="%s" fill-opacity="%s" '
            'text-anchor="%s">%s</text>') % (x, y, fam, size, weight, fill, op, anchor, esc(s))


def M(x, y, s, size=12, fill=INK, weight='normal', anchor='start', op=1):
    return T(x, y, s, size, fill, weight, anchor, MONO, op)


def R(x, y, w, h, fill='none', stroke=None, sw=1.2, rx=10, op=1, extra=''):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%s" fill="%s" fill-opacity="%s"%s %s/>' % (x, y, w, h, rx, fill, op, st, extra)


def L(x1, y1, x2, y2, stroke, sw=1.5, dash=None, op=1, extra=''):
    d = ' stroke-dasharray="%s"' % dash if dash else ''
    return '<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="%s" stroke-opacity="%s"%s stroke-linecap="round" %s/>' % (x1, y1, x2, y2, stroke, sw, op, d, extra)


def P(d, fill='none', stroke=None, sw=1.5, op=1, extra='', anim=''):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<path d="%s" fill="%s" fill-opacity="%s"%s stroke-linecap="round" stroke-linejoin="round" %s>%s</path>' % (d, fill, op, st, extra, anim)


def C(cx, cy, r, fill='none', stroke=None, sw=1.2, op=1):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s" fill-opacity="%s"%s/>' % (cx, cy, r, fill, op, st)


def pill(x, y, w, h, label, color, tc='#0e0c0a', size=12):
    return R(x, y, w, h, color, None, 0, h / 2) + M(x + w / 2, y + h / 2 + size * 0.36, label, size, tc, 'bold', 'middle')


def flow(dur='1.4s'):
    return '<animate attributeName="stroke-dashoffset" from="0" to="-26" dur="%s" repeatCount="indefinite"/>' % dur


def marker(i, color):
    return ('<marker id="%s" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            '<path d="M0,0 L10,5 L0,10 z" fill="%s"/></marker>') % (i, color)


def svg(w, h, body, title):
    marks = '\n'.join(marker(MK[c], c) for c in MK) + '\n' + marker('mu', MUTE)
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s">\n'
            '<defs>\n<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="%s"/><stop offset="1" stop-color="%s"/></linearGradient>\n'
            '<radialGradient id="glow"><stop offset="0" stop-color="%s" stop-opacity="0.55"/><stop offset="1" stop-color="%s" stop-opacity="0"/></radialGradient>\n'
            '<pattern id="dots" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.2" fill="#ffffff" fill-opacity="0.06"/></pattern>\n'
            '<pattern id="hatch" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="8" height="8" fill="%s" fill-opacity="0.10"/><line x1="0" y1="0" x2="0" y2="8" stroke="%s" stroke-width="3" stroke-opacity="0.45"/></pattern>\n'
            '<clipPath id="all"><rect width="%d" height="%d" rx="18"/></clipPath>\n%s\n</defs>\n'
            '<g clip-path="url(#all)">\n<rect width="%d" height="%d" fill="url(#bg)"/><rect width="%d" height="%d" fill="url(#dots)"/>\n%s\n</g>\n</svg>\n') % (
        w, h, w, h, esc(title), BG1, BG2, GOLD, GOLD, DIM, DIM, w, h, marks, w, h, w, h, body)


def card(x, y, w, h, col, op=0.0, rx=12):
    return R(x, y, w, h, CARD, col, 1.6, rx) + (R(x, y, w, h, col, None, 0, rx, op) if op else '')


def bulb(cx, cy, r, on):
    g = []
    if on:
        g.append(C(cx, cy, r * 2.6, 'url(#glow)'))
    g.append(C(cx, cy, r, GOLD if on else '#241e17', GOLD if on else DIM, 2.4, 0.95 if on else 1))
    g.append(R(cx - r * 0.55, cy + r * 0.85, r * 1.1, r * 0.7, '#5b5143', None, 0, 3))
    g.append(R(cx - r * 0.4, cy + r * 1.5, r * 0.8, r * 0.35, '#3d3529', None, 0, 3))
    fx = [(-.35, .7), (-.35, -.1), (-.15, .2), (0, -.1), (.15, .2), (.35, -.1), (.35, .7)]
    g.append(P('M ' + ' L '.join('%.1f,%.1f' % (cx + a * r, cy + b * r) for a, b in fx), 'none', '#fff4d6' if on else DIM, 1.8))
    return ''.join(g)


# ================================================================ banner: skyline going dark
def banner():
    W, H = 1200, 440
    b = [T(60, 84, 'WHO TURNED OUT', 44, GOLD, '800'), T(60, 134, 'THE LIGHTS?', 44, GOLD, '800'),
         T(62, 172, 'ADVENT OF CYBER 2026  /  DAY 15', 16, INK, '800'),
         T(62, 198, 'Network traffic analysis with Wireshark only', 15, MUTE),
         pill(60, 232, 100, 28, '17 SHOTS', GOLD), pill(170, 232, 108, 28, 'WIRESHARK', ICE), pill(288, 232, 84, 28, '1 FLAG', COPPER),
         M(60, 422, 'exploitcartel', 15, DIM, 'bold')]
    b.append(C(700, 330, 300, 'url(#glow)', None, 0, 0.5))
    poles = [590, 770, 950, 1130]
    for x in poles:
        b.append(L(x, 70, x, 405, '#2f261c', 7))
        b.append(L(x - 24, 86, x + 24, 86, '#43362a', 5))
    for i in range(2):
        for dx in (-20, 20):
            pass
        b.append(P('M %d,86 Q %d,126 %d,86' % (poles[i] + 22, (poles[i] + poles[i + 1]) / 2, poles[i + 1] - 22), 'none', GOLD, 2.6, 0.9))
    # the cut span
    b.append(P('M %d,86 Q %d,112 %d,134' % (poles[2] + 22, poles[2] + 60, poles[2] + 70), 'none', GOLD, 2.6, 0.5))
    b.append(P('M %d,86 Q %d,112 %d,134' % (poles[3] - 22, poles[3] - 60, poles[3] - 70), 'none', DIM, 2.6, 0.9))
    sx, sy = (poles[2] + poles[3]) / 2, 118
    b.append(P('M %.1f,%.1f l 7,-16 l -3,0 l 8,-18 l -17,22 l 5,0 z' % (sx - 4, sy + 14), RED, None, 0, 1))
    widths = [56, 48, 70, 52, 76, 54, 64, 50, 68]
    heights = [150, 200, 120, 230, 170, 140, 210, 110, 160]
    x = 560
    for bi, (w, h) in enumerate(zip(widths, heights)):
        top = 400 - h
        b.append(R(x, top, w, h, '#1a150f', '#2f261c', 1.2, 4))
        cols, rows = (w - 12) // 14, (h - 16) // 20
        for r_ in range(rows):
            for c_ in range(cols):
                wx = x + 8 + c_ * 14
                p = max(0.0, 1.08 - (wx - 560) / 600.0)
                rnd = ((c_ * 37 + r_ * 101 + bi * 53) % 100) / 100.0
                lit = rnd < p
                b.append(R(wx, top + 10 + r_ * 20, 8, 11, GOLD if lit else '#261f17', None, 0, 1.5, 0.92 if lit else 1))
        x += w + 6
    b.append(L(540, 400, 1180, 400, '#2f261c', 3))
    return svg(W, H, '\n'.join(b), 'A city skyline with the windows lit on the left and dark on the right, and a power line cut between two poles')


# ================================================================ network map: the signature as a sieve
def network_map():
    W, H = 1000, 720
    b = [T(40, 50, 'THE USER-AGENT IS A SIEVE', 22, INK, '800'),
         T(40, 76, 'three groups of hosts talk plain HTTP, and only two of them carry the attacker signature', 14.5, MUTE)]
    lanes = [(MUTE, 'health checks', ['10.10.44.20 / .21 / .23', '->  198.51.100.45', 'GET /  ->  200 OK  (185 B)', 'User-Agent: Mozilla/5.0 (Windows NT', '10.0; Win64; x64) AppleWebKit/537.36'],
              'dropped', ['a browser-style User-Agent:', 'the background noise of the network'], False),
             (RED, 'the attack', ['10.80.106.200', '->  10.80.74.54  (Power Grid admin)', 'GET /, GET /admin (401, then 200)', 'POST /admin/blackout', 'User-Agent: GET-Bandits/1.0'],
              'kept: the admin panel', ['/admin answered 401, then 200', 'POST /admin/blackout: lights out'], True),
             (ICE, 'the beacon', ['10.10.44.77', '->  203.0.113.66:8080', 'GET /checkin?id=1 ... id=6', 'five replies of 88 B, one of 130 B', 'User-Agent: GET-Bandits/1.0'],
              'kept: the C2 beacon', ['six check-ins in 15 seconds', FLAG], True)]
    # sieve
    b.append(R(470, 104, 60, 556, CARD, GOLD, 2, 14))
    for r_ in range(15):
        for c_ in range(3):
            b.append(C(488 + c_ * 12, 124 + r_ * 36, 4.6, '#0e0c0a', GOLD, 1, 1))
    b.append(M(500, 96, 'GET-Bandits/1.0', 11.5, GOLD, 'bold', 'middle'))
    for i, (col, title, lines, verdict, vlines, keep) in enumerate(lanes):
        y = 116 + i * 190
        b.append(card(40, y, 340, 150, col, 0.06))
        b.append(M(58, y + 28, title.upper(), 13, col, 'bold'))
        for k, s in enumerate(lines):
            b.append(M(58, y + 54 + k * 19, s, 10.4, INK if k < 4 and not s.startswith('User-Agent') else MUTE, 'bold' if s.startswith('User-Agent: GET') else 'normal'))
        ay = y + 75
        if keep:
            b.append(L(382, ay, 466, ay, col, 3, '7 5', 1, 'marker-end="url(#%s)"' % MK[col]))
            b.append(L(534, ay, 616, ay, col, 3, '7 5', 1, 'marker-end="url(#%s)"' % MK[col]))
        else:
            b.append(L(382, ay, 440, ay, DIM, 3, '7 5', 0.8))
            b.append(L(446, ay - 11, 462, ay + 11, RED, 3.2)); b.append(L(462, ay - 11, 446, ay + 11, RED, 3.2))
        b.append(card(620, y, 340, 150, col if keep else DIM, 0.1 if keep else 0))
        if not keep:
            b.append(R(620, y, 340, 150, 'url(#hatch)', None, 0, 12, 0.7))
        b.append(M(638, y + 30, verdict.upper(), 13, col if keep else MUTE, 'bold'))
        for k, s in enumerate(vlines):
            is_flag = s == FLAG
            b.append(M(638, y + 62 + k * 24, s, 11.5 if not is_flag else 12.5, GOLD if is_flag else INK, 'bold' if is_flag else 'normal'))
        if keep and col == ICE:
            b.append(M(638, y + 128, 'the longer reply hides the flag', 10.5, MUTE))
        if keep and col == RED:
            b.append(M(638, y + 128, 'a legitimate admin function, used by the wrong party', 10.5, MUTE))
    return svg(W, H, '\n'.join(b), 'Three groups of hosts on the left, a sieve labelled with the attacker User-Agent in the middle, and two groups kept on the right')


# ================================================================ base64 decoder strips
def decoder_row(b, y, title, b64, plain, col_user, col_pass):
    b.append(M(40, y, title, 13, INK, 'bold'))
    colon = plain.index(':')
    n_groups = math.ceil(len(b64) / 4)
    x0 = 40 + (920 - n_groups * 128) / 2
    for g in range(n_groups):
        gx = x0 + g * 128
        chunk = b64[g * 4:g * 4 + 4]
        for k, ch in enumerate(chunk):
            b.append(R(gx + k * 30, y + 20, 27, 30, CARD, MUTE, 1.2, 5))
            b.append(M(gx + k * 30 + 13.5, y + 41, ch, 15, INK if ch != '=' else DIM, 'bold', 'middle'))
        raw = base64.b64decode(chunk)
        n = len(raw)
        b.append(L(gx + 60, y + 54, gx + 60, y + 82, MUTE, 1.6, '4 4', 0.9, 'marker-end="url(#mu)"'))
        ox = gx + 60 - n * 15
        for k in range(n):
            pos = g * 3 + k
            col = col_user if pos < colon else (GOLD if pos == colon else col_pass)
            b.append(R(ox + k * 30, y + 88, 27, 30, col, None, 0, 5, 0.18))
            b.append(R(ox + k * 30, y + 88, 27, 30, 'none', col, 1.4, 5))
            b.append(M(ox + k * 30 + 13.5, y + 109, chr(raw[k]), 15, col, 'bold', 'middle'))
    return colon


def auth_decoder():
    W, H = 1000, 640
    b = [T(40, 50, 'BASE64 IS NOT ENCRYPTION: FOUR CHARACTERS IN, THREE BYTES OUT', 21, INK, '800'),
         T(40, 76, 'the Authorization: Basic header hides nothing from anyone who can see the packet', 14.5, MUTE)]
    decoder_row(b, 116, 'training.pcapng  /login  (accepted request)', TRAINING_B64, 'townhall:gingerbread', ICE, COPPER)
    b.append(M(40, 256, 'dG93bmhhbGw6Z2luZ2VyYnJlYWQ=  ->  townhall:gingerbread    (28 characters in, 20 bytes out, as in CyberChef)', 11.3, MUTE))
    decoder_row(b, 316, 'blackout.pcapng  /admin  (the successful request)', ATTACK_B64, 'gridops:black0ut', RED, COPPER)
    b.append(M(40, 456, 'Authorization: Basic Z3JpZG9wczpibGFjazB1dA==  ->  gridops:black0ut    (16 bytes: the Basic Credentials tab)', 11.3, MUTE))
    for x, col, lab in ((40, ICE, 'user (training)'), (200, RED, 'user (attacker)'), (360, GOLD, 'the colon'), (500, COPPER, 'password')):
        b.append(R(x, 496, 16, 16, col, None, 0, 4, 0.3)); b.append(R(x, 496, 16, 16, 'none', col, 1.4, 4))
        b.append(M(x + 24, 509, lab, 11.5, MUTE))
    b.append(R(40, 534, 920, 70, CARD, GOLD, 1.5, 12))
    b.append(M(58, 562, 'no key and no secret are involved: one From Base64 step turns the header into user:password', 12.5, GOLD, 'bold'))
    b.append(M(58, 584, 'over plain HTTP the header travels in the open, which is why the same tool finds both logins', 12, MUTE))
    return svg(W, H, '\n'.join(b), 'Two rows of base64 groups, each group of four characters decoding into three coloured bytes of user colon password')


# ================================================================ storyboard
def storyboard():
    W, H = 1000, 720
    b = [T(40, 50, 'THREE REQUESTS: LOCKED, UNLOCKED, LIGHTS OUT', 22, INK, '800'),
         T(40, 76, 'the same client, the same User-Agent, and the same panel in three states', 14.5, MUTE)]
    panels = [
        (40, RED, 'GET /admin  without credentials', 'packets 55 and 59', True,
         ['GET /admin HTTP/1.1', 'Host: 10.80.74.54', 'User-Agent: GET-Bandits/1.0'],
         ['HTTP/1.1 401 UNAUTHORIZED', 'WWW-Authenticate: Basic', 'realm="Wareville Power Grid Admin"', 'Authentication required'], '401'),
        (360, GOLD, 'GET /admin  with credentials', 'packets 67 and 71', True,
         ['GET /admin HTTP/1.1', 'Authorization: Basic', 'Z3JpZG9wczpibGFjazB1dA==', 'User-Agent: GET-Bandits/1.0'],
         ['HTTP/1.1 200 OK', 'Grid Control Panel', 'Zone    Wareville Central', 'Status  ONLINE', '[ Trigger Blackout ]'], '200'),
        (680, RED, 'POST /admin/blackout', 'packets 79 and 83', False,
         ['POST /admin/blackout HTTP/1.1', 'Authorization: Basic Z3Jp...', 'Content-Length: 24', 'zone=all&action=shutdown'],
         ['HTTP/1.1 200 OK', 'Grid Shutdown Confirmed', 'Zone: all', 'Current status: OFFLINE'], '200')]
    for x, col, title, pk, lit, req, resp, code in panels:
        b.append(card(x, 110, 280, 560, col, 0.05))
        b.append(bulb(x + 140, 176, 30, lit))
        b.append(pill(x + 100, 232, 80, 22, 'HTTP ' + code, col if code != '200' or x > 400 else SAGE, size=11))
        b.append(M(x + 140, 280, title, 11.8, col, 'bold', 'middle'))
        b.append(M(x + 140, 298, pk, 10.5, MUTE, 'normal', 'middle'))
        b.append(M(x + 16, 332, 'REQUEST', 10, DIM, 'bold'))
        for k, s in enumerate(req):
            b.append(M(x + 16, 354 + k * 19, s, 9.9 if len(s) > 38 else 10.5, INK if k else GOLD, 'bold' if k == 0 else 'normal'))
        b.append(L(x + 16, 442, x + 264, 442, DIM, 1.2, '4 4'))
        b.append(M(x + 16, 466, 'RESPONSE', 10, DIM, 'bold'))
        for k, s in enumerate(resp):
            hot = (code == '200' and x > 400 and s.startswith(('Status', 'Current', '[ Trigger', 'Grid Shutdown')))
            colr = RED if (x > 600 and k >= 1) else (INK if not hot else col)
            b.append(M(x + 16, 488 + k * 19, s, 10.5, colr, 'bold' if hot or k == 0 else 'normal'))
    b.append(L(322, 390, 358, 390, MUTE, 2.4, '6 5', 0.9, 'marker-end="url(#mu)"'))
    b.append(L(642, 390, 678, 390, MUTE, 2.4, '6 5', 0.9, 'marker-end="url(#mu)"'))
    # LED row
    b.append(L(56, 592, 264, 592, DIM, 1.2, '4 4'))
    b.append(L(376, 592, 584, 592, DIM, 1.2, '4 4'))
    b.append(L(696, 592, 904, 592, DIM, 1.2, '4 4'))
    b.append(C(66, 622, 8, DIM, RED, 2)); b.append(M(86, 618, 'refused without a password', 11.2, RED, 'bold'))
    b.append(M(86, 638, 'the panel asks for Basic', 10.5, MUTE))
    b.append(C(386, 622, 8, SAGE)); b.append(M(406, 618, 'status LED: ONLINE', 11.2, SAGE, 'bold'))
    b.append(M(406, 638, 'the form posts zone=all', 10.5, MUTE))
    b.append(C(706, 622, 8, RED)); b.append(M(726, 618, 'status LED: OFFLINE', 11.2, RED, 'bold'))
    b.append(M(726, 638, 'no exploit, just the admin form', 10.5, MUTE))
    return svg(W, H, '\n'.join(b), 'Three panels: a refused request with a lit bulb, an accepted request showing the control panel, and the blackout request with the bulb switched off')


# ================================================================ packet timeline
def timeline():
    W, H = 1000, 720
    sc = 36.0
    X = lambda t: 60 + t * sc
    b = [T(40, 50, 'TWENTY-THREE SECONDS OF HTTP IN blackout.pcapng', 22, INK, '800'),
         T(40, 76, 'every dot is a request, the ring around it is the reply, numbers are Wireshark packet numbers', 14.5, MUTE)]
    YB = 520
    lanes = [(230, MUTE, 'HEALTH CHECKS   10.10.44.x -> 198.51.100.45'), (360, RED, 'THE ATTACK   10.80.106.200 -> 10.80.74.54'), (YB, ICE, 'THE BEACON   10.10.44.77 -> 203.0.113.66:8080')]
    for y, col, lab in lanes:
        b.append(M(60, y - 62, lab, 12, col, 'bold'))
        b.append(L(60, y, 924, y, col, 2, '3 6', 0.55))
    # axis
    ya = 584
    b.append(L(60, ya, 924, ya, MUTE, 2))
    for s in range(0, 25, 2):
        b.append(L(X(s), ya - 5, X(s), ya + 5, MUTE, 1.6))
        b.append(M(X(s), ya + 22, '%d s' % s, 11, MUTE, 'normal', 'middle'))
    noise = [(4, 8, 0.000143), (16, 20, 1.013042), (28, 32, 2.025945)]
    for q, a, t in noise:
        b.append(C(X(t), 230, 9, 'none', MUTE, 1.6)); b.append(C(X(t), 230, 5, MUTE))
        b.append(M(X(t), 206, '%d/%d' % (q, a), 10.5, MUTE, 'normal', 'middle'))
    attack = [(41, 45, 3.039339, 'GET /', True), (55, 59, 4.060806, '/admin 401', False), (67, 71, 5.075834, '/admin 200', True), (79, 83, 6.094497, 'POST blackout', False)]
    for q, a, t, lab, above in attack:
        x = X(t)
        b.append(C(x, 360, 11, 'none', RED, 1.8)); b.append(C(x, 360, 6, RED if q != 79 else GOLD))
        yy = 322 if above else 400
        b.append(M(x, yy, '%d/%d' % (q, a), 10.5, INK, 'bold', 'middle'))
        b.append(M(x, yy + 15, lab, 10.2, MUTE, 'normal', 'middle'))
    beacon = [(1, 95, 8.110957), (2, 108, 11.124604), (3, 120, 15.138554), (4, 132, 17.153173), (5, 144, 19.169838), (6, 156, 23.185561)]
    for i, pk, t in beacon:
        x = X(t)
        last = i == 6
        b.append(C(x, YB, 13 if last else 9, 'none', GOLD if last else ICE, 2))
        b.append(C(x, YB, 7 if last else 5, GOLD if last else ICE))
        b.append(M(x, YB - 26 if not last else YB - 22, 'id=%d' % i, 11, GOLD if last else INK, 'bold', 'middle'))
        b.append(M(x, YB + 36, 'pkt %d' % pk, 10.2, MUTE, 'normal', 'middle'))
    b.append(pill(X(23.185561) - 40, YB - 52, 80, 20, 'THE FLAG', GOLD, size=10.5))
    # gaps
    b.append(M(40, 632, 'GET /admin without credentials: 401 at 4.061 s.  With credentials: 200 at 5.076 s, %.3f s later.' % (T_200 - T_401), 11.8, INK))
    b.append(M(40, 654, 'POST /admin/blackout at 6.094 s: %.3f s after the successful login.' % (T_POST - T_200), 11.8, RED, 'bold'))
    b.append(M(40, 676, 'the first check-in leaves at 8.110 s, %.3f s after the blackout reply: the beacon starts right after the lights go out.' % (T_BEACON1 - T_POST_REPLY), 11.8, ICE, 'bold'))
    return svg(W, H, '\n'.join(b), 'Three lanes on a 24 second axis: health checks at the start, the attack between three and seven seconds, and six beacon check-ins afterwards')


# ================================================================ beacon heartbeat
def heartbeat():
    W, H = 1000, 700
    b = [T(40, 50, 'THE BEACON IS A HEARTBEAT, AND ONE BEAT IS LONGER', 22, INK, '800'),
         T(40, 76, 'six replies from 203.0.113.66, drawn by time and by size: five of 88 bytes and one of 130 bytes', 14.5, MUTE)]
    b.append(R(40, 100, 920, 270, '#0a0806', ICE, 1.6, 14))
    for gx in range(1, 12):
        b.append(L(40 + gx * 76.6, 100, 40 + gx * 76.6, 370, '#ffffff', 1, None, 0.05))
    for gy in range(1, 5):
        b.append(L(40, 100 + gy * 54, 960, 100 + gy * 54, '#ffffff', 1, None, 0.05))
    base = 330
    scx = 860.0 / 16.0
    X = lambda t: 70 + (t - 8.0) * scx
    beats = [(95, 8.110957, 88), (108, 11.124604, 88), (120, 15.138554, 88), (132, 17.153173, 88), (144, 19.169838, 88), (156, 23.185561, 130)]
    pts = ['M 40,%d' % base]
    for i, (pk, t, ln) in enumerate(beats):
        x = X(t)
        h = ln / 130.0 * 150
        pts.append('L %.1f,%d L %.1f,%d L %.1f,%.1f L %.1f,%d L %.1f,%d' % (x - 16, base, x - 7, base, x, base - h, x + 8, base + 14, x + 18, base))
    pts.append('L 960,%d' % base)
    b.append(P(' '.join(pts), 'none', ICE, 2.6, 1))
    # emphasise last beat
    x6 = X(23.185561)
    b.append(C(x6, base - 150, 16, 'url(#glow)'))
    b.append(C(x6, base - 150, 6, GOLD))
    for i, (pk, t, ln) in enumerate(beats):
        x = X(t)
        last = ln == 130
        b.append(M(x, 360, 'id=%d' % (i + 1), 10.8, GOLD if last else MUTE, 'bold', 'middle'))
        b.append(M(x, 128, '%d B' % ln, 11.5, GOLD if last else ICE, 'bold', 'middle'))
        b.append(M(x, 144, 'pkt %d' % pk, 9.6, DIM, 'normal', 'middle'))
    # json comparison
    b.append(M(40, 410, 'WHAT IS INSIDE THE REPLY (Content-Length is the number of characters in the body)', 12.5, INK, 'bold'))
    cw = 12.4
    b.append(M(40, 444, 'id=1 .. 5', 11.5, MUTE, 'bold'))
    b.append(R(130, 426, len(ACK) * cw, 28, ICE, None, 0, 6, 0.18)); b.append(R(130, 426, len(ACK) * cw, 28, 'none', ICE, 1.4, 6))
    b.append(M(130 + len(ACK) * cw / 2, 446, ACK, 13, ICE, 'bold', 'middle'))
    b.append(M(130 + len(ACK) * cw + 14, 446, '%d characters' % len(ACK), 11.5, MUTE))
    b.append(M(40, 500, 'id=6', 11.5, GOLD, 'bold'))
    segs = [('{"flag":"', ICE), (FLAG, GOLD), ('",', ICE), ('"status":"ack"', ICE), ('}', ICE)]
    assert ''.join(s for s, _ in segs) == FLAG_JSON
    x = 130
    for s, col in segs:
        w = len(s) * cw
        b.append(R(x, 482, w, 28, col, None, 0, 4, 0.2 if col == ICE else 0.34)); b.append(R(x, 482, w, 28, 'none', col, 1.3, 4))
        if len(s) > 4:
            b.append(M(x + w / 2, 502, s, 12.3 if col == GOLD else 11, col, 'bold', 'middle'))
        x += w
    b.append(M(130, 534, '%d characters: 42 more than the plain acknowledgement, the same 42 bytes by which 130 B exceeds 88 B' % len(FLAG_JSON), 11.5, MUTE))
    b.append(R(40, 566, 920, 100, CARD, GOLD, 1.5, 12))
    b.append(M(58, 592, 'ip.addr == 203.0.113.66 && http.response', 14, GOLD, 'bold'))
    b.append(M(58, 616, 'six rows, five of them the same 88 bytes: the one at 130 bytes is the reply worth opening', 12, INK))
    b.append(M(58, 638, 'Follow HTTP Stream on packet 156 (tcp.stream 12): the flag rides next to the usual acknowledgement', 12, MUTE))
    return svg(W, H, '\n'.join(b), 'A heartbeat trace with five equal beats and one taller beat for the reply that carries the flag, and the two reply bodies compared')


if __name__ == '__main__':
    for name, fn in (('banner.svg', banner), ('network-map.svg', network_map), ('auth-decoder.svg', auth_decoder),
                     ('blackout-storyboard.svg', storyboard), ('packet-timeline.svg', timeline), ('beacon-heartbeat.svg', heartbeat)):
        with open(os.path.join(HERE, name), 'w', encoding='utf-8') as f:
            f.write(fn())
        print('wrote', name)
