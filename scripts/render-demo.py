#!/usr/bin/env python3
# File purpose: Rebuilds the illustrated README demo from a room backdrop, SVG overlays and project logos.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

"""Render the silent display-management demo with FFmpeg's librsvg decoder.

The scene follows startup, synchronized playlists, alerts, recovery from an
outage, scheduled power and a full-screen clock. All monitoring data is simulated.
Run from any directory; --preview-dir also saves selected SVG/PNG review frames.
"""

import argparse
import base64
from html import escape
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

WIDTH, HEIGHT = 1280, 720
INTRO, DURATION = 3.0, 61.0
FPS = 8  # Two frames per GTK activity tick (250 ms).
# Visible glass bounds in docs/images/monitoring-room.jpg, measured before
# placing the photograph beneath the 84 px masthead.
PHOTO_TOP = 84
PANELS = ((58, 62, 386, 223), (457, 62, 392, 223), (863, 62, 399, 224))

# Illustrative timings. Each display starts on its own (renderer start, then
# authenticated); only the playlist start time is shared, as in the renderer.
STARTUP = ((0, 3), (1, 4), (2, 5))
PLAYLIST_START, ROTATION = 8, 5
# Each banner, border, serial beacon and sound is a separate command.
ALERTS = (
    {"start": 16, "end": 21, "severity": "warning", "message": "High CPU on node 12",
     "border": (16.25, 22.25), "sound": (16.5, 17.5)},
    {"start": 19, "end": 23, "severity": "critical", "message": "Database latency",
     "border": (19.25, 25.25), "sound": (19.5, 20.75)},
    {"start": 22, "end": 26, "severity": "info", "message": "Deployment in progress",
     "border": (22.25, 27.25), "sound": (22.5, 23.5)},
)
BEACON_ACTIVE = (19.5, 26)
BROADCAST = {"start": 28, "end": 33, "severity": "info",
             "message": "Maintenance tonight at 22:00", "sound": (28.25, 29.25)}
PAGE_FAILURE = (33, 36)
LINK_LOSS = (36, 44)
DISCONNECT_GRACE = 5
# The controller's own wording one minute before a scheduled power-off.
REMINDER = {"start": 47, "end": 51, "severity": "warning",
            "message": "Screen will turn off in 1 minute"}
POWER_OFF, POWER_ON = 51, 54
BANNER_COLORS = {"info": "#1565c0", "warning": "#ef6c00", "critical": "#c62828"}
PHASES = ((0, 8, "STARTUP"), (8, 16, "PLAYLISTS"), (16, 28, "ALERTS"),
          (28, 33, "BROADCAST"), (33, 47, "CONNECTION"), (47, 58, "SCHEDULES"))
# Displays 02 and 03 rotate with one interval and start time, so they change together.
PLAYLISTS = (("Infrastructure",), ("Network", "Throughput", "Database"),
             ("Service health", "Storage"))
PAGES = {
    "Infrastructure": ("Hosts and service capacity", "HOSTS ONLINE", "24 / 24",
                       "CPU AVERAGE", "42%", "CPU by host", "#84b9df", 0.0),
    "Network": ("Core links and edge traffic", "UPLINK", "840 Mb/s",
                "PACKET LOSS", "0.02%", "Traffic over time", "#84b9df", 1.2),
    "Database": ("Queries and storage response", "QUERIES / SEC", "1,280",
                 "P95 LATENCY", "18 ms", "Query latency", "#bfade3", 2.1),
    "Throughput": ("Requests across the application", "REQUESTS / SEC", "3,420",
                   "SUCCESS RATE", "99.98%", "Application throughput", "#76c7ad", 3.0),
    "Service health": ("Customer-facing application status", "AVAILABLE", "99.99%",
                       "SERVICES", "12 / 12", "Availability history", "#76c7ad", 0.7),
    "Storage": ("Capacity and backup status", "USED CAPACITY", "61%",
                "LAST BACKUP", "02:00", "Write throughput", "#84b9df", 2.6),
}


def _text(x, y, value, size=12, color="#b8cce0", weight=400, anchor="start"):
    """Return escaped SVG text with explicit typography."""
    return (f'<text x="{x:g}" y="{y:g}" font-size="{size:g}" fill="{color}" '
            f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(value))}</text>')


def _rect(x, y, width, height, fill, radius=0, stroke="none", extra=""):
    """Return one rectangle with optional border and SVG attributes."""
    return (f'<rect x="{x:g}" y="{y:g}" width="{width:g}" height="{height:g}" '
            f'rx="{radius:g}" fill="{fill}" stroke="{stroke}" {extra}/>')


def _image(x, y, width, height, uri):
    """Place an embedded raster asset without adding external dependencies."""
    if not uri:
        return ""
    return (f'<image x="{x:g}" y="{y:g}" width="{width:g}" height="{height:g}" '
            f'href="{escape(uri, quote=True)}" preserveAspectRatio="xMidYMid meet"/>')


def _during(t, window):
    """Test a half-open time interval for independently timed outputs."""
    return window[0] <= t < window[1]


def _status(display, t):
    """Match ui/status_logo.c. Alert severity never changes connection health."""
    if display == 1:
        if _during(t, LINK_LOSS):
            return "critical"
        if _during(t, PAGE_FAILURE):
            return "warning"
    return "info" if t < STARTUP[display][1] else "success"


def _local_seconds(t):
    """Skip ahead between schedule events while keeping each shot in real time."""
    if t < REMINDER["start"]:
        seconds = 9 * 3600 + t
    elif t < POWER_OFF:
        seconds = 18 * 3600 - 60 + t - REMINDER["start"]
    elif t < POWER_ON:
        seconds = 18 * 3600 + t - POWER_OFF
    else:
        seconds = 8 * 3600 + t - POWER_ON
    return int(seconds)


def _clock(t):
    seconds = _local_seconds(t)
    return f"{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"


def _header(brand):
    """Identify the product and setting above the room view."""
    return "".join((
        _rect(0, 0, WIDTH, PHOTO_TOP, "#ffffff"),
        _image(23, 5, 240, 80, brand),
        '<path d="M285 22v40" stroke="#cbd5e1" stroke-width="2"/>',
        _text(312, 52, "Display management", 27, "#0f172a", 700),
        _text(1240, 49, "Monitoring room demo", 18, "#475569", 500, "end"),
    ))


def _chart(color, phase, t):
    """Plot a rolling series with new samples at two-second intervals."""
    out = []
    for y in (151, 169, 187):
        out.append(f'<path d="M18 {y}H380" stroke="#344247" stroke-width="0.8"/>')
    points = []
    for i in range(61):
        sample = i + int(t // 2)
        value = (0.46 + 0.15 * math.sin(sample * .19 + phase)
                 + 0.12 * math.sin(sample * .53 + phase)
                 + 0.08 * math.sin(sample * 2.63 + phase)
                 + 0.28 * (sample % 23 in (13, 14)))
        points.append(f"{18 + 362 * i / 60:.1f},{187 - 38 * value:.1f}")
    line = "M" + " L".join(points)
    out.extend((f'<path d="{line} V188 H18Z" fill="{color}" fill-opacity=".12"/>',
                f'<path d="{line}" fill="none" stroke="{color}" stroke-width="1.8"/>'))
    return "".join(out)


def _dashboard(page, display, t):
    """Sample web content. The GTK overlays are drawn separately."""
    status = _status(display, t)
    data_t = LINK_LOSS[0] if status == "critical" else t
    subtitle, key1, val1, key2, val2, chart, color, phase = PAGES[page]
    if page == "Database" and 18 <= t < 23:
        val2 = "860 ms"
    out = [_rect(0, 0, 400, 224, "#101e30"),
           _text(200, 44, page, 19, "#f1f5fa", 700, "middle"),
           _text(200, 64, subtitle, 11, "#b8c6d7", 400, "middle"),
           '<path d="M18 72h362M18 123h362M201 80v35" stroke="#344760"/>']
    for x, key, val in ((18, key1, val1), (234, key2, val2)):
        out += [_text(x, 87, key, 9, "#bdc9c9", 700), _text(x, 114, val, 24, color, 600)]
    out.append(_text(18, 141, chart, 11, "#d5dfdd", 600))
    left_label, right_label = "−15 min", "Now"
    if status == "warning":
        out.append(_text(200, 174, "Chart unavailable", 14, "#eeab4e", 600, "middle"))
    elif page == "Infrastructure":
        left_label, right_label = "Node 01", "Node 24"
        for i in range(24):
            load = 0.42 + 0.18 * math.cos(i * .71) + 0.12 * math.sin(i + int(t // 2) * .27)
            spike = i == 11 and 15 <= t < 21
            if spike:
                load = 0.98
            height = 45 * load
            out.append(_rect(18 + i * 15.2, 188 - height, 11.8, height,
                             "#eeab4e" if spike else color))
    elif page == "Service health":
        for i in range(30):
            out.append(_rect(18 + i * 12.1, 152, 9.8, 34, color))
    else:
        out.append(_chart(color, phase, data_t))
    out += [_text(18, 200, left_label, 9, "#b8c6d7"),
            _text(380, 200, right_label, 9, "#b8c6d7", anchor="end")]
    return "".join(out)


def _symbol(severity, x, y, size, accent=None):
    """Use the same paths and inverted information mark as ui/alert.c."""
    shape = {
        "info": "M42 0a42 42 0 1 0 -84 0a42 42 0 1 0 84 0Z",
        "warning": "M-44 37L-4 -35Q0 -43 4 -35L44 37Q47 43 40 43H-40Q-47 43 -44 37Z",
        "critical": "M-17 -42H17L42 -17V17L17 42H-17L-42 17V-17Z",
    }[severity]
    transform = {"info": "scale(1 -1)", "warning": "translate(0 10) scale(.85)",
                 "critical": ""}[severity]
    out = [f'<g transform="translate({x} {y}) scale({size/100})" '
           'stroke-linecap="round" stroke-linejoin="round">']
    if accent:
        out.append(f'<path d="{shape}" fill="#141f2e" stroke="#141f2e" '
                   'stroke-width="10" opacity=".68"/>')
    out += [f'<path d="{shape}" fill="none" stroke="{accent or "white"}" '
            f'stroke-width="{5 if accent else 8}"/>',
            f'<g transform="{transform}"><path d="M0 -20V4" stroke="white" '
            f'stroke-width="{9 if accent else 11}"/>',
            f'<circle cy="20" r="{5 if accent else 6}" fill="white"/></g></g>']
    return "".join(out)


def _banner(alert):
    width = 48 + len(alert["message"]) * 7.5
    left = (400 - width) / 2
    return "".join((
        _rect(left + 1, 26, width, 27, "#000", 6, extra='opacity=".25"'),
        _rect(left, 23, width, 27, BANNER_COLORS[alert["severity"]], 6,
              "#fff", 'stroke-opacity=".28"'),
        _symbol(alert["severity"], left + 16, 36.5, 15),
        _text(210, 41, alert["message"], 12, "#fff", 700, "middle"),
    ))


def _active_banner(display, t):
    """Pick the per-display, broadcast or scheduled banner shown at a time."""
    for banner in (ALERTS[display], BROADCAST, REMINDER):
        if banner["start"] <= t < banner["end"]:
            return banner
    return None


def _waiting_screen(display, t, accent):
    """Draw the three states of the monitor illustration in ui/waiting_screen.c."""
    start, connected = STARTUP[display]
    offline = t >= PLAYLIST_START
    if offline:
        title = "Connection lost"
        subtitle = "Trying to reconnect to the control server."
    elif t < start + 1:
        title = "Starting display"
        subtitle = "Waiting for the local control agent."
    elif t < connected:
        title = "Connecting to controller"
        subtitle = "Waiting for a connection to the control server."
    else:
        title = "Playlist scheduled"
        subtitle = "Playback will begin at the configured time."

    # The native artwork has a 336 x 144 drawing area above two centered labels.
    out = [_rect(0, 0, 400, 224, "#0b1019"),
           '<g transform="translate(112 31) scale(.525)" stroke-width="2" '
           'stroke-linecap="round" stroke-linejoin="round">',
           _rect(127, 22, 196, 110, "black", 5, extra='opacity=".45"')]
    for x in (150, 274):
        out += [_rect(x, 5, 16, 16, "#40526b", 3),
                f'<circle cx="{x+8}" cy="10" r="2" fill="#172130"/>']
    cable = "H63M101 81H122" if offline else "H122"
    out += [_rect(122, 16, 196, 110, "#263347", 5, "#4d6380"),
            _rect(127, 21, 186, 98, "#141f2e", 2),
            f'<path d="M22 115C22 88 37 81 56 81{cable}" fill="none" stroke="#4d6380"/>',
            _rect(17, 111, 10, 10, accent, 3),
            _rect(116, 76, 11, 10, accent, 2),
            f'<circle cx="305" cy="122.5" r="1.5" fill="{accent}"/>']
    if offline:
        out += [f'<path d="M76 75l12 12M76 87l12 -12M220 59V71" stroke="{accent}"/>',
                f'<circle cx="220" cy="70" r="22" fill="none" stroke="{accent}"/>',
                f'<circle cx="220" cy="80" r="1.5" fill="{accent}"/>']
    elif t >= connected:
        out += [_rect(185, 48, 70, 44, "none", 6, accent),
                _rect(166, 54, 12, 32, "none", 3, accent),
                _rect(262, 54, 12, 32, "none", 3, accent),
                f'<path d="M215 61L230 70L215 79Z" fill="{accent}"/>']
    else:
        for i, y in enumerate((53, 70, 87)):
            out += [f'<path d="M190 {y}H250" stroke="{accent}"/>',
                    _rect(200 + 25 * (i % 2), y - 5, 14, 10, accent, 3)]
    out += ['</g>', _text(200, 133, title, 20, "#f1f5fa", 700, "middle"),
            _text(200, 154, subtitle, 11.5, "#b8c6d7", 400, "middle")]
    phase = int((t - start) * 4) % 3
    for i in range(3):
        out.append(f'<circle cx="{190 + i * 10}" cy="177" r="2.4" fill="{accent}" '
                   f'opacity="{1 if i == phase else .3}"/>')
    return "".join(out)


def _playback(display, t, colors):
    """Draw the current page and the default overlays in GTK stacking order."""
    pages = PLAYLISTS[display]
    elapsed = (_local_seconds(t) - _local_seconds(PLAYLIST_START)) % 86400
    page = pages[elapsed // ROTATION % len(pages)]
    # Display 01 shows its hourly clock just after the next morning’s power-on.
    fullscreen = display == 0 and _local_seconds(t) % 3600 < 3
    out = [_dashboard(page, display, t)]
    if fullscreen:
        out += [_rect(80, 64, 240, 96, "#0a1426", 10, "white",
                      'fill-opacity=".75" stroke-opacity=".24"'),
                '<g font-family="DejaVu Sans Mono">',
                _text(200, 116, _clock(t), 43, "white", 700, "middle"), '</g>',
                _text(200, 142, "2026-12-30", 19, "#cce0ff", 400, "middle")]
    alert = ALERTS[display]
    # The default border and center symbol share a 500 ms visible phase.
    if _during(t, alert["border"]) and (t - alert["border"][0]) % 1 < 0.5:
        out.append(_rect(1.5, 1.5, 397, 221, "none", stroke=BANNER_COLORS[alert["severity"]],
                         extra='stroke-width="3"'))
        out.append(_symbol(alert["severity"], 200, 112, 45, colors[alert["severity"]]))
    out += [_rect(10, 0, 73, 18, "black"),
            _text(46.5, 13, f"Display {display + 1:02}", 10, "white", 700, "middle")]
    if not fullscreen:
        out += [_rect(327, 0, 63, 18, "black"), '<g font-family="DejaVu Sans Mono">',
                _text(358.5, 13, _clock(t), 10, "white", 700, "middle"), '</g>']
    banner = _active_banner(display, t)
    if banner:
        out.append(_banner(banner))
    return "".join(out)


def _monitor(display, t, logos):
    """Fit output to the glass, leaving the real bezel, shadows and desk visible."""
    x, y, width, height = PANELS[display]
    if t < STARTUP[display][0] or POWER_OFF <= t < POWER_ON:
        return ""
    status = _status(display, t)
    if t < PLAYLIST_START or (status == "critical" and t >= LINK_LOSS[0] + DISCONNECT_GRACE):
        screen = _waiting_screen(display, t, logos["colors"][status])
    else:
        screen = _playback(display, t, logos["colors"])
    mark = _image(370, 201, 22, 15, logos[status])
    return (f'<g transform="translate({x} {PHOTO_TOP+y}) scale({width/400} {height/224})">'
            f'{screen}{mark}</g>')


def _beacon(t):
    """Move the reflector hotspot inside the amber lens and light the nearby wall."""
    if not _during(t, BEACON_ACTIVE):
        return ""
    angle = (t - BEACON_ACTIVE[0]) * math.tau
    strength = (1 + math.cos(angle)) / 2
    x = 816 + 13 * math.sin(angle)
    return (f'<g transform="translate(0 {PHOTO_TOP})">'
            f'<ellipse cx="{x}" cy="355" rx="59" ry="39" fill="url(#spill)" '
            f'opacity="{.22 + .30 * strength}"/>'
            '<g clip-path="url(#lens)">'
            f'<ellipse cx="{x}" cy="355" rx="25" ry="27" fill="url(#lamp)"/>'
            f'<ellipse cx="{x}" cy="355" rx="3.2" ry="15" fill="#fff5b7" '
            f'opacity="{.35 + .6 * strength}"/></g></g>')


def _caption(t):
    """Explain the current action without inventing any product screen."""
    if t < 0:
        return ("One controller, three displays",
                "The first screen shows infrastructure. The other two rotate through live dashboards.")
    if t < 4:
        return ("Each display connects to the controller",
                "The blue N in the lower right turns green when the display is ready.")
    if t < PLAYLIST_START:
        return ("Playback starts at 09:00:08",
                "All three displays have the same start time. Each waits for its own clock to reach it.")
    if t < 13:
        return ("Three dashboards start together",
                "Display 01 has one page. Displays 02 and 03 have different playlists.")
    if t < 16:
        return ("Two screens change pages in sync",
                "Displays 02 and 03 advance every five seconds.")
    if t < 19:
        return ("High CPU usage on node 12",
                "A monitoring script sends a warning banner, a border and a sound to Display 01.")
    if t < 22:
        return ("Database latency triggers a critical alert",
                "Display 02 shows the alert. A separate serial command switches on the beacon below it.")
    if t < 25:
        return ("Display 03 announces a deployment",
                "The blue information symbol stays visible as the page changes.")
    if t < BROADCAST["start"]:
        return ("Each alert has its own timer",
                "Banners and borders expire independently. A serial command turns off the beacon.")
    if t < PAGE_FAILURE[0]:
        return ("A maintenance notice reaches the whole room",
                "The controller broadcasts a banner and a sound. Each display reports its own result.")
    if t < LINK_LOSS[0]:
        return ("A chart fails to load on Display 02",
                "The amber N indicates a content error. The controller connection is still healthy.")
    if t < LINK_LOSS[0] + DISCONNECT_GRACE:
        return ("Display 02 loses its connection",
                "The N turns red. Loaded pages keep rotating during the five-second grace period.")
    if t < LINK_LOSS[1]:
        return ("The connection is still down",
                "After five seconds the middle screen hides the dashboard and shows the connection error.")
    if t < REMINDER["start"]:
        return ("Display 02 reconnects",
                "The N turns green. The screen rejoins the playlist at the current time.")
    if t < POWER_OFF:
        return ("One minute until the screens switch off",
                "At 17:59 the controller sends the last reminder in the weekly power schedule.")
    if t < POWER_ON:
        return ("The screens switch off at 18:00",
                "HDMI-CEC puts the screens in standby. The Linux computers keep running.")
    return ("The screens switch on at 08:00",
            "Display 01 shows its hourly clock for three seconds while the playlist continues underneath.")


def _footer(t):
    """Typeset the narration and chapter index outside the physical installation."""
    main, detail = _caption(t)
    out = [_rect(0, 554, WIDTH, 166, "#ffffff"),
           _text(39, 601, main, 29, "#0f172a", 600),
           _text(40, 631, detail, 17, "#475569")]
    # The silent GIF transcribes each actual sound at its trigger time.
    sounding = [f"{i + 1:02}" for i, alert in enumerate(ALERTS) if _during(t, alert["sound"])]
    if _during(t, BROADCAST["sound"]):
        sounding = ["01", "02", "03"]
    if sounding:
        out.append(_text(1239, 630, "♪  Audio  /  " + " · ".join(sounding), 13,
                         "#1d4ed8", 600, "end"))
    for i, (start, end, title) in enumerate(PHASES):
        left, width = 40 + i * 202, 190
        active = start <= t < end
        out += [_rect(left, 663, width, 4, "#e2e8f0"),
                _text(left, 694, title, 13, "#1d4ed8" if active else "#475569",
                      700 if active else 500)]
        fraction = min(1, max(0, (t - start) / (end - start)))
        if fraction:
            out.append(_rect(left, 663, width * fraction, 4, "#2563eb"))
    return "".join(out)


def scene_svg(t, logos, room):
    """Composite the editorial frame, physical installation and timed display output."""
    t -= INTRO
    display_time = PLAYLIST_START if t < 0 else t
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="1280" height="720">',
           '<title>NeoDSE display management in a monitoring room</title>',
           '<defs><radialGradient id="spill"><stop stop-color="#ffd06d"/>'
           '<stop offset="1" stop-color="#ffa126" stop-opacity="0"/></radialGradient>'
           '<radialGradient id="lamp"><stop stop-color="#fff3b1"/>'
           '<stop offset=".4" stop-color="#ffc153" stop-opacity=".85"/>'
           '<stop offset="1" stop-color="#ff941f" stop-opacity="0"/></radialGradient>'
           '<clipPath id="lens"><rect x="796" y="332" width="41" height="47" rx="5"/>'
           '</clipPath></defs><g font-family="DejaVu Sans, sans-serif">',
           _header(logos["brand"]), _image(0, PHOTO_TOP, WIDTH, 470, room)]
    out.extend(_monitor(i, display_time, logos) for i in range(len(PANELS)))
    out.extend((_beacon(t), _footer(t), '</g></svg>'))
    return "".join(out)


def run_ffmpeg(*arguments):
    """Run the system FFmpeg without shell parsing or hiding failures."""
    subprocess.run(
        ['ffmpeg', '-hide_banner', '-loglevel', 'error', '-y',
         '-filter_threads', '1', '-filter_complex_threads', '1', *map(str, arguments)],
        check=True,
    )


def image_uri(path, mime="image/png"):
    """Embed a raster asset so each preview SVG is self-contained."""
    return f'data:{mime};base64,' + base64.b64encode(path.read_bytes()).decode('ascii')


def prepare_logos(root, work):
    """Keep the product wordmark separate from the renderer's tinted status N."""
    brand = work / 'brand.png'
    run_ffmpeg('-i', root / 'neodse-logo.png', '-vf', 'scale=480:-1:flags=lanczos', brand)
    header = (root / 'ui/renderer_state.h').read_text()
    colors = {}
    logos = {'brand': image_uri(brand), 'colors': colors}
    for name in ('info', 'success', 'warning', 'critical'):
        macro = f'STATUS_COLOR_{name.upper()}'
        match = re.search(rf'#define\s+{macro}\s+"(#[0-9a-fA-F]{{6}})"', header)
        if not match:
            raise RuntimeError(f'Cannot read {macro} in ui/renderer_state.h')
        colors[name] = match[1]
        red, green, blue = bytes.fromhex(colors[name][1:])
        path = work / f'{name}.png'
        run_ffmpeg('-i', root / 'assets/images/logo-status-mask.png',
                   '-vf', f'format=rgba,lutrgb=r={red}:g={green}:b={blue},scale=66:-1', path)
        logos[name] = image_uri(path)
    return logos


def palette_filter(colors):
    """Reserve the last palette row for small details lost to the room photo."""
    # The first eight swatches sample the navy wordmark and its blue-violet ramp.
    # FFmpeg fills a 16 x 16 palette in row order and keeps entry 255 transparent.
    swatches = ("#0b151f", "#1e64fc", "#305dfe", "#4558ff", "#5253ff", "#684cff",
                "#7a45ff", "#913fff", *colors.values(), *BANNER_COLORS.values())
    filters = ['fps=1', 'palettegen=max_colors=241', 'format=rgba']
    for x, color in enumerate(swatches):
        filters.append(f'drawbox=x={x}:y=15:w=1:h=1:color={color}:t=fill')
    return ','.join(filters)


def render_demo(root, output, preview):
    """Render code-defined scenes and atomically replace the final GIF."""
    if shutil.which('ffmpeg') is None:
        raise RuntimeError('Install FFmpeg with its librsvg decoder before rendering the demo')
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.neodse-demo-', dir=output.parent) as directory:
        work = Path(directory)
        logos = prepare_logos(root, work)
        frames = work / 'frames'
        frames.mkdir()
        if preview:
            preview.mkdir(parents=True, exist_ok=True)
        # Seconds relative to the start of the room sequence, after the opening shot.
        samples = (0, 2, 4, 6, 8, 13, 17, 20, 22.5, 26, 29, 34, 38, 42, 45, 48, 52, 55, 57)
        preview_frames = {0, *(int((INTRO + t) * FPS) for t in samples)}
        room = image_uri(root / 'docs/images/monitoring-room.jpg', 'image/jpeg')
        for number in range(int(DURATION * FPS)):
            t = number / FPS
            source = scene_svg(t, logos, room)
            frame = frames / f'{number:04d}.svg'
            frame.write_text(source)
            if preview and number in preview_frames:
                saved = preview / f'{number:04d}.svg'
                saved.write_text(source)
                run_ffmpeg('-i', saved, '-frames:v', '1', saved.with_suffix('.png'))
        palette = work / 'palette.png'
        run_ffmpeg('-framerate', str(FPS), '-i', frames / '%04d.svg',
                   '-vf', palette_filter(logos['colors']),
                   '-frames:v', '1', palette)
        result = work / 'demo.gif'
        run_ffmpeg('-framerate', str(FPS), '-i', frames / '%04d.svg', '-i', palette,
                   '-lavfi', 'paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle',
                   '-loop', '0', result)
        os.replace(result, output)
    print(f'Rendered {output}: {WIDTH}x{HEIGHT}, {DURATION:g} seconds, {FPS} fps (silent GIF).',
          flush=True)


def main():
    """Regenerate the README illustration and optional review stills."""
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=root / 'neodse-display-management.gif')
    parser.add_argument('--preview-dir', type=Path,
                        help='also save selected SVG/PNG stills to inspect the sequence')
    args = parser.parse_args()
    try:
        render_demo(root, args.output, args.preview_dir)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'Demo rendering failed: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
