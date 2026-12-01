#!/usr/bin/env python3
# File purpose: Rebuilds the illustrated README demo from a room backdrop, SVG overlays and project logos.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

"""Render the silent display-management demo with FFmpeg's librsvg decoder.

The scene follows unsynchronized startup, a shared playlist start time, banners,
screen borders, an optional external beacon, a broadcast, link loss and screen power.
Run from any directory; --preview-dir also saves selected SVG/PNG review frames.
"""

import argparse
import base64
from html import escape
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

WIDTH, HEIGHT = 1280, 720
INTRO, DURATION = 3.0, 61.0
FPS, LOGO_LOOP = 10, 3.6
# Visible glass bounds in docs/images/monitoring-room.jpg, measured before
# placing the photograph beneath the 84 px masthead.
PHOTO_TOP = 84
PANELS = ((58, 62, 386, 223), (457, 62, 392, 223), (863, 62, 399, 224))

# Illustrative timings. Each display starts on its own (renderer start, then
# authenticated); only the playlist start time is shared, as in the renderer.
STARTUP = ((0.0, 2.8), (1.4, 5.4), (3.0, 6.6))
PLAYLIST_START, ROTATION = 8.0, 4.0
# Each banner, border, serial beacon and sound is a separate command.
ALERTS = (
    {"start": 16.0, "end": 23.0, "severity": "warning", "message": "Link congestion",
     "border": (16.1, 24.1), "sound": (16.4, 17.12)},
    {"start": 19.5, "end": 26.0, "severity": "critical", "message": "Database latency",
     "border": (19.6, 27.6), "sound": (19.9, 20.98)},
    {"start": 23.0, "end": 28.0, "severity": "info", "message": "Deployment in progress",
     "border": (23.1, 29.1), "sound": (23.4, 23.95)},
)
BEACON_ACTIVE = (19.7, 27.0)
BROADCAST = {"start": 30.5, "end": 35.5, "severity": "info",
             "message": "Maintenance tonight at 22:00", "sound": (30.7, 31.25)}
# The loaded pages keep rotating; the status N turns red once the loss is detected.
LINK_LOSS = {"display": 1, "start": 36.0, "detected": 36.6, "restored": 43.0}
# The controller's own wording one minute before a scheduled power-off.
REMINDER = {"start": 46.0, "end": 50.0, "severity": "warning",
            "message": "Screen will turn off in 1 minute"}
POWER_OFF, POWER_ON = 50.0, 54.0
BANNER_COLORS = {"info": "#1565c0", "warning": "#ef6c00", "critical": "#c62828"}
PHASES = ((0.0, 8.0, "STARTUP"), (8.0, 16.0, "PLAYLISTS"), (16.0, 30.0, "ALERTS"),
          (30.0, 36.0, "BROADCAST"), (36.0, 46.0, "LINK LOSS"),
          (46.0, 58.0, "SCREEN POWER"))
# Displays 02 and 03 rotate with one interval and start time, so they change together.
PLAYLISTS = (("Infrastructure",), ("Network", "Database", "Throughput"),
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


def _link_down(display, t):
    """Report whether one display's network link is down, detected or not."""
    return (display == LINK_LOSS["display"]
            and _during(t, (LINK_LOSS["start"], LINK_LOSS["restored"])))


def _link_lost(display, t):
    """Report whether one display's status N shows a detected link loss."""
    return (display == LINK_LOSS["display"]
            and _during(t, (LINK_LOSS["detected"], LINK_LOSS["restored"])))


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
        _rect(0, 0, WIDTH, PHOTO_TOP, "#faf9f6"),
        _image(23, 10, 184, 62, brand),
        '<path d="M229 25v34" stroke="#c4c9ca"/>',
        _text(254, 51, "Display management", 27, "#192729", 600),
        _text(1240, 47, "Monitoring room   /   Integration demo", 15, "#465658", 500, "end"),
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


def _dashboard(page, display, t, logos):
    """Illustrative monitoring pages with native-style corner and status overlays."""
    data_t = LINK_LOSS["start"] if _link_down(display, t) else t
    subtitle, key1, val1, key2, val2, chart, color, phase = PAGES[page]
    out = [_rect(0, 0, 400, 224, "#172125"),
           _text(18, 48, page, 22, "#eef2f1", 700),
           _text(18, 63, subtitle, 10, "#aab8b9"),
           '<path d="M18 72h362M18 123h362M201 80v35" stroke="#39464a"/>']
    for x, key, val in ((18, key1, val1), (216, key2, val2)):
        out += [_text(x, 87, key, 9, "#bdc9c9", 700), _text(x, 114, val, 24, color, 600)]
    out.append(_text(18, 141, chart, 11, "#d5dfdd", 600))
    left_label, right_label = "−15 min", "Now"
    if page == "Infrastructure":
        left_label, right_label = "Node 01", "Node 24"
        for i in range(24):
            load = 0.42 + 0.18 * math.cos(i * .71) + 0.12 * math.sin(i + int(t // 2) * .27)
            height = 45 * load
            out.append(_rect(18 + i * 15.2, 188 - height, 11.8, height, color))
    elif page == "Service health":
        for i in range(30):
            out.append(_rect(18 + i * 12.1, 152, 9.8, 34, color))
    else:
        out.append(_chart(color, phase, data_t))
    out += [_text(18, 201, left_label, 9, "#aab8b9"),
            _text(380, 201, right_label, 9, "#aab8b9", anchor="end"),
            _rect(6, 0, 73, 17, "#070909"),
            _text(12, 12, f"Display {display + 1:02}", 10, "#f4f7f6", 700),
            _rect(331, 0, 63, 17, "#070909"),
            _text(362, 12, _clock(t), 10, "#f4f7f6", 700, "middle"),
            _image(377, 207, 19, 13, logos["lost" if _link_lost(display, t) else "health"])]
    banner = _active_banner(display, t)
    if banner:
        out.append(_banner(banner))
    return "".join(out)


def _banner(alert):
    width = 43 + len(alert["message"]) * 7.5
    left = (400 - width) / 2
    return "".join((
        _rect(left + 1, 26, width, 27, "#000", 6, extra='opacity=".25"'),
        _rect(left, 23, width, 27, BANNER_COLORS[alert["severity"]], 6,
              "#fff", 'stroke-opacity=".28"'),
        f'<circle cx="{left+14}" cy="36.5" r="5.5" fill="none" stroke="white"/>',
        _text(left + 14, 40, "i", 9, "#fff", 700, "middle"),
        _text(208, 41, alert["message"], 12, "#fff", 700, "middle"),
    ))


def _active_banner(display, t):
    """Pick the per-display, broadcast or scheduled banner shown at a time."""
    for banner in (ALERTS[display], BROADCAST, REMINDER):
        if banner["start"] <= t < banner["end"]:
            return banner
    return None


def _waiting_logo(display, t, logos):
    """Restart the waiting animation whenever a display's status color changes."""
    started, connected = STARTUP[display]
    if t < started:
        return ""
    phase, since = ("info", started) if t < connected else ("success", connected)
    frames = logos[phase]
    return frames[int(round((t - since) * FPS)) % len(frames)]


def _monitor(display, t, logos):
    """Fit output to the glass, leaving the real bezel, shadows and desk visible."""
    x, y, width, height = PANELS[display]
    if t < STARTUP[display][0] or POWER_OFF <= t < POWER_ON:
        return ""
    out = [f'<g transform="translate({x} {PHOTO_TOP+y}) scale({width/400} {height/224})" '
           'opacity=".96">']
    if t < PLAYLIST_START:
        out += [_rect(0, 0, 400, 224, "#0a0c0d"),
                _image(65, 67, 270, 90, _waiting_logo(display, t, logos))]
    else:
        pages = PLAYLISTS[display]
        elapsed = _local_seconds(t) - _local_seconds(PLAYLIST_START)
        page = pages[int(elapsed // ROTATION) % len(pages)]
        out.append(_dashboard(page, display, t, logos))
    alert = ALERTS[display]
    if _during(t, alert["border"]):
        out.append(_rect(1, 1, 398, 222, "none", stroke=BANNER_COLORS[alert["severity"]],
                         extra='stroke-width="2"'))
    out.append('</g>')
    return "".join(out)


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
                "An administrator’s webhook sends alerts from the monitoring system to the NeoDSE API.")
    if t < 4:
        return ("The displays connect one at a time",
                "The logo is blue while connecting and turns green once the controller authenticates the display.")
    if t < PLAYLIST_START:
        return ("All playlists are scheduled for 09:00:08",
                "Each display preloads its pages and holds the waiting screen until the scheduled start.")
    if t < 12:
        return ("Three dashboards start together",
                "Display 01 stays on infrastructure. The other two each have several pages in their playlist.")
    if t < 16:
        return ("Two playlists rotate in sync",
                "Every four seconds, displays 02 and 03 advance to the next page.")
    if t < 19.5:
        return ("A link warning on display 01",
                "The webhook sends separate commands for the orange banner, screen border and sound.")
    if t < 23:
        return ("A database alert on display 02",
                "A separate serial command activates the optional amber beacon below the middle screen.")
    if t < 26:
        return ("A deployment notice on display 03",
                "The blue banner and border appear while the other displays finish their own alerts.")
    if t < BROADCAST["start"]:
        return ("The alerts clear independently",
                "Each banner and border has its own timer. A serial command switches off the beacon.")
    if t < 36:
        return ("A maintenance notice reaches all three displays",
                "The controller broadcasts the banner and sound separately. Each display reports its own result.")
    if t < LINK_LOSS["restored"]:
        return ("Display 02 loses its network connection",
                "The status logo turns red. Loaded pages keep rotating in step with Display 03.")
    if t < REMINDER["start"]:
        return ("Display 02 reconnects",
                "The status logo returns to green. The playlist has kept its place.")
    if t < POWER_OFF:
        return ("One minute until power-off",
                "The weekly schedule sends an on-screen reminder ahead of the 18:00 shutdown.")
    if t < POWER_ON:
        return ("The displays switch off at 18:00",
                "HDMI-CEC puts the displays in standby. Their Linux clients stay running.")
    return ("The displays switch on at 08:00",
            "The next morning, each screen shows the page scheduled for that time.")


def _footer(t):
    """Typeset the narration and chapter index outside the physical installation."""
    main, detail = _caption(t)
    out = [_rect(0, 554, WIDTH, 166, "#faf9f6"),
           _text(39, 601, main, 29, "#182728", 600),
           _text(40, 631, detail, 15, "#465658")]
    # The silent GIF transcribes each actual sound at its trigger time.
    sounding = [f"{i + 1:02}" for i, alert in enumerate(ALERTS) if _during(t, alert["sound"])]
    if _during(t, BROADCAST["sound"]):
        sounding = ["01", "02", "03"]
    if sounding:
        out.append(_text(1239, 630, "♪  Audio  /  " + " · ".join(sounding), 13,
                         "#385a70", 600, "end"))
    for i, (start, end, title) in enumerate(PHASES):
        left, width = 40 + i * 202, 190
        active = start <= t < end
        out += [_rect(left, 663, width, 2, "#d8ddda"),
                _text(left, 694, title, 12, "#1d5581" if active else "#5b686a",
                      700 if active else 500)]
        fraction = min(1, max(0, (t - start) / (end - start)))
        if fraction:
            out.append(_rect(left, 663, width * fraction, 2, "#3d779e"))
    return "".join(out)


def scene_svg(t, logos, room):
    """Composite the editorial frame, physical installation and timed display output."""
    t = round(t - INTRO, 1)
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
    """Sample the shipped waiting animations and completed green and red health N."""
    animations = {}
    for name in ('info', 'success'):
        directory = work / name
        directory.mkdir()
        run_ffmpeg('-i', root / f'assets/images/logo-status-{name}.gif',
                   '-vf', f'fps={FPS},scale=256:-1', '-frames:v', str(int(LOGO_LOOP * FPS)),
                   '-start_number', '0', directory / '%02d.png')
        frames = sorted(directory.glob('*.png'))
        if len(frames) != int(LOGO_LOOP * FPS):
            raise RuntimeError(
                f'{name}: expected {int(LOGO_LOOP * FPS)} frames '
                f'from the {LOGO_LOOP}-second logo loop')
        animations[name] = [image_uri(path) for path in frames]
    # Frame 59 contains the completed mark, before the native fade-out.
    brand = work / 'brand.png'
    run_ffmpeg('-i', root / 'assets/images/logo-status-info.gif',
               '-vf', 'select=eq(n\\,59),scale=256:-1', '-frames:v', '1', brand)
    health = {}
    for name in ('success', 'critical'):
        path = work / f'health-{name}.png'
        run_ffmpeg('-i', root / f'assets/images/logo-status-{name}.gif',
                   '-vf', 'select=eq(n\\,59),crop=650:430:40:100,scale=48:-1',
                   '-frames:v', '1', path)
        health[name] = image_uri(path)
    return animations, image_uri(brand), health


def render_demo(root, output, preview):
    """Render code-defined scenes and atomically replace the final GIF."""
    if shutil.which('ffmpeg') is None:
        raise RuntimeError('Install FFmpeg with its librsvg decoder before rendering the demo')
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.neodse-demo-', dir=output.parent) as directory:
        work = Path(directory)
        animations, brand, health = prepare_logos(root, work)
        frames = work / 'frames'
        frames.mkdir()
        if preview:
            preview.mkdir(parents=True, exist_ok=True)
        samples = {0, 20, 40, 60, 75, 80, 130, 170, 210, 240, 280, 315,
                   350, 370, 400, 440, 470, 520, 560}
        logos = {**animations, 'brand': brand,
                 'health': health['success'], 'lost': health['critical']}
        room = image_uri(root / 'docs/images/monitoring-room.jpg', 'image/jpeg')
        for number in range(int(DURATION * FPS)):
            t = number / FPS
            source = scene_svg(t, logos, room)
            frame = frames / f'{number:04d}.svg'
            frame.write_text(source)
            if preview and (number == 0 or number - int(INTRO * FPS) in samples):
                saved = preview / f'{number:04d}.svg'
                saved.write_text(source)
                run_ffmpeg('-i', saved, '-frames:v', '1', saved.with_suffix('.png'))
        palette = work / 'palette.png'
        run_ffmpeg('-framerate', str(FPS), '-i', frames / '%04d.svg',
                   '-vf', 'fps=1,palettegen=stats_mode=full',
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
