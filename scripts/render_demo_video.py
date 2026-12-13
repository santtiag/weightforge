#!/usr/bin/env python3
"""Generates WeightForge's 12-second 720p product demo video (MP4 + WebM + PNG poster).

Uses pure stdlib Python + `/usr/bin/rsvg-convert` + `/usr/bin/ffmpeg` with zero external deps.
"""

from __future__ import annotations

import math
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

FPS = 30
DURATION_SECS = 12
TOTAL_FRAMES = FPS * DURATION_SECS
WIDTH = 1280
HEIGHT = 720

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = REPO_ROOT / "site" / "assets"


def ease_out(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 1.0 - math.pow(1.0 - t, 3)


def clamp01(v: float) -> float:
    return max(0.0, min(1.0, v))


def esc(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def render_svg_frame(frame_idx: int) -> str:
    t = frame_idx / FPS

    # Active act: 0 = One line (0..4s), 1 = Failover (4..8.5s), 2 = Verified (8.5..12s)
    act = 0 if t < 4.0 else (1 if t < 8.5 else 2)

    # Top chapter pill highlight colors
    def pill(idx: int, x: int, w: int, label: str) -> str:
        active = idx == act
        bg = "#1849FF" if active else "#EDF2F1"
        fg = "#FFFFFF" if active else "#4F6672"
        return (
            f'<rect x="{x}" y="44" width="{w}" height="38" rx="19" fill="{bg}"/>'
            f'<text x="{x + w / 2:.1f}" y="68" text-anchor="middle" '
            f'font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="16" '
            f'font-weight="600" fill="{fg}">{esc(label)}</text>'
        )

    pills = (
        pill(0, 620, 174, "1  One line")
        + pill(1, 808, 174, "2  Failover")
        + pill(2, 996, 174, "3  Verified")
    )

    # --- ACT 1: Code typing (visible from t=0..12, softly dimmed in acts 2/3) ---
    line1 = "import weightforge"
    line2 = "weightforge.patch_huggingface()"
    line3 = 'model = AutoModelForCausalLM.from_pretrained("qwen/qwen2.5-7b")'

    c1 = int(len(line1) * clamp01((t - 0.25) / 0.85))
    c2 = int(len(line2) * clamp01((t - 1.25) / 1.15))
    c3 = int(len(line3) * clamp01((t - 2.55) / 1.15))

    s1 = esc(line1[:c1])
    s2 = esc(line2[:c2])
    s3 = esc(line3[:c3])

    cursor_x = 128 + (c1 if c2 == 0 else (c2 if c3 == 0 else c3)) * 12.6
    cursor_y = 200 if c2 == 0 else (244 if c3 == 0 else 288)
    cursor_vis = 1.0 if (t < 3.9 and int(t * 2.5) % 2 == 0) else 0.0

    # --- ACT 2: Failover & Streaming Hash (t=4.0..12.0) ---
    act2_alpha = ease_out((t - 4.0) / 0.45)
    outage_p = ease_out((t - 4.4) / 0.4)
    reroute_p = ease_out((t - 5.0) / 0.8)
    dl_progress = ease_out((t - 5.5) / 2.7)

    hf_bg = "#FFF4E5" if outage_p > 0.4 else "#F4F7F6"
    hf_stroke = "#E68A00" if outage_p > 0.4 else "#DCE5E2"
    hf_status = "503 Outage" if outage_p > 0.4 else "Checking..."
    hf_status_col = "#B85C00" if outage_p > 0.4 else "#4F6672"

    mirror_bg = "#E8F0FF" if reroute_p > 0.3 else "#F4F7F6"
    mirror_stroke = "#1849FF" if reroute_p > 0.3 else "#DCE5E2"
    mirror_status = "14ms failover · streaming" if reroute_p > 0.3 else "Standby"
    mirror_status_col = "#1849FF" if reroute_p > 0.3 else "#4F6672"

    bar_w = 880 * dl_progress
    pct = int(round(dl_progress * 100))

    # --- ACT 3: Verified Seal & Compliance (t=8.5..12.0) ---
    act3_alpha = ease_out((t - 8.4) / 0.45)
    seal_slide = (1.0 - act3_alpha) * 16.0

    # Bottom global timeline bar
    timeline_w = 1096 * (t / DURATION_SECS)

    # Smooth fade-out on final 0.35s for clean loop
    loop_fade = 1.0 - clamp01((t - (DURATION_SECS - 0.35)) / 0.35) * 0.25

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" fill="none">
  <rect width="{WIDTH}" height="{HEIGHT}" fill="#F4F7F6"/>

  <!-- Main Architectural Stage Card -->
  <g opacity="{loop_fade:.3f}">
    <rect x="44" y="28" width="1192" height="664" rx="22" fill="#FFFFFF" stroke="#DCE5E2" stroke-width="2"/>

    <!-- Top Brand & Chapter Bar -->
    <g transform="translate(80, 44) scale(0.58)">
      <path d="M23 21V16.5C23 11.8 26.8 8 31.5 8H32.5C37.2 8 41 11.8 41 16.5V21" stroke="#1849FF" stroke-width="5.5" stroke-linecap="round"/>
      <path d="M16.8 22.5C17.3 20.4 19.2 19 21.4 19H42.6C44.8 19 46.7 20.4 47.2 22.5L53.3 49.4C54 52.5 51.6 55.5 48.4 55.5H15.6C12.4 55.5 10 52.5 10.7 49.4L16.8 22.5Z" fill="#1849FF"/>
      <path d="M32 28L40.5 37.5L32 47L23.5 37.5L32 28Z" fill="#0FB67A"/>
      <path d="M32 32.2L36.7 37.5L32 42.8L27.3 37.5L32 32.2Z" fill="#F4F7F6"/>
    </g>
    <text x="128" y="70" font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="22" font-weight="700" fill="#0E222E">WeightForge</text>
    {pills}
    <line x1="80" y1="104" x2="1200" y2="104" stroke="#E8EFED" stroke-width="1.5"/>

    <!-- ACT 1: 1-Line Python Code Panel -->
    <rect x="80" y="130" width="1120" height="196" rx="16" fill="#F8FAFA" stroke="#E2EAE8" stroke-width="1.5"/>
    <text x="110" y="164" font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="14" font-weight="600" fill="#4F6672">inference.py  —  zero code rewrite</text>
    <text x="110" y="214" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="21" fill="#1849FF" font-weight="600">{s1}</text>
    <text x="110" y="254" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="21" fill="#0E222E" font-weight="600">{s2}</text>
    <text x="110" y="294" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="21" fill="#3B5461">{s3}</text>
    <rect x="{min(cursor_x, 1140):.1f}" y="{cursor_y - 2}" width="10" height="24" rx="2" fill="#1849FF" opacity="{cursor_vis:.1f}"/>

    <!-- ACT 2: Multi-Source Failover & Streaming Verification -->
    <g opacity="{act2_alpha:.3f}">
      <!-- Source 1: Upstream Hub -->
      <rect x="80" y="352" width="330" height="96" rx="14" fill="{hf_bg}" stroke="{hf_stroke}" stroke-width="1.8"/>
      <text x="106" y="390" font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="19" font-weight="700" fill="#0E222E">Hugging Face Hub</text>
      <text x="106" y="422" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="15" fill="{hf_status_col}">{hf_status}</text>

      <!-- Reroute Arrow -->
      <line x1="418" y1="400" x2="478" y2="400" stroke="#1849FF" stroke-width="3" stroke-dasharray="7 5" opacity="{reroute_p:.3f}"/>
      <polygon points="484,400 472,393 472,407" fill="#1849FF" opacity="{reroute_p:.3f}"/>

      <!-- Source 2: Verified Private Mirror -->
      <rect x="492" y="352" width="356" height="96" rx="14" fill="{mirror_bg}" stroke="{mirror_stroke}" stroke-width="1.8"/>
      <text x="518" y="390" font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="19" font-weight="700" fill="#0E222E">Private Mirror · eu-central</text>
      <text x="518" y="422" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="15" fill="{mirror_status_col}">{mirror_status}</text>

      <!-- Source 3: IPFS + BitTorrent -->
      <rect x="872" y="352" width="328" height="96" rx="14" fill="#F4F7F6" stroke="#DCE5E2" stroke-width="1.5"/>
      <text x="898" y="390" font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="19" font-weight="700" fill="#0E222E">IPFS · S3 · BitTorrent</text>
      <text x="898" y="422" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="15" fill="#4F6672">3 healthy backups ready</text>

      <!-- Streaming BLAKE3 + SHA-256 Progress Bar -->
      <text x="80" y="486" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="15" fill="#4F6672">Streaming BLAKE3 + SHA-256 verification</text>
      <text x="1200" y="486" text-anchor="end" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="16" font-weight="700" fill="#0E222E">{pct}%</text>
      <rect x="80" y="500" width="1120" height="14" rx="7" fill="#E8EFED"/>
      <rect x="80" y="500" width="{bar_w * (1120 / 880):.1f}" height="14" rx="7" fill="{('#0FB67A' if pct == 100 else '#1849FF')}"/>
    </g>

    <!-- ACT 3: Cryptographic Seal & Compliance Ready -->
    <g opacity="{act3_alpha:.3f}" transform="translate(0, {seal_slide:.1f})">
      <rect x="80" y="544" width="440" height="84" rx="14" fill="#E5F9F0"/>
      <circle cx="118" cy="586" r="14" fill="#0FB67A"/>
      <path d="M112 586L116.5 590.5L125 581.5" stroke="#FFFFFF" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
      <text x="148" y="580" font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="19" font-weight="700" fill="#095E40">Ed25519 Verified · SafeTensors</text>
      <text x="148" y="608" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="14" fill="#137A55">blake3:72a673eb...d4f7350</text>

      <rect x="544" y="544" width="316" height="84" rx="14" fill="#E8F0FF"/>
      <text x="572" y="580" font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="18" font-weight="700" fill="#1236B8">EU AI Act Art. 53</text>
      <text x="572" y="608" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="14" fill="#1849FF">Status: Ready · ML-BOM ok</text>

      <rect x="884" y="544" width="316" height="84" rx="14" fill="#F4F7F6" stroke="#DCE5E2" stroke-width="1.5"/>
      <text x="912" y="580" font-family="Adwaita Sans, DejaVu Sans, sans-serif" font-size="18" font-weight="700" fill="#0E222E">Zero-Copy Export</text>
      <text x="912" y="608" font-family="Adwaita Mono, DejaVu Sans Mono, monospace" font-size="14" fill="#4F6672">Transformers · Ollama · vLLM</text>
    </g>

    <!-- Quiet Timeline Scrubber -->
    <rect x="80" y="654" width="1120" height="4" rx="2" fill="#E8EFED"/>
    <rect x="80" y="654" width="{timeline_w * (1120 / 1096):.1f}" height="4" rx="2" fill="#1849FF"/>
  </g>
</svg>
"""
    return svg


def _rasterize_frame(args: tuple[int, Path]) -> None:
    idx, frames_dir = args
    svg_path = frames_dir / f"frame_{idx:04d}.svg"
    png_path = frames_dir / f"frame_{idx:04d}.png"
    svg_path.write_text(render_svg_frame(idx), encoding="utf-8")
    subprocess.run(
        ["rsvg-convert", "-w", str(WIDTH), "-h", str(HEIGHT), str(svg_path), "-o", str(png_path)],
        check=True,
    )
    svg_path.unlink()


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        frames_dir = Path(tmp)
        print(f"Rendering {TOTAL_FRAMES} vector frames ({WIDTH}x{HEIGHT} @ {FPS}fps)...")
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_rasterize_frame, [(i, frames_dir) for i in range(TOTAL_FRAMES)]))

        # Save poster from t=9.5s (Act 3 verified state)
        poster_src = frames_dir / f"frame_{int(9.5 * FPS):04d}.png"
        poster_dst = OUT_DIR / "demo-poster.png"
        poster_dst.write_bytes(poster_src.read_bytes())

        mp4_path = OUT_DIR / "demo.mp4"
        webm_path = OUT_DIR / "demo.webm"
        pattern = str(frames_dir / "frame_%04d.png")

        print("Encoding demo.mp4 (H.264)...")
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-framerate",
                str(FPS),
                "-i",
                pattern,
                "-c:v",
                "libx264",
                "-crf",
                "23",
                "-preset",
                "medium",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
                str(mp4_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        print("Encoding demo.webm (VP9)...")
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-framerate",
                str(FPS),
                "-i",
                pattern,
                "-c:v",
                "libvpx-vp9",
                "-crf",
                "33",
                "-b:v",
                "0",
                "-row-mt",
                "1",
                str(webm_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    print(
        f"Done! mp4={mp4_path.stat().st_size // 1024}KB, "
        f"webm={webm_path.stat().st_size // 1024}KB, "
        f"poster={poster_dst.stat().st_size // 1024}KB"
    )


if __name__ == "__main__":
    main()
