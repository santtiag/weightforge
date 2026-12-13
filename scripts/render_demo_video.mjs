#!/usr/bin/env node
/**
 * Renders WeightForge's 12-second 720p product film using headless Chromium CDP + ffmpeg.
 * Zero external dependencies (Node 22+/24+/26+ native WebSocket & fetch).
 */

import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const SCENE_URL = pathToFileURL(path.join(__dirname, "demo-scene.html")).href;
const OUT_DIR = path.join(REPO_ROOT, "site", "assets");

const FPS = 30;
const DURATION_SECS = 12;
const TOTAL_FRAMES = FPS * DURATION_SECS;
const WIDTH = 1280;
const HEIGHT = 720;
const DEBUG_PORT = 9241;

async function waitForCdp(port) {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      const tabs = await res.json();
      const page = tabs.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      if (page) return page.webSocketDebuggerUrl;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error("Timed out waiting for Chromium CDP");
}

function createCdpClient(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    const pending = new Map();

    ws.addEventListener("open", () => {
      resolve({
        send(method, params = {}) {
          return new Promise((res, rej) => {
            const id = nextId++;
            pending.set(id, { res, rej });
            ws.send(JSON.stringify({ id, method, params }));
          });
        },
        close() {
          ws.close();
        },
      });
    });

    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && pending.has(msg.id)) {
        const { res, rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(msg.error.message));
        else res(msg.result);
      }
    });

    ws.addEventListener("error", (err) => reject(err));
  });
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wf-film-"));
  const profileDir = path.join(tmpDir, "profile");
  const framesDir = path.join(tmpDir, "frames");
  fs.mkdirSync(profileDir, { recursive: true });
  fs.mkdirSync(framesDir, { recursive: true });

  const env = {
    ...process.env,
    HOME: profileDir,
    XDG_CONFIG_HOME: profileDir,
    XDG_CACHE_HOME: profileDir,
  };

  const chrome = spawn(
    "chromium",
    [
      "--headless",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--disable-crash-reporter",
      `--remote-debugging-port=${DEBUG_PORT}`,
      `--user-data-dir=${profileDir}`,
      `--window-size=${WIDTH},${HEIGHT}`,
      SCENE_URL,
    ],
    { env, stdio: "ignore" },
  );

  try {
    const wsUrl = await waitForCdp(DEBUG_PORT);
    const cdp = await createCdpClient(wsUrl);

    await cdp.send("Page.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: WIDTH,
      height: HEIGHT,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await cdp.send("Page.navigate", { url: SCENE_URL });
    await new Promise((r) => setTimeout(r, 400));

    console.log(`Capturing ${TOTAL_FRAMES} Chromium frames (${WIDTH}x${HEIGHT} @ ${FPS}fps)...`);
    for (let i = 0; i < TOTAL_FRAMES; i++) {
      const t = i / FPS;
      await cdp.send("Runtime.evaluate", {
        expression: `window.renderAt(${t.toFixed(4)})`,
      });
      const { data } = await cdp.send("Page.captureScreenshot", {
        format: "png",
        fromSurface: true,
      });
      const framePath = path.join(framesDir, `frame_${String(i).padStart(4, "0")}.png`);
      fs.writeFileSync(framePath, Buffer.from(data, "base64"));
    }

    cdp.close();

    // Copy poster (Scene 2 failover frame at t=6.8s) + 3 QA keyframes
    const posterSrc = path.join(framesDir, `frame_${String(Math.round(6.8 * FPS)).padStart(4, "0")}.png`);
    fs.copyFileSync(posterSrc, path.join(OUT_DIR, "demo-poster.png"));

    if (process.env.SAVE_QA_KEYFRAMES === "1") {
      fs.copyFileSync(path.join(framesDir, `frame_${String(Math.round(2.9 * FPS)).padStart(4, "0")}.png`), "/tmp/wf_v2_s1.png");
      fs.copyFileSync(path.join(framesDir, `frame_${String(Math.round(6.8 * FPS)).padStart(4, "0")}.png`), "/tmp/wf_v2_s2.png");
      fs.copyFileSync(path.join(framesDir, `frame_${String(Math.round(10.0 * FPS)).padStart(4, "0")}.png`), "/tmp/wf_v2_s3.png");
    }

    const pattern = path.join(framesDir, "frame_%04d.png");
    const mp4Path = path.join(OUT_DIR, "demo.mp4");
    const webmPath = path.join(OUT_DIR, "demo.webm");

    console.log("Encoding demo.mp4 (H.264)...");
    execFileSync(
      "ffmpeg",
      [
        "-y",
        "-framerate",
        String(FPS),
        "-i",
        pattern,
        "-c:v",
        "libx264",
        "-crf",
        "21",
        "-preset",
        "medium",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        mp4Path,
      ],
      { stdio: "ignore" },
    );

    console.log("Encoding demo.webm (VP9)...");
    execFileSync(
      "ffmpeg",
      [
        "-y",
        "-framerate",
        String(FPS),
        "-i",
        pattern,
        "-c:v",
        "libvpx-vp9",
        "-crf",
        "31",
        "-b:v",
        "0",
        "-row-mt",
        "1",
        webmPath,
      ],
      { stdio: "ignore" },
    );

    const mp4Kb = Math.round(fs.statSync(mp4Path).size / 1024);
    const webmKb = Math.round(fs.statSync(webmPath).size / 1024);
    const posterKb = Math.round(fs.statSync(path.join(OUT_DIR, "demo-poster.png")).size / 1024);
    console.log(`Done! mp4=${mp4Kb}KB, webm=${webmKb}KB, poster=${posterKb}KB`);
  } finally {
    chrome.kill("SIGKILL");
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
