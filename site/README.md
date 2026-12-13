# WeightForge Showcase Site (Standalone)

This directory is a **100% independent static website** (zero build step, zero npm dependencies, zero references outside `site/`). You can deploy it directly from this monorepo or copy `site/` into its own repository.

## Deploy on Vercel

### Option 1 — Directly from this repository
1. In Vercel, click **Add New → Project** and import `santtiag/weightforge`.
2. Set **Root Directory** to `site`.
3. Leave **Framework Preset** as `Other`, **Build Command** empty, and **Output Directory** as `.`.
4. Click **Deploy**. `vercel.json` automatically configures clean URLs, security headers, and immutable Edge CDN caching for `assets/*` (logo, favicons, OG card, and 720p H.264/VP9 demo video).

### Option 2 — Completely separate repo or CLI
Copy the `site/` folder anywhere and run:

```bash
cd site
npx vercel --prod
```

## Local Preview

```bash
python3 -m http.server 8090 --directory site
```
