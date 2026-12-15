# Stegoframe

A steganographic transport middleware. Payloads are encrypted with AES-GCM-256 and hidden inside image carriers — either SVG vector art or PNG pixel noise. The carriers are indistinguishable from decorative images to anyone without the shared passphrase. Supabase Realtime handles cross-device delivery. The passphrase never leaves the client.

**Live:** <https://stegoframe.creadev.org> · Built by [Creadev.org](https://creadev.org)

---

## How it works

```
plaintext → AES-GCM-256 encrypt → binary payload
         → pack into image carrier (SVG or LSB PNG)
         → post carrier data URL to Supabase room
         → other participants receive via Realtime
         → decode carrier → decrypt → plaintext
```

The server (Supabase) only ever sees encrypted carrier images. Without the passphrase they are computationally indistinguishable from noise or abstract art. The room ID is public. The passphrase is not.

### Encoding modes

| Mode | Carrier looks like | Payload location |
|------|--------------------|-----------------|
| SVG  | Abstract gradient art | `<brn:secret>` base64 attribute |
| LSB  | Pixel noise / static | Least-significant bits of red channel pixels |

Both modes use the same encryption layer. Mode is fixed per room and shared via the URL query string.

### Binary framing

The ciphertext is wrapped in a `BRN:ENC:` packet, then carried in the image:

```
packet:   "BRN:ENC:" + hex(salt):hex(iv):hex(authTag):hex(ciphertext)
          (AES-256-GCM, PBKDF2-SHA256 100k, salt 16B, IV 16B)

LSB wire: [4-byte big-endian payload length][packet bytes]
          MSB-first, one bit per pixel, R-channel LSB, x-major
          (shared with Vant lib/stego.js - see docs/lsb-spec.md)
```

A carrier whose payload does not start with the `BRN:` magic reads as no payload (empty), never a garbage packet. Wrong passphrase = AES-GCM auth failure = null decode. Both cases are silent.

---

## Rooms

Room IDs are **derived from the passphrase** using SHA-256 (truncated to 6 characters). The passphrase never leaves the client, so the room URL is only guessable if someone knows the passphrase.

```
https://stegoframe.creadev.org/?r=abc123&m=svg
```

**Create flow:** Enter a passphrase → room ID is auto-generated → share the URL with others.

**Join flow:** Open the shared URL → enter the passphrase → verify you can decrypt existing messages (if any).

Rooms that exist but have no messages are automatically purged after **24 hours**. Active rooms expire after **7 days**. A live countdown is visible in the room header and the join screen. When a participant leaves, all messages and the room record are hard-deleted from the database.

### Session identity

Each browser tab generates a random UUID on first open (`sessionStorage`). This is the `sender_id` attached to every message, and determines "you" vs "them" in the UI. Session ID is tab-scoped — a new tab is a new participant identity.

### Display names

Each participant can set a display name (max 24 chars) shown beside their messages. Names are stored in `localStorage` and persist across sessions. They can be changed at any time using the ✎ button in the room header. Names are stored as plaintext in Supabase alongside the encrypted carrier — they are not sensitive.

---

## Security properties

- **Passphrase never transmitted.** Key derivation (PBKDF2-SHA256, 100,000 iterations) and all encryption/decryption happen client-side only.
- **Room ID derived from passphrase.** Room IDs are `SHA256(passphrase + salt)` — only knowable if you have the passphrase. This prevents room enumeration and squatting.
- **Supabase sees ciphertext only.** Every `carrier` column value is an encrypted data URL. No plaintext, no message content metadata.
- **Wrong passphrase = silent failure.** AES-GCM authentication tag mismatch returns null. No error leaks information about whether a payload exists.
- **Room TTL.** Rooms expire after 7 days (24 hours if empty). The expiry is stored in Supabase and enforced client-side; pg_cron automates server-side cleanup (see below).
- **Room wipe on leave.** Leaving a room hard-deletes all messages and the room row from Supabase. Realtime DELETE events propagate to all connected participants.
- **Display name sanitized.** Username input is stripped of HTML-dangerous characters and control codes before storage. Max 24 chars.
- **No auth layer.** The anon Supabase key is public by design. RLS policies permit all reads and inserts. Room access is protected by the passphrase-derived room ID.

---

## Limits (client-enforced)

| Limit | Value | Purpose |
|-------|-------|---------|
| Message length | 2,000 chars | Prevents oversized carriers |
| Carrier size | ~500 KB | Prevents database bloat |
| Room capacity | 500 messages | Keeps rooms from growing unbounded |
| Send rate | 1 msg/sec | Basic spam throttle |
| Send debounce | 300 ms | Prevents double-fire on fast Enter |
| Room TTL | 7 days | Prevents permanent room squatting |
| Display name | 24 chars | UI space and XSS hygiene |

Client-side limits provide fast UI feedback. The Cloudflare worker and Supabase RLS are the authoritative enforcement layer.

---

## Stack

| Layer | Technology |
|-------|-----------|
| Hosting | Cloudflare Pages (static) |
| Realtime DB | Supabase (Postgres + Realtime) |
| Rate limiting | Cloudflare KV (optional, via `_worker.js`) |
| Encryption | Web Crypto API — AES-GCM-256, PBKDF2-SHA256 |
| UI | React 18 (UMD, no build step) + Babel standalone |
| Fonts | DM Mono, Syne (Google Fonts) |

No build tools. No bundler. One HTML file.

---

## Self-hosting setup

### 1. Fork + clone the repo

```
https://github.com/dhaupin/stegoframe
```

### 2. Create a Supabase project

Go to [supabase.com](https://supabase.com), create a new project.

### 3. Run the Migration

In **Database → SQL Editor**, run the migration file `migrations/001_initial.sql` (or paste its contents).

This creates tables, RLS policies, indexes, pg_cron schedule, and enables extensions.

### 4. Enable Realtime

In **Database → Replication**, enable Realtime for the `messages` table.

### 5. Get credentials

In **Project Settings → API**, copy:
- **Project URL** — looks like `https://abcdefgh.supabase.co`
- **Publishable anon key** — the `sb_publishable_...` key (newer format) or the legacy JWT anon key. **Do not use the secret key.**

### 6. Connect to Cloudflare Pages

1. Go to [dash.cloudflare.com](https://dash.cloudflare.com) → Pages → Create a project → Connect to Git
2. Select your forked repo
3. Set build command: *(empty)*
4. Set output directory: *(empty)*
5. Click **Save and Deploy**

### 7. Set environment variables

In **Pages → your project → Settings → Environment variables**, add these for both Production and Preview:

| Variable | Value |
|----------|-------|
| `SUPA_URL` | `https://your-project-id.supabase.co` |
| `SUPA_ANON` | `sb_publishable_...` (your publishable anon key) |

Redeploy after setting these (or trigger a new deploy).

### 8. (Optional) Enable Cloudflare KV rate limiting

This limits page loads per IP to prevent bot abuse. If not set up, the app works fine without it.

1. In **Workers & Pages → KV**, create a namespace named `stegoframe`
2. In **Pages → your project → Settings → Functions → KV namespace bindings**, add:
   - Variable name: `SF_KV`
   - KV namespace: `stegoframe`
3. Redeploy

The worker rate-limits to **20 page loads per IP per 60 seconds** by default. This applies to initial page loads only — Supabase API calls go directly from the browser and are not affected. Adjust `RL_WINDOW_SEC` and `RL_MAX_HITS` in `_worker.js` to tune the limits.

---

## Human usage

1. Open the app, enter a display name (optional), passphrase, and encoding mode, create a room
2. Copy the room URL (⎗ button in header), share it with the other party out-of-band
3. They open the URL, enter the same passphrase, join the room
4. Type messages and send — each message is encrypted into a carrier image and posted to Supabase
5. The other party sees the carrier thumbnail and decoded plaintext in real time
6. To receive a carrier from outside the app (e.g. a saved file or copied data URL), use the ⊕ file picker or ⌗ paste bar
7. To change your display name mid-session, click the ✎ button in the header
8. When done, leave the room — this permanently wipes all messages and the room record from the database for all participants

---

## Machine / AI usage

See [`AGENTS.md`](./AGENTS.md) for the full integration reference.

Brief overview: AI systems interact with Stegoframe as a transport layer, not a chat UI. The codec is the primitive. The Supabase room is the channel. The passphrase is the shared secret established out-of-band between participating systems.

---

## Codec frame reference

```
Encryption:     AES-GCM-256
Key derivation: PBKDF2-SHA256, 100,000 iterations, 16-byte random salt
IV:             16 bytes random per message
Wire framing:   4-byte big-endian payload length + payload bytes
                (shared with Vant lib/stego.js — see docs/lsb-spec.md)
```

SVG carrier extraction:
```js
const m = svgText.match(/<brn:secret[^>]*>([A-Za-z0-9+/=]+)<\/brn:secret>/);
const packed = base64ToBytes(m[1]);  // "BRN:ENC:hex" packet, no binary header
```

LSB carrier extraction:
```js
// Read R-channel LSBs sequentially from pixel data, MSB-first
// First 32 bits = big-endian payload length N
// Next N*8 bits  = payload bytes ("BRN:ENC:hex_payload")
```

---

## URL format

```
?r=ROOM_ID&m=MODE
```

- `r` — 6-character room ID (lowercase alphanumeric)
- `m` — encoding mode: `svg` or `lsb`

The passphrase is never in the URL. The display name is never in the URL.

---

## File structure

```
index.html    — entire application (codec + UI + Supabase client)
_worker.js    — Cloudflare Pages worker (env injection + KV rate limiting)
README.md     — this file
AGENTS.md     — AI/agent integration reference
migrations/   — Supabase SQL migrations
tests/        — codec unit tests
```

No build step. No wrangler.toml. KV bindings are configured via the Cloudflare Pages dashboard.
