# Lockwell

Lockwell is a cross-device password manager and installable PWA. Vault encryption happens in the browser. The server stores only opaque encrypted data.

## Security model

- The master password never leaves the device.
- A per-user random salt and PBKDF2-SHA256 (600,000 iterations) derive a Master Key.
- HKDF-SHA256 splits that key into an AES-256-GCM encryption key and an auth key.
- The client sends only a SHA-256 hash of the auth key. The server stores an HMAC of that verifier using `LOCKWELL_PEPPER`.
- Every vault save uses a fresh 96-bit IV and AES-256-GCM.
- Stored fields: encrypted vault blob, salt, IV, revision, hashed auth verifier, email, and session metadata.
- Changing the master password re-encrypts the vault locally, then uploads the new blob.
- Encrypted backup export/import uses the same client-side cryptography.

If the master password is lost, use a recovery kit or an encrypted backup. Lockwell cannot recover either secret for you.

A recovery kit has two parts. The downloaded kit file holds only an encrypted copy of the vault. The recovery key is shown once on screen for you to print or write down. It is never sent to the server and never written into the kit file. Keep the key and the file in separate places, because anyone with both can open the vault. Setting or replacing a recovery kit requires the master password, not just a signed-in session.

## Features

- Logins with URL, username, password, TOTP, tags, categories, favorites, and notes
- Secure notes
- Search, filters, and favorites
- Password and passphrase generator with a strength meter
- Copy username, password, and TOTP with automatic clipboard clearing
- Auto-lock, lock on background, and instant lock
- Quick unlock with Face ID, fingerprint, Windows Hello, or the device screen lock
- Cloud sync with revision checks and conflict handling
- Offline unlock from an IndexedDB cache of the encrypted vault
- Encrypted version history for 30 days
- Per-login password history
- Recycle bin with 30-day restore
- Emergency recovery kit with a recovery key that never goes to the server
- Encrypted backups that can be restored without the sync server
- Light and dark mode, mobile-first layout, installable PWA

## Run locally

Requires Node.js 22.13 or newer.

Node + SQLite:

```bash
npm install
npm run dev
```

- App: http://127.0.0.1:5173
- API: http://127.0.0.1:8787

Cloudflare Worker + local D1:

```bash
cp .dev.vars.example .dev.vars
npm run dev:worker
```

`npm run dev:worker` builds the PWA, applies local D1 migrations, and starts Wrangler.

Production-style Node process:

```bash
npm run build
npm start
```

Then open http://127.0.0.1:8080

Environment variables:

- `PORT` — HTTP port (default `8080` in production, `8787` in development)
- `LOCKWELL_DB` — SQLite path (default `data/lockwell.sqlite`)
- `LOCKWELL_INVITE_CODE` — code a person must enter to create an account (16 characters or more). Share it only with people you want on the server, and change or remove it afterwards.
- `LOCKWELL_OPEN_REGISTRATION` — set to `1` to let anyone register. Off by default.
- `LOCKWELL_PEPPER` — server secret used to hash auth verifiers, session tokens, and dummy prelogin salts. Required when `NODE_ENV=production`: the server refuses to start without it. Generate one with `openssl rand -base64 48`.

## Who can create an account

A deployed server is closed to new sign-ups by default. Set `LOCKWELL_INVITE_CODE` to let invited people register: they enter the code on the Create a vault screen. Remove the code once everyone is in and registration closes again. Existing accounts are not affected either way. Local development (`npm run dev`) stays open.

## Quick unlock

Settings has a "Quick unlock on this device" option. Once on, the unlock screen offers "Unlock with this device", which uses Face ID, a fingerprint, Windows Hello, or the device's screen lock instead of the master password.

- It is set up per device and per browser, and turning it on requires the master password.
- The device creates a passkey. A copy of the vault key is stored on the device, encrypted with a secret only that passkey can produce (the WebAuthn PRF extension). Nothing is sent to the server.
- The master password always still works. It is required on a new device, and after a master password change or sign-out, which both turn quick unlock off.
- Anyone who can pass the device's screen lock can open the vault, so use it only on devices you control.
- It needs a browser and device that support passkeys with the PRF extension. Where they do not, the option says so and the master password is used as before.

## Clipboard clearing

Copied passwords are cleared from the clipboard after the delay set in Settings. Browsers only let a page change the clipboard while it is in front, and some only during a click or key press. If Lockwell is in the background when the delay ends, the clear runs the next time you return to it. If you never return, the password stays on the clipboard, so on a shared computer copy something else afterwards.

Where the browser lets Lockwell read the clipboard, it clears only if the copied password is still there. Where it does not, Lockwell clears whatever is on the clipboard.

## Sign-in limits

Two limits apply to sign-in. Each IP address gets 12 attempts per account every 15 minutes. Each account also allows 20 wrong master-password guesses per hour in total, from any address. When the account limit is reached, sign-in is refused for up to an hour, even with the right password. Devices that already hold the vault can still unlock it during that time.

## Tests

```bash
npm test
```

Coverage includes key derivation, AES-256-GCM round-trips, wrong-password rejection, vault revision conflicts, API authentication, and the Worker/D1 API path.

## Install as a PWA

### iPhone and iPad

1. Open Lockwell in Safari.
2. Tap Share.
3. Tap Add to Home Screen, then Add.

### Android

1. Open Lockwell in Chrome.
2. Open the menu and choose Install app or Add to Home screen.

### Desktop Chrome, Edge, or Brave

1. Open Lockwell.
2. Click the install icon in the address bar, or use the browser menu.
3. Choose Install Lockwell.

The in-app Settings screen also includes an install guide.

## Cloudflare Workers + D1

The same Worker serves the built PWA and the zero-knowledge sync API. D1 stores only encrypted vault blobs and auth metadata. Cloudflare's free tier includes HTTPS on `*.workers.dev` and does not require a credit card.

```bash
npx wrangler login
npx wrangler d1 create lockwell
```

Copy the returned `database_id` into `wrangler.jsonc`, then:

```bash
npx wrangler secret put LOCKWELL_PEPPER
npx wrangler secret put LOCKWELL_INVITE_CODE
npm run deploy
```

## Node hosting

Lockwell can also run as a single Node process plus a SQLite file. Set `LOCKWELL_PEPPER` first. Persist the `data/` directory (or set `LOCKWELL_DB`) so accounts survive restarts. Serve the app over HTTPS in production so the PWA, clipboard, and service worker work correctly.

With Docker, pass the pepper at run time, for example `docker run -e LOCKWELL_PEPPER="$(openssl rand -base64 48)" ...`, and keep the same value across restarts. Changing it signs everyone out and invalidates stored login verifiers.
