# Lockwell

Lockwell is a cross-device password manager and installable PWA. Vault encryption happens in the browser. The server stores only opaque encrypted data.

## Security model

- The master password never leaves the device.
- A per-user random salt and PBKDF2-SHA256 (600,000 iterations) derive a Master Key.
- HKDF-SHA256 splits that key into an AES-256-GCM encryption key and an auth key.
- The client sends only a SHA-256 hash of the auth key. The server stores a scrypt hash of that verifier.
- Every vault save uses a fresh 96-bit IV and AES-256-GCM.
- Stored fields: encrypted vault blob, salt, IV, revision, hashed auth verifier, email, and session metadata.
- Changing the master password re-encrypts the vault locally, then uploads the new blob.
- Encrypted backup export/import uses the same client-side cryptography.

If the master password is lost, the vault cannot be recovered. Keep an encrypted backup.

## Features

- Logins with URL, username, password, TOTP, tags, categories, favorites, and notes
- Secure notes
- Search, filters, and favorites
- Password and passphrase generator with a strength meter
- Copy username, password, and TOTP with automatic clipboard clearing
- Auto-lock and instant lock
- Cloud sync with revision checks and conflict handling
- Offline unlock from an IndexedDB cache of the encrypted vault
- Light and dark mode, mobile-first layout, installable PWA

## Run locally

Requires Node.js 22.13 or newer.

```bash
npm install
npm run dev
```

- App: http://127.0.0.1:5173
- API: http://127.0.0.1:8787

Production-style single process:

```bash
npm run build
npm start
```

Then open http://127.0.0.1:8080

Environment variables:

- `PORT` — HTTP port (default `8080` in production, `8787` in development)
- `LOCKWELL_DB` — SQLite path (default `data/lockwell.sqlite`)
- `LOCKWELL_PEPPER` — server secret used for dummy prelogin salts

## Tests

```bash
npm test
```

Coverage includes key derivation, AES-256-GCM round-trips, wrong-password rejection, vault revision conflicts, and API authentication.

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

## Free-tier hosting

Lockwell is a single Node process plus a SQLite file, so it can run on a free-tier host that supports Node. Persist the `data/` directory (or set `LOCKWELL_DB`) so accounts survive restarts. Serve the app over HTTPS in production so the PWA, clipboard, and service worker work correctly.

## Deploy notes

```bash
npm ci
npm run build
NODE_ENV=production PORT=8080 npm start
```
