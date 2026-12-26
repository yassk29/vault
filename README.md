# Vault

A small web app for keeping track of your credit/debit cards from different
banks — so you stop digging through a drawer or a dozen banking apps when you
need to pay. Store each card's number, expiry, CVV, and a photo of the front
and back, and pull up the real thing in a couple of clicks.

No backend server of its own — it's a static page — but it's **not**
local-only: your vault lives in a hidden folder in your own Google Drive, so
it's the same vault from any device/browser you sign into with that Google
account. A local IndexedDB copy is kept purely as a speed/offline cache and
syncs to Drive automatically after every change.

## How it's kept safe

- **Two separate things protect your data: Google sign-in, and your master
  passphrase.** Google sign-in decides *whose* vault this is and gives it a
  home (a hidden `appDataFolder` file only this app can see — it never
  appears in your normal Drive UI and no other app can read it). Your master
  passphrase is the only thing that can actually *decrypt* it — Google itself
  only ever stores ciphertext.
- **Encrypted at rest.** Every card (numbers, CVV, notes, card images),
  document, folder, and credential is encrypted with AES-256-GCM under a
  random data encryption key (DEK) generated once per vault. The DEK itself
  is never stored in the clear — it's wrapped (encrypted) two separate ways:
  once under a key derived from your master passphrase (PBKDF2, 200,000
  iterations), and once under a key derived from a one-time **recovery code**
  shown when you first set up the vault. Changing your passphrase just
  re-wraps the same DEK, so it never touches your actual data; losing your
  passphrase is recoverable with the recovery code (Settings → "Regenerate
  recovery code" issues a new one), but losing *both* the passphrase and the
  recovery code means losing access to the data, by design.
- **Unlock once per session.** After signing in with Google you enter your
  passphrase once; it stays unlocked until you click "Lock", sign out, or
  leave it idle for 15 minutes (auto-lock). None of that signs you out of
  Google — only "Sign out" does that.
- **Safe to publish the code.** The files in this repo are just the app —
  empty of any of your card data. Your actual cards only ever live encrypted
  in your own Google Drive (plus a local cache), so pushing this folder to
  GitHub (even a public repo) does not expose anything personal.

## How Google Drive sync works

Signing in (via Google Identity Services, no backend involved) is now the
mandatory first step — there's no local-only mode. On sign-in the app checks
your Drive's `appDataFolder` for an existing `card-vault-data.json`:

- **New Google account, no vault yet:** you're asked to create a master
  passphrase once.
- **Vault already in Drive, new device/browser:** it's pulled down
  automatically so you can unlock it locally — nothing to configure.
- **A local vault from before Drive was mandatory:** it's unlocked normally
  and pushed up to Drive on that first unlock, becoming the source of truth
  from then on (a one-time, no-data-loss migration).

After that, every change (add/edit/delete a card, upload/move/delete a
document, create/delete a folder, change your passphrase) is pushed to Drive
automatically a moment later — no manual "sync" button. The topbar shows
"Synced" / "Saving to Drive…"; if a background push ever fails (e.g. your
session expired while the tab was idle), it shows "Sync paused — click to
reconnect" since re-authenticating silently isn't possible without a click.
"↻ Refresh" force-pulls the latest from Drive — useful if you edited the
vault on another device and want this one to catch up (it only ever happens
when you click it, so it won't clobber unsynced local edits by surprise).

The app only ever requests the `drive.appdata` scope, which restricts it to
that one hidden file — it cannot see or touch anything else in your Drive.
Google sign-in only decides *which* encrypted file is yours — it never
decrypts anything.

This requires a one-time Google Cloud OAuth setup (a free Google Cloud
project, OAuth consent screen in "Testing" mode with yourself as a test
user, and a Web application OAuth Client ID with your deployed URL(s) listed
under "Authorized JavaScript origins"). The Client ID itself is not a
secret — it's safe to have it directly in `app.js`, the same way it's safe
in any client-side web app; the real access control is Google's consent
screen plus the origin allowlist.

### What this is *not*

It's a convenience tool for your own devices, not a hardened password
manager. It has no two-factor auth beyond Google's own, no remote wipe, and
backup files export the **encrypted** blob (not a decryption key) — still,
keep backup files somewhere private, since anyone with your passphrase could
read one. There's also no automatic conflict resolution if you edit the
vault on two devices within the same few seconds — last sync wins; use "↻
Refresh" on a device before editing if you're not sure it has the latest. If
any of this matters a lot to you, consider a dedicated password manager
instead for anything beyond personal convenience.

## Using it

Just open `index.html` in your browser — double-click it, or serve it
locally:

```bash
cd ~/Documents/vault
python3 -m http.server 2900
```

Then visit `http://localhost:2900`.

1. **First run:** sign in with Google, then create a master passphrase (6+
   characters). Remember it — there is no "forgot password" option, on
   purpose; Google sign-in alone can't get your data back without it.
2. **Add a card:** bank name, type (credit/debit), number, expiry, CVV, and
   optionally photos of the front and back. The network (Visa, Mastercard,
   Amex, RuPay, Discover) is detected automatically from the number as you
   type — no need to pick it yourself.
3. **Find a card fast:** search by bank, nickname, or cardholder; click a
   tile to view it, reveal the full number/CVV, copy either to your
   clipboard, or zoom into the card photos.
4. **Documents:** switch to the "Documents" tab to upload any file (PDFs,
   scans, anything up to 25MB) — encrypted the same way as your cards. View,
   download, share to WhatsApp, or delete from there. Use "+ New folder" to
   organize documents into folders (e.g. "Identity", "Property") — move a
   document between folders from the dropdown on its tile, or search by
   filename in the Documents search box; deleting a folder keeps its
   documents, just marks them Unfiled. "WhatsApp" opens your device's native
   share sheet with the file attached where that's supported; otherwise it
   downloads the file and opens a WhatsApp chat so you can attach it
   yourself — browsers don't let a page hand a file to WhatsApp directly.
5. **Back up:** "Export" asks what to include — Cards only, Documents only,
   or Everything — and downloads an encrypted `vault-backup-*.json` file
   (still needs your passphrase to read). "Import" auto-detects which kind
   of file you picked: a Cards-only or Documents-only file is merged into
   the vault that's already open (no re-unlock needed), while an Everything
   file replaces the whole vault and pushes the result to Drive once you
   unlock. A Cards/Documents-only file only works back into the *same*
   vault it came from (it's still encrypted with that vault's passphrase).
6. **Change your passphrase:** "Change passphrase" re-encrypts every card and
   document under a new key and pushes the result to Drive right away.
7. **Lock vs. sign out:** "Lock" clears the key from memory and asks for your
   passphrase again, but keeps you signed in to Google — use this day to day.
   "Sign out" also ends the Google session, back to the sign-in screen.
   Leaving the vault idle for 15 minutes locks it automatically either way.

## Publishing this to your own GitHub

The repo is already initialized locally. To push it:

```bash
cd ~/Documents/vault
gh repo create vault --private --source=. --remote=origin --push
```

(Drop `--private` if you want it public — remember, the code itself has no
card data in it either way, but `--private` is the safer default for a
personal utility repo.) If you don't have the `gh` CLI, create an empty repo
on github.com instead and run:

```bash
git remote add origin git@github.com:<your-username>/vault.git
git branch -M main
git push -u origin main
```

## Tech

Plain HTML/CSS/JS, no build step, no dependencies. Google Drive
(`appDataFolder`) is the source of truth, synced automatically; IndexedDB is
a local cache for speed/offline use. Encryption via the browser's native Web
Crypto API (AES-GCM + PBKDF2).
