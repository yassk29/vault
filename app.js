"use strict";

/* ======================================================================
   Vault — a small card manager backed by your own Google Drive.
   Everything is encrypted with a passphrase-derived AES-GCM key. Google
   sign-in decides *whose* vault this is (and gives it a stable home in a
   hidden appDataFolder file reachable from any device); the passphrase is
   the only thing that can ever decrypt it — Google never sees plaintext.
   IndexedDB is kept as a local cache for speed/offline use and is synced
   to Drive in the background after every change.
   ====================================================================== */

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("sw.js").catch((e) => console.error("SW registration failed", e));
  });
}

const DB_NAME = "cardVaultDB";
const DB_VERSION = 4;
const VERIFIER_PLAINTEXT = "card-vault-ok";

// Gated strictly to localhost/127.0.0.1 — on the real deployed site (any other
// hostname) this is always false, so Google sign-in and the passphrase prompt are
// never skipped for an actual user. Only speeds up the local edit-reload loop.
const DEV_MODE = location.hostname === "localhost" || location.hostname === "127.0.0.1";
const DEV_PASSPHRASE = "dev-only-not-secure";

let db = null;
let cryptoKey = null; // CryptoKey, held only in memory while unlocked
let cards = []; // decrypted in-memory list: {id, iv, ...fields}
let documents = []; // decrypted in-memory list: {id, name, mimeType, size, dataUrl, addedAt, folderId}
let folders = []; // decrypted in-memory list: {id, name}
let credentials = []; // decrypted in-memory list: {id, name, username, password, website, notes}
let currentDocFolder = null; // null = "All documents"

/* ---------------------- IndexedDB helpers ---------------------- */

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const d = req.result;
      if (!d.objectStoreNames.contains("meta")) {
        d.createObjectStore("meta", { keyPath: "id" });
      }
      if (!d.objectStoreNames.contains("cards")) {
        d.createObjectStore("cards", { keyPath: "id" });
      }
      if (!d.objectStoreNames.contains("documents")) {
        d.createObjectStore("documents", { keyPath: "id" });
      }
      if (!d.objectStoreNames.contains("folders")) {
        d.createObjectStore("folders", { keyPath: "id" });
      }
      if (!d.objectStoreNames.contains("credentials")) {
        d.createObjectStore("credentials", { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function tx(storeName, mode) {
  return db.transaction(storeName, mode).objectStore(storeName);
}

function idbGet(storeName, key) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readonly").get(key);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function idbGetAll(storeName) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readonly").getAll();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
}

function idbPut(storeName, value) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readwrite").put(value);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

function idbDelete(storeName, key) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readwrite").delete(key);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

function idbClear(storeName) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readwrite").clear();
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

/* ---------------------- Crypto helpers ---------------------- */

function b64enc(buf) {
  // Spreading the whole array into String.fromCharCode(...bytes) passes every
  // byte as its own function argument — for anything beyond a couple hundred
  // KB (a real photo, a document) that blows the JS engine's call-stack/
  // argument limit. Chunking keeps each call small regardless of input size.
  const bytes = new Uint8Array(buf);
  const CHUNK_SIZE = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK_SIZE));
  }
  return btoa(binary);
}
function b64dec(str) {
  return Uint8Array.from(atob(str), (c) => c.charCodeAt(0)).buffer;
}

async function deriveKey(passphrase, saltB64) {
  const salt = new Uint8Array(b64dec(saltB64));
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptObj(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const data = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    enc.encode(JSON.stringify(obj))
  );
  return { iv: b64enc(iv), data: b64enc(data) };
}

async function decryptObj(key, record) {
  const iv = new Uint8Array(b64dec(record.iv));
  const dec = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    b64dec(record.data)
  );
  return JSON.parse(new TextDecoder().decode(dec));
}

/* ---------------------- Data Encryption Key (DEK) + recovery code ----------------------
   Cards/documents/folders/credentials are all encrypted under one random DEK (held in
   memory as `cryptoKey` once unlocked), never directly under a passphrase-derived key.
   The DEK itself is encrypted ("wrapped") two separate ways — once under a key derived
   from the master passphrase, once under a key derived from a recovery code — and both
   wrapped copies are stored in `meta`. This is what lets "change passphrase" skip
   re-encrypting any data (it only re-wraps the DEK) and lets a lost passphrase be
   recovered without losing data, as long as the recovery code was saved. */

async function generateDek() {
  // extractable: true — the DEK must be exportable so it can be wrapped under both the
  // passphrase key and the recovery key (and re-wrapped when either one changes).
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

async function wrapDek(wrappingKey, dek) {
  const raw = await crypto.subtle.exportKey("raw", dek);
  return encryptObj(wrappingKey, { dek: b64enc(raw) });
}

async function unwrapDek(wrappingKey, wrapped) {
  const { dek } = await decryptObj(wrappingKey, wrapped);
  return crypto.subtle.importKey("raw", b64dec(dek), { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

// Uppercase letters + digits only, minus visually-confusable characters (0/O, 1/I/L) —
// a recovery code has to be legible if someone writes it down by hand.
const RECOVERY_CODE_CHARS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function generateRecoveryCode() {
  const groups = [];
  for (let g = 0; g < 4; g++) {
    const rand = crypto.getRandomValues(new Uint8Array(5));
    let group = "";
    for (let i = 0; i < 5; i++) {
      group += RECOVERY_CODE_CHARS[rand[i] % RECOVERY_CODE_CHARS.length];
    }
    groups.push(group);
  }
  return groups.join("-");
}
// Strips formatting/whitespace and uppercases before deriving a key from it, so
// "xf3kd 9xqwm-2lpyt 8hrbn" and "XF3KD-9XQWM-2LPYT-8HRBN" derive the same key.
function normalizeRecoveryCode(input) {
  return (input || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
}

/* ---------------------- App state / DOM refs ---------------------- */

const $ = (sel) => document.querySelector(sel);
const lockScreen = $("#lockScreen");
const appEl = $("#app");
const setupForm = $("#setupForm");
const unlockForm = $("#unlockForm");
const lockSubtitle = $("#lockSubtitle");

let editingId = null;
let viewingId = null;
let frontImageData = null;
let backImageData = null;
let revealed = false;

/* ---------------------- Passphrase/password show-hide toggle ---------------------- */

// One delegated listener handles every eye-toggle button (setup, unlock,
// change-passphrase, credential password) — the HTML just needs
// data-eye-toggle="<input id>" on a button next to the password field.
document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-eye-toggle]");
  if (!btn) return;
  const input = document.getElementById(btn.dataset.eyeToggle);
  if (!input) return;
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  btn.textContent = show ? "🙈" : "👁";
});

// Forms get reused across sessions (unlock screen shows again after every
// lock) — reset visibility to hidden each time a form is (re)shown so a
// passphrase revealed once doesn't stay in plaintext on screen later.
function resetPasswordToggle(inputId) {
  const input = document.getElementById(inputId);
  const btn = document.querySelector(`[data-eye-toggle="${inputId}"]`);
  if (input) input.type = "password";
  if (btn) btn.textContent = "👁";
}

// Set when a locally-existing vault (migrated, or just-restored from a file)
// still needs its first push up to Drive once the user next unlocks it.
let pendingInitialPush = false;

/* ---------------------- Lock-screen state helpers ---------------------- */

function showGoogleGate() {
  lockScreen.classList.remove("hidden");
  appEl.classList.add("hidden");
  $("#googleGateState").classList.remove("hidden");
  setupForm.classList.add("hidden");
  unlockForm.classList.add("hidden");
  lockSubtitle.textContent = "Sign in to open your vault.";
}

function showSetupForm() {
  lockScreen.classList.remove("hidden");
  $("#googleGateState").classList.add("hidden");
  unlockForm.classList.add("hidden");
  setupForm.classList.remove("hidden");
  lockSubtitle.textContent = "First time here — let's set up your vault.";
  resetPasswordToggle("setupPass1");
  resetPasswordToggle("setupPass2");
}

function showUnlockForm(subtitle) {
  lockScreen.classList.remove("hidden");
  $("#googleGateState").classList.add("hidden");
  setupForm.classList.add("hidden");
  unlockForm.classList.remove("hidden");
  $("#unlockPass").value = "";
  resetPasswordToggle("unlockPass");
  lockSubtitle.textContent = subtitle || "Enter your master passphrase to unlock.";
}

/* ---------------------- Recovery code reveal ---------------------- */

// Shown once after setup, after a one-time migration to the DEK scheme, and after
// regenerating the code from Settings. Returns a Promise that resolves once the user
// ticks the confirm checkbox and clicks Continue — callers that need to do something
// right after (like unlocking into the app) just await it.
function showRecoveryCodeModal(code) {
  const modal = $("#recoveryCodeModal");
  const display = $("#recoveryCodeDisplay");
  const check = $("#recoveryCodeConfirmCheck");
  const continueBtn = $("#recoveryCodeContinueBtn");

  display.textContent = code;
  check.checked = false;
  continueBtn.disabled = true;
  modal.classList.remove("hidden");

  return new Promise((resolve) => {
    const onCheck = () => {
      continueBtn.disabled = !check.checked;
    };
    const onContinue = () => {
      check.removeEventListener("change", onCheck);
      continueBtn.removeEventListener("click", onContinue);
      modal.classList.add("hidden");
      resolve();
    };
    check.addEventListener("change", onCheck);
    continueBtn.addEventListener("click", onContinue);
  });
}

$("#recoveryCodeCopyBtn").addEventListener("click", () => {
  copyToClipboard($("#recoveryCodeDisplay").textContent, "Recovery code");
});

/* ---------------------- Boot ---------------------- */

// Dev-only convenience: populates a brand-new dev vault with one card per network
// (plus an unrecognized one), and credentials covering every favicon case, so the
// dashboard looks real after clearing storage instead of starting empty every time.
async function seedDevMockData() {
  const tinyPngDataUrl =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

  async function addCard(fields) {
    const id = crypto.randomUUID();
    const base = {
      bank: "", nickname: "", holder: "Dev User", number: "", expiry: "", cvv: "123",
      type: "Credit", network: "", creditLimit: "", frontImage: null, backImage: null,
    };
    const enc = await encryptObj(cryptoKey, { ...base, ...fields });
    await idbPut("cards", { id, ...enc });
  }
  await addCard({ bank: "AU", nickname: "CheQ VISA", network: "Visa", number: "4000000000007323", expiry: "09/33" });
  await addCard({ bank: "AU", nickname: "CheQ Rupay", network: "RuPay", number: "4000000000000959", expiry: "09/33" });
  await addCard({ bank: "HDFC", nickname: "Swiggy Orange", network: "Mastercard", number: "5111000000008600", expiry: "11/33" });
  await addCard({ bank: "ICICI", nickname: "Amazon Amex", network: "Amex", number: "340000000003009", expiry: "12/30" });
  await addCard({ bank: "IDFC", nickname: "Global Discover", network: "Discover", number: "601100000003770", expiry: "09/31", type: "Debit" });
  await addCard({ bank: "SBI", nickname: "Unrecognized Network", network: "Other", number: "9999888877776666", expiry: "01/30", type: "Debit" });

  async function addCred(fields) {
    const id = crypto.randomUUID();
    const base = { name: "", username: "", password: "", website: "", notes: "" };
    const enc = await encryptObj(cryptoKey, { ...base, ...fields });
    await idbPut("credentials", { id, ...enc });
  }
  await addCred({ name: "GitHub", username: "devuser", password: "Tr0ub4dor&3!", website: "https://github.com" });
  await addCred({ name: "Home WiFi", password: "SuperSecret#2026" }); // no website — key-icon fallback
  await addCred({ name: "Broken Favicon Domain", username: "test", password: "abc123!@#", website: "https://this-domain-should-not-exist-xyz123.invalid" }); // favicon load fails — falls back to key icon

  const folderId = crypto.randomUUID();
  await idbPut("folders", { id: folderId, ...(await encryptObj(cryptoKey, { name: "KYC Documents" })) });

  async function addDoc(fields) {
    const id = crypto.randomUUID();
    const base = {
      name: "", mimeType: "application/octet-stream", size: 24876, dataUrl: tinyPngDataUrl,
      addedAt: new Date().toISOString(), folderId: null,
    };
    const enc = await encryptObj(cryptoKey, { ...base, ...fields });
    await idbPut("documents", { id, ...enc });
  }
  await addDoc({ name: "Aadhaar Card.png", mimeType: "image/png", folderId });
  await addDoc({ name: "Salary Certificate.pdf", mimeType: "application/pdf", folderId });
  await addDoc({ name: "Bank Passbook.jpg", mimeType: "image/jpeg" });
  await addDoc({ name: "Notes.docx", mimeType: "application/msword" });
  await addDoc({ name: "Expenses.xlsx", mimeType: "application/vnd.ms-excel" });

  await loadCards();
  await loadDocuments();
  await loadFolders();
  await loadCredentials();
}

// Dev-only convenience: skips the Google sign-in click and auto-fills/submits
// whichever passphrase form afterGoogleSignIn() lands on, using a fixed local
// passphrase, so reloading the dev server never requires clicking or typing
// anything. If a dev vault from an earlier passphrase already exists, the
// auto-submit just fails with the normal "Wrong passphrase" error and falls
// back to the real unlock form.
async function devAutoLogin() {
  await ensureGoogleSignedIn();
  await afterGoogleSignIn();
  if (!setupForm.classList.contains("hidden")) {
    $("#setupPass1").value = DEV_PASSPHRASE;
    $("#setupPass2").value = DEV_PASSPHRASE;
    setupForm.requestSubmit();
  } else if (!unlockForm.classList.contains("hidden")) {
    $("#unlockPass").value = DEV_PASSPHRASE;
    unlockForm.requestSubmit();
  }
}

(async function init() {
  db = await openDb();
  if (DEV_MODE) {
    devAutoLogin();
  } else {
    showGoogleGate();
  }
})();

// Runs once right after a successful Google sign-in: figures out whether this
// Google account already has a vault in Drive, already has one locally (a
// pre-existing vault from before Drive sign-in was mandatory — "migrate"
// case), or needs a brand new one, and routes to the right lock-screen form.
async function afterGoogleSignIn() {
  const localMeta = await idbGet("meta", "config");
  let driveBackup = null;
  let driveError = null;
  try {
    driveBackup = await driveDownload(driveAccessToken);
  } catch (err) {
    driveError = err;
    console.warn("Couldn't check Google Drive for an existing vault", err);
  }

  if (driveBackup) {
    if (!localMeta) {
      // First time on this device/browser — pull the existing vault down so
      // there's something local to unlock against.
      await restoreFromBackupObject(driveBackup);
      showUnlockForm("Pulled your vault from Google Drive. Enter your master passphrase to unlock.");
    } else {
      showUnlockForm();
    }
    refreshSyncBaseline(driveAccessToken); // priming the auto-pull baseline is best-effort — don't block sign-in on it
    return;
  }

  if (localMeta) {
    // A vault already exists on this device but Drive has nothing yet —
    // the pre-Drive-mandatory vault. Unlock it normally; the first
    // successful unlock pushes it up so Drive becomes the source of truth.
    pendingInitialPush = true;
    showUnlockForm();
    return;
  }

  if (driveError) {
    showGoogleGate();
    const errEl = $("#googleGateError");
    errEl.textContent = "Couldn't reach Google Drive to check for an existing vault — check your connection and try again.";
    errEl.classList.remove("hidden");
    return;
  }

  showSetupForm();
}

/* ---------------------- Setup / Unlock ---------------------- */

setupForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const p1 = $("#setupPass1").value;
  const p2 = $("#setupPass2").value;
  const err = $("#setupError");
  err.classList.add("hidden");

  if (p1 !== p2) {
    err.textContent = "Passphrases don't match.";
    err.classList.remove("hidden");
    return;
  }
  if (p1.length < 6) {
    err.textContent = "Use at least 6 characters.";
    err.classList.remove("hidden");
    return;
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const saltB64 = b64enc(salt);
  const passKey = await deriveKey(p1, saltB64);

  const dek = await generateDek();
  const recoveryCode = generateRecoveryCode();
  const recoverySaltB64 = b64enc(crypto.getRandomValues(new Uint8Array(16)));
  const recoveryKey = await deriveKey(normalizeRecoveryCode(recoveryCode), recoverySaltB64);

  const wrappedDekByPass = await wrapDek(passKey, dek);
  const wrappedDekByRecovery = await wrapDek(recoveryKey, dek);
  const verifier = await encryptObj(dek, { check: VERIFIER_PLAINTEXT });

  await idbPut("meta", {
    id: "config",
    salt: saltB64,
    recoverySalt: recoverySaltB64,
    wrappedDekByPass,
    wrappedDekByRecovery,
    verifier,
    dekVersion: 2,
  });
  cryptoKey = dek;
  cards = [];
  documents = [];
  folders = [];
  credentials = [];
  if (DEV_MODE) await seedDevMockData();
  showApp();
  syncToDriveNow(); // first-ever push, so Drive has a copy from the start
  await showRecoveryCodeModal(recoveryCode);
});

// A vault created before the DEK scheme existed has cards/documents/folders/credentials
// encrypted directly under the passphrase-derived key, and no recovery code at all. This
// runs once, right after such a vault's first successful unlock on the new code: it
// generates a fresh DEK + recovery code, re-encrypts every record under the DEK (the only
// time that's still necessary — from here on, changing the passphrase never touches
// record ciphertext again), and returns the recovery code so the caller can show it to
// the user. `passKey` must already be verified correct, and cards/documents/folders/
// credentials must already be the decrypted in-memory arrays (loaded under passKey).
async function migrateToDekScheme(passKey, saltB64) {
  const dek = await generateDek();
  const recoveryCode = generateRecoveryCode();
  const recoverySaltB64 = b64enc(crypto.getRandomValues(new Uint8Array(16)));
  const recoveryKey = await deriveKey(normalizeRecoveryCode(recoveryCode), recoverySaltB64);

  const [reEncryptedCards, reEncryptedDocs, reEncryptedFolders, reEncryptedCreds] = await Promise.all([
    Promise.all(cards.map(async (c) => {
      const { id, ...fields } = c;
      return { id, ...(await encryptObj(dek, fields)) };
    })),
    Promise.all(documents.map(async (d) => {
      const { id, ...fields } = d;
      return { id, ...(await encryptObj(dek, fields)) };
    })),
    Promise.all(folders.map(async (f) => {
      const { id, ...fields } = f;
      return { id, ...(await encryptObj(dek, fields)) };
    })),
    Promise.all(credentials.map(async (c) => {
      const { id, ...fields } = c;
      return { id, ...(await encryptObj(dek, fields)) };
    })),
  ]);
  for (const rec of reEncryptedCards) await idbPut("cards", rec);
  for (const rec of reEncryptedDocs) await idbPut("documents", rec);
  for (const rec of reEncryptedFolders) await idbPut("folders", rec);
  for (const rec of reEncryptedCreds) await idbPut("credentials", rec);

  const wrappedDekByPass = await wrapDek(passKey, dek);
  const wrappedDekByRecovery = await wrapDek(recoveryKey, dek);
  const verifier = await encryptObj(dek, { check: VERIFIER_PLAINTEXT });

  await idbPut("meta", {
    id: "config",
    salt: saltB64,
    recoverySalt: recoverySaltB64,
    wrappedDekByPass,
    wrappedDekByRecovery,
    verifier,
    dekVersion: 2,
  });

  cryptoKey = dek;
  return recoveryCode;
}

unlockForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const pass = $("#unlockPass").value;
  const err = $("#unlockError");
  err.classList.add("hidden");

  const meta = await idbGet("meta", "config");
  try {
    const passKey = await deriveKey(pass, meta.salt);

    if (meta.dekVersion === 2) {
      const dek = await unwrapDek(passKey, meta.wrappedDekByPass);
      const check = await decryptObj(dek, meta.verifier);
      if (check.check !== VERIFIER_PLAINTEXT) {
        throw new Error("mismatch");
      }
      cryptoKey = dek;
      await loadCards();
      await loadDocuments();
      await loadFolders();
      await loadCredentials();
      // a dev vault created before seeding existed is still empty — fill it now
      if (DEV_MODE && !cards.length && !documents.length && !credentials.length) await seedDevMockData();
      showApp();
      if (pendingInitialPush) {
        pendingInitialPush = false;
        syncToDriveNow();
      }
      return;
    }

    // Pre-DEK-scheme vault: verify the passphrase the old way (records are still
    // encrypted directly under it), then migrate in place before entering the app.
    const check = await decryptObj(passKey, meta.verifier);
    if (check.check !== VERIFIER_PLAINTEXT) {
      throw new Error("mismatch");
    }
    cryptoKey = passKey;
    await loadCards();
    await loadDocuments();
    await loadFolders();
    await loadCredentials();
    const recoveryCode = await migrateToDekScheme(passKey, meta.salt);
    pendingInitialPush = false;
    showApp();
    syncToDriveNow(); // push the migrated (DEK-encrypted) vault right away
    await showRecoveryCodeModal(recoveryCode);
  } catch (_err) {
    err.textContent = "Wrong passphrase. Try again.";
    err.classList.remove("hidden");
  }
});

/* ---------------------- Forgot passphrase (recovery code) ---------------------- */

const recoverModal = $("#recoverModal");
const recoverCodeForm = $("#recoverCodeForm");
const recoverNewPassForm = $("#recoverNewPassForm");
let recoveredDek = null; // holds the unwrapped DEK between the two recover-modal steps

$("#forgotPassBtn").addEventListener("click", () => {
  recoveredDek = null;
  recoverCodeForm.reset();
  recoverNewPassForm.reset();
  $("#recoverCodeError").classList.add("hidden");
  $("#recoverNewPassError").classList.add("hidden");
  recoverCodeForm.classList.remove("hidden");
  recoverNewPassForm.classList.add("hidden");
  recoverModal.classList.remove("hidden");
});

recoverCodeForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#recoverCodeError");
  err.classList.add("hidden");

  const meta = await idbGet("meta", "config");
  if (meta.dekVersion !== 2 || !meta.wrappedDekByRecovery) {
    err.textContent = "Recovery isn't set up for this vault yet — unlock it normally once first.";
    err.classList.remove("hidden");
    return;
  }

  try {
    const recoveryKey = await deriveKey(normalizeRecoveryCode($("#recoverCodeInput").value), meta.recoverySalt);
    const dek = await unwrapDek(recoveryKey, meta.wrappedDekByRecovery);
    const check = await decryptObj(dek, meta.verifier);
    if (check.check !== VERIFIER_PLAINTEXT) {
      throw new Error("mismatch");
    }
    recoveredDek = dek;
    resetPasswordToggle("recoverNewPass1");
    resetPasswordToggle("recoverNewPass2");
    recoverCodeForm.classList.add("hidden");
    recoverNewPassForm.classList.remove("hidden");
  } catch (_err) {
    err.textContent = "Incorrect recovery code.";
    err.classList.remove("hidden");
  }
});

recoverNewPassForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#recoverNewPassError");
  err.classList.add("hidden");

  const next1 = $("#recoverNewPass1").value;
  const next2 = $("#recoverNewPass2").value;
  if (next1 !== next2) {
    err.textContent = "Passphrases don't match.";
    err.classList.remove("hidden");
    return;
  }
  if (next1.length < 6) {
    err.textContent = "Use at least 6 characters.";
    err.classList.remove("hidden");
    return;
  }
  if (!recoveredDek) {
    err.textContent = "Something went wrong — start over.";
    err.classList.remove("hidden");
    return;
  }

  const meta = await idbGet("meta", "config");
  const newSaltB64 = b64enc(crypto.getRandomValues(new Uint8Array(16)));
  const newKey = await deriveKey(next1, newSaltB64);
  const wrappedDekByPass = await wrapDek(newKey, recoveredDek);

  await idbPut("meta", { ...meta, salt: newSaltB64, wrappedDekByPass });

  cryptoKey = recoveredDek;
  recoveredDek = null;
  await loadCards();
  await loadDocuments();
  await loadFolders();
  await loadCredentials();
  recoverModal.classList.add("hidden");
  showApp();
  syncToDriveNow();
  toast("Passphrase reset — your vault is unlocked.");
});

// Re-locks the vault (clears the key + in-memory data from this tab) without
// touching the Google session — used by both the manual Lock button and the
// idle-timeout auto-lock below.
function lockVault(message) {
  stopIdleTimer();
  stopAutoPull();
  cryptoKey = null;
  cards = [];
  documents = [];
  folders = [];
  credentials = [];
  currentDocFolder = null;
  appEl.classList.add("hidden");
  showUnlockForm(message);
}

$("#lockBtn").addEventListener("click", () => lockVault());

/* ---------------------- Settings (local to this browser) ---------------------- */

// Preferences only — never synced to Drive, so each device/browser keeps its own.
const SETTINGS_KEY = "vaultSettings";
const DEFAULT_SETTINGS = { autoLockMinutes: 10, clipboardClearSeconds: 120 };

function loadSettings() {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    const parsed = raw ? JSON.parse(raw) : {};
    return { ...DEFAULT_SETTINGS, ...parsed };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

function saveSettings(settings) {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
  } catch (err) {
    // swallow-reason: settings are a local convenience (private browsing/full
    // storage can block this) — the app keeps running on the in-memory values.
    console.warn("Couldn't save settings", err);
  }
}

let appSettings = loadSettings();

const settingsModal = $("#settingsModal");
$("#settingsBtn").addEventListener("click", () => {
  $("#settingsAutoLock").value = String(appSettings.autoLockMinutes);
  $("#settingsClipboardClear").value = String(appSettings.clipboardClearSeconds);
  settingsModal.classList.remove("hidden");
});

$("#settingsAutoLock").addEventListener("change", (e) => {
  appSettings.autoLockMinutes = Number(e.target.value);
  saveSettings(appSettings);
  resetIdleTimer(); // apply the new duration right away instead of waiting for the next activity
});

$("#settingsClipboardClear").addEventListener("change", (e) => {
  appSettings.clipboardClearSeconds = Number(e.target.value);
  saveSettings(appSettings);
});

/* ---------------------- Idle auto-lock ---------------------- */

const IDLE_ACTIVITY_EVENTS = ["mousemove", "mousedown", "keydown", "scroll", "touchstart"];
let idleTimer = null;

function resetIdleTimer() {
  clearTimeout(idleTimer);
  const minutes = appSettings.autoLockMinutes;
  idleTimer = setTimeout(() => {
    lockVault(`Locked after ${minutes} minute${minutes === 1 ? "" : "s"} of inactivity — enter your master passphrase to continue.`);
  }, minutes * 60 * 1000);
}

function startIdleTimer() {
  resetIdleTimer();
  IDLE_ACTIVITY_EVENTS.forEach((evt) => document.addEventListener(evt, resetIdleTimer));
}

function stopIdleTimer() {
  clearTimeout(idleTimer);
  IDLE_ACTIVITY_EVENTS.forEach((evt) => document.removeEventListener(evt, resetIdleTimer));
}

/* ---------------------- Change passphrase ---------------------- */

const changePassModal = $("#changePassModal");
const changePassForm = $("#changePassForm");

$("#changePassBtn").addEventListener("click", () => {
  settingsModal.classList.add("hidden"); // opened from within Settings — swap it out instead of stacking on top
  changePassForm.reset();
  resetPasswordToggle("cp_current");
  resetPasswordToggle("cp_new1");
  resetPasswordToggle("cp_new2");
  $("#changePassError").classList.add("hidden");
  changePassModal.classList.remove("hidden");
});

changePassForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#changePassError");
  err.classList.add("hidden");

  const current = $("#cp_current").value;
  const next1 = $("#cp_new1").value;
  const next2 = $("#cp_new2").value;

  if (next1 !== next2) {
    err.textContent = "New passphrases don't match.";
    err.classList.remove("hidden");
    return;
  }
  if (next1.length < 6) {
    err.textContent = "Use at least 6 characters.";
    err.classList.remove("hidden");
    return;
  }

  const submitBtn = changePassForm.querySelector('button[type="submit"]');
  const originalLabel = submitBtn.textContent;

  try {
    const meta = await idbGet("meta", "config");
    let dek = null;
    try {
      const currentKey = await deriveKey(current, meta.salt);
      dek = await unwrapDek(currentKey, meta.wrappedDekByPass);
      const check = await decryptObj(dek, meta.verifier);
      if (check.check !== VERIFIER_PLAINTEXT) dek = null;
    } catch (_err) {
      dek = null;
    }
    if (!dek) {
      err.textContent = "Current passphrase is incorrect.";
      err.classList.remove("hidden");
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = "Updating…";

    // The DEK that actually encrypts every card/document/folder/credential never
    // changes here — only its passphrase-wrapped copy does, so no record needs
    // re-encrypting and the recovery code (wrapped separately) keeps working.
    const newSaltB64 = b64enc(crypto.getRandomValues(new Uint8Array(16)));
    const newKey = await deriveKey(next1, newSaltB64);
    const wrappedDekByPass = await wrapDek(newKey, dek);

    await idbPut("meta", { ...meta, salt: newSaltB64, wrappedDekByPass });

    changePassModal.classList.add("hidden");
    toast("Master passphrase updated");
    syncToDriveNow();
  } catch (err2) {
    console.error("Failed to change passphrase", err2);
    err.textContent = "Couldn't update the passphrase — nothing was changed. Try again.";
    err.classList.remove("hidden");
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = originalLabel;
  }
});

/* ---------------------- Regenerate recovery code ---------------------- */

const regenRecoveryModal = $("#regenRecoveryModal");
const regenRecoveryForm = $("#regenRecoveryForm");

$("#regenRecoveryBtn").addEventListener("click", () => {
  settingsModal.classList.add("hidden"); // opened from within Settings — swap it out instead of stacking on top
  regenRecoveryForm.reset();
  resetPasswordToggle("regenRecoveryPass");
  $("#regenRecoveryError").classList.add("hidden");
  regenRecoveryModal.classList.remove("hidden");
});

regenRecoveryForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#regenRecoveryError");
  err.classList.add("hidden");

  const meta = await idbGet("meta", "config");
  let dek = null;
  try {
    const currentKey = await deriveKey($("#regenRecoveryPass").value, meta.salt);
    dek = await unwrapDek(currentKey, meta.wrappedDekByPass);
    const check = await decryptObj(dek, meta.verifier);
    if (check.check !== VERIFIER_PLAINTEXT) dek = null;
  } catch (_err) {
    dek = null;
  }
  if (!dek) {
    err.textContent = "Current passphrase is incorrect.";
    err.classList.remove("hidden");
    return;
  }

  const newRecoveryCode = generateRecoveryCode();
  const newRecoverySaltB64 = b64enc(crypto.getRandomValues(new Uint8Array(16)));
  const newRecoveryKey = await deriveKey(normalizeRecoveryCode(newRecoveryCode), newRecoverySaltB64);
  const wrappedDekByRecovery = await wrapDek(newRecoveryKey, dek);

  await idbPut("meta", { ...meta, recoverySalt: newRecoverySaltB64, wrappedDekByRecovery });

  regenRecoveryModal.classList.add("hidden");
  syncToDriveNow();
  await showRecoveryCodeModal(newRecoveryCode);
});

function showApp() {
  lockScreen.classList.add("hidden");
  appEl.classList.remove("hidden");
  renderGrid();
  renderFolderBar();
  renderDocuments();
  renderCredentials();
  startIdleTimer();
  startAutoPull();
}

/* ---------------------- Tab switching (Cards / Documents / Credentials) ---------------------- */

function switchTab(which) {
  const isCards = which === "cards";
  const isDocs = which === "docs";
  const isCreds = which === "creds";
  $("#tabCardsBtn").classList.toggle("active", isCards);
  $("#tabDocsBtn").classList.toggle("active", isDocs);
  $("#tabCredsBtn").classList.toggle("active", isCreds);
  $("#cardsSection").classList.toggle("hidden", !isCards);
  $("#documentsSection").classList.toggle("hidden", !isDocs);
  $("#credentialsSection").classList.toggle("hidden", !isCreds);
  $("#searchInput").classList.toggle("hidden", !isCards);
  $("#docSearchInput").classList.toggle("hidden", !isDocs);
  $("#credSearchInput").classList.toggle("hidden", !isCreds);
  $("#addCardBtn").classList.toggle("hidden", !isCards);
  $("#newFolderBtn").classList.toggle("hidden", !isDocs);
  $("#uploadDocBtn").classList.toggle("hidden", !isDocs);
  $("#addCredBtn").classList.toggle("hidden", !isCreds);
}
$("#tabCardsBtn").addEventListener("click", () => switchTab("cards"));
$("#tabDocsBtn").addEventListener("click", () => switchTab("docs"));
$("#tabCredsBtn").addEventListener("click", () => switchTab("creds"));

/* ---------------------- Load / render cards ---------------------- */

async function loadCards() {
  const records = await idbGetAll("cards");
  cards = [];
  for (const rec of records) {
    try {
      const decrypted = await decryptObj(cryptoKey, rec);
      cards.push({ id: rec.id, ...decrypted });
    } catch (e) {
      console.error("Failed to decrypt card", rec.id, e);
    }
  }
  cards.sort((a, b) => (a.bank || "").localeCompare(b.bank || ""));
}

async function loadDocuments() {
  const records = await idbGetAll("documents");
  documents = [];
  for (const rec of records) {
    try {
      const decrypted = await decryptObj(cryptoKey, rec);
      documents.push({ id: rec.id, ...decrypted });
    } catch (e) {
      console.error("Failed to decrypt document", rec.id, e);
    }
  }
  documents.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
}

async function loadFolders() {
  const records = await idbGetAll("folders");
  folders = [];
  for (const rec of records) {
    try {
      const decrypted = await decryptObj(cryptoKey, rec);
      folders.push({ id: rec.id, ...decrypted });
    } catch (e) {
      console.error("Failed to decrypt folder", rec.id, e);
    }
  }
  folders.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
}

async function loadCredentials() {
  const records = await idbGetAll("credentials");
  credentials = [];
  for (const rec of records) {
    try {
      const decrypted = await decryptObj(cryptoKey, rec);
      credentials.push({ id: rec.id, ...decrypted });
    } catch (e) {
      console.error("Failed to decrypt credential", rec.id, e);
    }
  }
  credentials.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
}

// Gradient per bank name, so the same bank always renders the same color
// (independent of card network/variant). Every distinct bank currently in
// the vault gets its OWN color — assigned by sorted position, not a hash —
// so two different banks never collide on the same color as long as there
// are no more distinct banks than colors below.
const BANK_GRADIENTS = [
  ["#1a237e", "#3949ab"], // indigo
  ["#b71c1c", "#e53935"], // red
  ["#1b5e20", "#43a047"], // green
  ["#006064", "#00acc1"], // teal
  ["#4a148c", "#8e24aa"], // purple
  ["#880e4f", "#d81b60"], // pink
  ["#263238", "#607d8b"], // blue-grey
  ["#e65100", "#fb8c00"], // orange
  ["#0d47a1", "#1e88e5"], // blue
  ["#3e2723", "#795548"], // brown
  ["#004d40", "#00897b"], // dark teal
  ["#311b92", "#5e35b1"], // deep purple
  ["#4e0330", "#9c2766"], // maroon
  ["#33691e", "#7cb342"], // olive
  ["#01579b", "#039be5"], // steel blue
  ["#4a0404", "#ad2e2e"], // brick red
  ["#1a3c34", "#2f7a63"], // forest
  ["#5d4037", "#8d6e63"], // taupe
  ["#37474f", "#78909c"], // slate
  ["#212121", "#616161"], // neutral grey (fallback for overflow)
];

function bankGradient(bank) {
  const key = (bank || "").trim().toLowerCase() || "unnamed bank";
  const distinctBanks = Array.from(
    new Set(cards.map((c) => (c.bank || "").trim().toLowerCase() || "unnamed bank"))
  ).sort();
  let idx = distinctBanks.indexOf(key);
  if (idx === -1) idx = distinctBanks.length; // new/unsaved bank name — park it past the known ones
  const [c1, c2] = BANK_GRADIENTS[idx % BANK_GRADIENTS.length];
  return `linear-gradient(135deg, ${c1}, ${c2})`;
}

function maskNumber(num, full) {
  const digits = (num || "").replace(/\s+/g, "");
  if (full) {
    return digits.replace(/(.{4})/g, "$1 ").trim();
  }
  const last4 = digits.slice(-4);
  return `•••• •••• •••• ${last4 || "????"}`;
}

function renderGrid() {
  const grid = $("#cardGrid");
  const empty = $("#emptyState");
  const q = $("#searchInput").value.trim().toLowerCase();

  const filtered = cards.filter((c) => {
    if (!q) return true;
    return [c.bank, c.nickname, c.holder, c.type, c.network]
      .filter(Boolean)
      .some((f) => f.toLowerCase().includes(q));
  });

  grid.innerHTML = "";
  if (cards.length === 0) {
    empty.classList.remove("hidden");
    grid.classList.add("hidden");
    return;
  }
  empty.classList.add("hidden");
  grid.classList.remove("hidden");

  for (const c of filtered) {
    const tile = document.createElement("div");
    tile.className = "card-tile";
    tile.style.background = bankGradient(c.bank);
    tile.innerHTML = `
      <div class="card-tile-top">
        <div>
          <div class="card-tile-bank">${escapeHtml(c.bank || "Unnamed bank")}</div>
          ${c.nickname ? `<div class="card-tile-nick">${escapeHtml(c.nickname)}</div>` : ""}
        </div>
        <span class="type-pill">${escapeHtml(c.type || "")}</span>
      </div>
      <div class="card-tile-number">${maskNumber(c.number, false)}</div>
      <div class="card-tile-bottom">
        <span>${escapeHtml(c.network || "")}</span>
        <span>${escapeHtml(c.expiry || "")}</span>
      </div>
    `;
    tile.addEventListener("click", () => openViewModal(c.id));
    grid.appendChild(tile);
  }
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str ?? "";
  return div.innerHTML;
}

/* ---------------------- Card number: detect / format / validate ---------------------- */

function detectNetwork(digits) {
  if (/^4/.test(digits)) return "Visa";
  if (/^(5[1-5]|2[2-7])/.test(digits)) return "Mastercard";
  if (/^(34|37)/.test(digits)) return "Amex";
  // RuPay Global/Select cards are issued in the 3528-3589 range (shared with JCB
  // via NPCI's international co-badging deal) but say "RuPay" on the card itself.
  if (/^(35(2[89]|[3-8]\d)|6(011|5|0[1-9]|81|82))/.test(digits)) return "RuPay";
  if (/^6/.test(digits)) return "Discover";
  return null;
}

function groupDigits(digits, network) {
  if (network === "Amex") {
    const parts = [];
    const lens = [4, 6, 5];
    let idx = 0;
    for (const len of lens) {
      if (idx >= digits.length) break;
      parts.push(digits.slice(idx, idx + len));
      idx += len;
    }
    return parts.join(" ");
  }
  return digits.replace(/(.{4})/g, "$1 ").trim();
}

function formatNumberInputLive(input) {
  const network = $("#f_network").value;
  const caretPos = input.selectionStart ?? input.value.length;
  const digitsBeforeCaret = input.value.slice(0, caretPos).replace(/\D/g, "").length;
  const digits = input.value.replace(/\D/g, "").slice(0, 19);
  const formatted = groupDigits(digits, network);
  input.value = formatted;

  let seen = 0;
  let newCaret = formatted.length;
  for (let i = 0; i < formatted.length; i++) {
    if (/\d/.test(formatted[i])) {
      seen++;
      if (seen === digitsBeforeCaret) {
        newCaret = i + 1;
        break;
      }
    }
  }
  if (digitsBeforeCaret === 0) newCaret = 0;
  input.setSelectionRange(newCaret, newCaret);
}


/* ---------------------- Expiry: auto-slash / validate ---------------------- */

function formatExpiryLive(input) {
  let digits = input.value.replace(/\D/g, "").slice(0, 4);
  if (digits.length >= 3) {
    input.value = `${digits.slice(0, 2)}/${digits.slice(2)}`;
  } else {
    input.value = digits;
  }
}

function validateExpiryField() {
  const val = $("#f_expiry").value;
  const hint = $("#expiryHint");
  const m = val.match(/^(\d{2})\/(\d{2})$/);
  if (!val) {
    hint.textContent = "";
    hint.className = "field-hint";
    return;
  }
  if (!m) {
    hint.textContent = "⚠ Use MM/YY";
    hint.className = "field-hint warn";
    return;
  }
  const month = parseInt(m[1], 10);
  if (month < 1 || month > 12) {
    hint.textContent = "⚠ Month should be 01–12";
    hint.className = "field-hint warn";
    return;
  }
  const year2000 = 2000 + parseInt(m[2], 10);
  const expiryDate = new Date(year2000, month, 0); // last day of that month
  if (expiryDate < new Date()) {
    hint.textContent = "⚠ This card looks expired";
    hint.className = "field-hint warn";
    return;
  }
  hint.textContent = "";
  hint.className = "field-hint";
}

$("#searchInput").addEventListener("input", renderGrid);
$("#docSearchInput").addEventListener("input", renderDocuments);

/* ---------------------- Add / Edit modal ---------------------- */

const editModal = $("#editModal");
const cardForm = $("#cardForm");

function resetForm() {
  cardForm.reset();
  frontImageData = null;
  backImageData = null;
  $("#frontPreview").classList.add("hidden");
  $("#frontPreview").src = "";
  $("#frontPlaceholder").classList.remove("hidden");
  $("#backPreview").classList.add("hidden");
  $("#backPreview").src = "";
  $("#backPlaceholder").classList.remove("hidden");
  $("#expiryHint").textContent = "";
  $("#expiryHint").className = "field-hint";
  $("#formError").classList.add("hidden");
  $("#formError").textContent = "";
  $("#f_network").value = "";
  updateNetworkBadge("");
  updateLimitFieldVisibility();
}

function openAddModal() {
  editingId = null;
  resetForm();
  $("#editModalTitle").textContent = "Add card";
  editModal.classList.remove("hidden");
  $("#f_bank").focus();
}

function openEditModal(id) {
  const c = cards.find((x) => x.id === id);
  if (!c) return;
  editingId = id;
  resetForm();
  $("#editModalTitle").textContent = "Edit card";
  $("#f_bank").value = c.bank || "";
  $("#f_nickname").value = c.nickname || "";
  $("#f_type").value = c.type || "Credit";
  $("#f_holder").value = c.holder || "";
  const savedDigits = (c.number || "").replace(/\D/g, "");
  const network = detectNetwork(savedDigits) || c.network || "Other";
  $("#f_network").value = network;
  updateNetworkBadge(network);
  $("#f_number").value = groupDigits(savedDigits, network);
  $("#f_expiry").value = c.expiry || "";
  $("#f_cvv").value = c.cvv || "";
  $("#f_limit").value = c.creditLimit || "";
  $("#f_notes").value = c.notes || "";
  updateLimitFieldVisibility();
  validateExpiryField();
  if (c.frontImage) {
    frontImageData = c.frontImage;
    $("#frontPreview").src = c.frontImage;
    $("#frontPreview").classList.remove("hidden");
    $("#frontPlaceholder").classList.add("hidden");
  }
  if (c.backImage) {
    backImageData = c.backImage;
    $("#backPreview").src = c.backImage;
    $("#backPreview").classList.remove("hidden");
    $("#backPlaceholder").classList.add("hidden");
  }
  editModal.classList.remove("hidden");
}

$("#addCardBtn").addEventListener("click", openAddModal);
$("#emptyAddBtn").addEventListener("click", openAddModal);

document.querySelectorAll("[data-close]").forEach((btn) => {
  btn.addEventListener("click", (e) => {
    e.target.closest(".modal-backdrop").classList.add("hidden");
  });
});

// The network is fully auto-detected from the card number's prefix (standard
// public BIN-range rules — Visa/Mastercard/Amex/RuPay/Discover — no lookup
// service involved) and shown as a badge instead of a manual picker.
function updateNetworkBadge(network) {
  const badge = $("#networkBadge");
  if (!network) {
    badge.textContent = "Enter a card number";
    badge.classList.remove("detected");
    return;
  }
  badge.textContent = network === "Other" ? "Network not recognized" : network;
  badge.classList.toggle("detected", network !== "Other");
}

// Detect network from the digits, then format into groups (Amex: 4-6-5,
// others: 4-4-4-4).
$("#f_number").addEventListener("input", (e) => {
  const digits = e.target.value.replace(/\D/g, "");
  const network = digits.length >= 2 ? detectNetwork(digits) || "Other" : "";
  $("#f_network").value = network;
  updateNetworkBadge(network);
  formatNumberInputLive(e.target);
});

$("#f_expiry").addEventListener("input", (e) => {
  formatExpiryLive(e.target);
  validateExpiryField();
});

function updateLimitFieldVisibility() {
  const isCredit = $("#f_type").value === "Credit";
  $("#limitField").classList.toggle("hidden", !isCredit);
  if (!isCredit) {
    $("#f_limit").value = "";
  }
}
$("#f_type").addEventListener("change", updateLimitFieldVisibility);

// Indian-style comma grouping as you type, e.g. 200000 -> 2,00,000
function formatIndianGrouping(digits) {
  if (!digits) return "";
  let last3 = digits.slice(-3);
  let rest = digits.slice(0, -3);
  if (rest) {
    rest = rest.replace(/\B(?=(\d{2})+(?!\d))/g, ",");
    return `${rest},${last3}`;
  }
  return last3;
}

$("#f_limit").addEventListener("input", (e) => {
  const input = e.target;
  const caretPos = input.selectionStart ?? input.value.length;
  const digitsBeforeCaret = input.value.slice(0, caretPos).replace(/\D/g, "").length;
  const digits = input.value.replace(/\D/g, "").slice(0, 12);
  const formatted = formatIndianGrouping(digits);
  input.value = formatted;

  let seen = 0;
  let newCaret = formatted.length;
  for (let i = 0; i < formatted.length; i++) {
    if (/\d/.test(formatted[i])) {
      seen++;
      if (seen === digitsBeforeCaret) {
        newCaret = i + 1;
        break;
      }
    }
  }
  if (digitsBeforeCaret === 0) newCaret = 0;
  input.setSelectionRange(newCaret, newCaret);
});

const UNSUPPORTED_IMAGE_EXT = /\.(heic|heif)$/i;

function wireImageUpload(boxSelector, inputSelector, previewSelector, placeholderSelector, setter) {
  const box = $(boxSelector);
  const input = $(inputSelector);
  box.querySelector(".image-preview-wrap").addEventListener("click", () => input.click());
  input.addEventListener("change", async () => {
    const file = input.files[0];
    input.value = ""; // allow re-selecting the same file later
    if (!file) return;

    if (UNSUPPORTED_IMAGE_EXT.test(file.name) || file.type === "image/heic" || file.type === "image/heif") {
      toast("iPhone HEIC photos aren't supported by browsers — use \"Convert to JPEG\" when sharing the photo, or screenshot it, then upload that.");
      return;
    }
    if (file.type && !file.type.startsWith("image/")) {
      toast("That doesn't look like an image file.");
      return;
    }

    try {
      const dataUrl = await readFileAsDataUrl(file);
      const resized = await resizeImage(dataUrl, 900);
      setter(resized);
      $(previewSelector).src = resized;
      $(previewSelector).classList.remove("hidden");
      $(placeholderSelector).classList.add("hidden");
    } catch (err) {
      console.error("Image upload failed", err);
      toast("Couldn't load that image — try a JPG, PNG, or WebP file.");
    }
  });
}

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error || new Error("Failed to read file"));
    reader.readAsDataURL(file);
  });
}

function resizeImage(dataUrl, maxDim) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const timer = setTimeout(() => reject(new Error("Image took too long to load")), 8000);
    img.onload = () => {
      clearTimeout(timer);
      try {
        let { width, height } = img;
        if (width <= maxDim && height <= maxDim) {
          resolve(dataUrl);
          return;
        }
        const scale = maxDim / Math.max(width, height);
        width = Math.round(width * scale);
        height = Math.round(height * scale);
        const canvas = document.createElement("canvas");
        canvas.width = width;
        canvas.height = height;
        canvas.getContext("2d").drawImage(img, 0, 0, width, height);
        resolve(canvas.toDataURL("image/jpeg", 0.85));
      } catch (err) {
        reject(err);
      }
    };
    img.onerror = () => {
      clearTimeout(timer);
      reject(new Error("Browser couldn't decode this image format"));
    };
    img.src = dataUrl;
  });
}

wireImageUpload("#frontUploadBox", "#f_front", "#frontPreview", "#frontPlaceholder", (v) => (frontImageData = v));
wireImageUpload("#backUploadBox", "#f_back", "#backPreview", "#backPlaceholder", (v) => (backImageData = v));

document.querySelectorAll("[data-remove-image]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const which = btn.dataset.removeImage;
    if (which === "front") {
      frontImageData = null;
      $("#frontPreview").classList.add("hidden");
      $("#frontPreview").src = "";
      $("#frontPlaceholder").classList.remove("hidden");
    } else {
      backImageData = null;
      $("#backPreview").classList.add("hidden");
      $("#backPreview").src = "";
      $("#backPlaceholder").classList.remove("hidden");
    }
  });
});

cardForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const formError = $("#formError");
  formError.classList.add("hidden");

  const saveBtn = cardForm.querySelector('button[type="submit"]');
  const originalLabel = saveBtn.textContent;

  try {
    const cardObj = {
      bank: $("#f_bank").value.trim(),
      nickname: $("#f_nickname").value.trim(),
      type: $("#f_type").value,
      network: $("#f_network").value,
      holder: $("#f_holder").value.trim(),
      number: $("#f_number").value.replace(/\D/g, ""),
      expiry: $("#f_expiry").value.trim(),
      cvv: $("#f_cvv").value.trim(),
      creditLimit: $("#f_type").value === "Credit" ? $("#f_limit").value.trim() : "",
      notes: $("#f_notes").value.trim(),
      frontImage: frontImageData,
      backImage: backImageData,
    };

    if (!cardObj.bank || !cardObj.number) {
      formError.textContent = "Bank and card number are required.";
      formError.classList.remove("hidden");
      return;
    }

    // No duplicate cards: the same card number (already digits-only above)
    // can't be stored twice. Excludes the card being edited, so re-saving an
    // existing card without changing its number doesn't trip over itself.
    const duplicate = cards.find((c) => c.id !== editingId && c.number === cardObj.number);
    if (duplicate) {
      const label = duplicate.nickname ? `${duplicate.bank} – ${duplicate.nickname}` : duplicate.bank || "another card";
      formError.textContent = `This card number is already saved as "${label}". Duplicate cards aren't stored.`;
      formError.classList.remove("hidden");
      return;
    }

    saveBtn.disabled = true;
    saveBtn.textContent = "Saving…";

    const id = editingId || crypto.randomUUID();
    const encrypted = await encryptObj(cryptoKey, cardObj);
    await idbPut("cards", { id, ...encrypted });

    const idx = cards.findIndex((c) => c.id === id);
    if (idx >= 0) {
      cards[idx] = { id, ...cardObj };
    } else {
      cards.push({ id, ...cardObj });
    }
    cards.sort((a, b) => (a.bank || "").localeCompare(b.bank || ""));

    editModal.classList.add("hidden");
    renderGrid();
    toast(editingId ? "Card updated" : "Card added");
    queueDriveSync();
  } catch (err) {
    console.error("Failed to save card", err);
    formError.textContent = "Couldn't save the card — " + (err && err.message ? err.message : "something went wrong") + ". Please try again.";
    formError.classList.remove("hidden");
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = originalLabel;
  }
});

/* ---------------------- View modal ---------------------- */

const viewModal = $("#viewModal");

function openViewModal(id) {
  const c = cards.find((x) => x.id === id);
  if (!c) return;
  viewingId = id;
  revealed = false;

  $("#viewBankName").textContent = c.bank || "Unnamed bank";
  $("#viewNetwork").textContent = c.network || "";
  $("#viewType").textContent = c.type || "";
  $("#viewHolder").textContent = c.holder || "—";
  $("#viewExpiry").textContent = c.expiry || "—";
  $("#viewNumber").textContent = maskNumber(c.number, false);
  $("#viewCvv").textContent = "•••";
  $("#viewNotes").textContent = c.notes || "";
  $("#revealBtn").textContent = "👁 Reveal";

  if (c.type === "Credit" && c.creditLimit) {
    $("#viewLimit").textContent = c.creditLimit;
    $("#viewLimitRow").classList.remove("hidden");
  } else {
    $("#viewLimitRow").classList.add("hidden");
  }

  const visual = $("#viewCardVisual");
  visual.className = "card-visual";
  visual.style.background = bankGradient(c.bank);

  if (c.frontImage) {
    $("#viewFrontImg").src = c.frontImage;
    $("#viewFrontImg").classList.remove("hidden");
    $("#viewFrontNone").classList.add("hidden");
  } else {
    $("#viewFrontImg").classList.add("hidden");
    $("#viewFrontNone").classList.remove("hidden");
  }
  if (c.backImage) {
    $("#viewBackImg").src = c.backImage;
    $("#viewBackImg").classList.remove("hidden");
    $("#viewBackNone").classList.add("hidden");
  } else {
    $("#viewBackImg").classList.add("hidden");
    $("#viewBackNone").classList.remove("hidden");
  }

  viewModal.classList.remove("hidden");
}

$("#revealBtn").addEventListener("click", () => {
  const c = cards.find((x) => x.id === viewingId);
  if (!c) return;
  revealed = !revealed;
  $("#viewNumber").textContent = maskNumber(c.number, revealed);
  $("#viewCvv").textContent = revealed ? c.cvv || "—" : "•••";
  $("#revealBtn").textContent = revealed ? "🙈 Hide" : "👁 Reveal";
});

// Auto-clears sensitive data copied to the clipboard after the configured delay —
// but only if the clipboard still holds exactly what was copied, so it never
// stomps on something the user copied elsewhere in the meantime.
let clipboardClearTimer = null;
async function copyToClipboard(text, label) {
  await navigator.clipboard.writeText(text);
  toast(`${label} copied`);
  clearTimeout(clipboardClearTimer);
  clipboardClearTimer = setTimeout(async () => {
    try {
      const current = await navigator.clipboard.readText();
      if (current === text) {
        await navigator.clipboard.writeText("");
      }
    } catch (err) {
      // swallow-reason: clipboard read can be denied (permission, lost focus,
      // another app holds it) — this is best-effort hygiene, nothing for the
      // user to act on, and the copy itself already succeeded above.
      console.warn("Couldn't auto-clear the clipboard", err);
    }
  }, appSettings.clipboardClearSeconds * 1000);
}

$("#copyNumberBtn").addEventListener("click", async () => {
  const c = cards.find((x) => x.id === viewingId);
  if (!c) return;
  await copyToClipboard(c.number || "", "Card number");
});
$("#copyCvvBtn").addEventListener("click", async () => {
  const c = cards.find((x) => x.id === viewingId);
  if (!c) return;
  await copyToClipboard(c.cvv || "", "CVV");
});

$("#editCardBtn").addEventListener("click", () => {
  viewModal.classList.add("hidden");
  openEditModal(viewingId);
});

$("#deleteCardBtn").addEventListener("click", async () => {
  const c = cards.find((x) => x.id === viewingId);
  if (!c) return;
  if (!confirm(`Delete the ${c.bank || ""} card ending ${((c.number||"").slice(-4))}? This cannot be undone.`)) {
    return;
  }
  await idbDelete("cards", viewingId);
  cards = cards.filter((x) => x.id !== viewingId);
  viewModal.classList.add("hidden");
  renderGrid();
  toast("Card deleted");
  queueDriveSync();
});

document.querySelectorAll(".scan-image").forEach((img) => {
  img.addEventListener("click", () => {
    if (img.classList.contains("hidden")) return;
    $("#lightboxImg").src = img.src;
    $("#lightbox").classList.remove("hidden");
  });
});
$("#lightbox").addEventListener("click", () => $("#lightbox").classList.add("hidden"));

/* ---------------------- Documents ---------------------- */

const MAX_DOC_SIZE = 25 * 1024 * 1024; // keep IndexedDB + Drive sync payload sane

function docFolderId(d) {
  return d.folderId || null; // normalize older/unfiled records (no folderId field) to null
}

function formatBytes(bytes) {
  if (!bytes) return "0 KB";
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(kb < 10 ? 1 : 0)} KB`;
  return `${(kb / 1024).toFixed(1)} MB`;
}

// Checked against the document's assigned folder name first (an explicit,
// reliable signal), then its filename — both split into whole words so
// "pan" never matches inside an unrelated word like "company" or "Japan".
const DOC_TYPE_ICONS = [
  { words: ["aadhar", "aadhaar"], icon: "🪪" },
  { words: ["pan"], icon: "🧾" },
  { words: ["voter", "voterid"], icon: "🗳️" },
  { words: ["passport"], icon: "🛂" },
  { words: ["dl", "license", "licence", "driving"], icon: "🚗" },
  { words: ["epfo", "pf", "provident"], icon: "🏛️" },
  { words: ["lc", "certificate", "cert", "certificates"], icon: "📜" },
  { words: ["bank", "passbook"], icon: "🏦" },
  { words: ["edu", "education", "marksheet", "degree"], icon: "🎓" },
  { words: ["sign", "signature"], icon: "✍️" },
  { words: ["photos", "photo"], icon: "🖼️" },
];

function detectDocTypeIcon(name, folderName) {
  const tokens = `${folderName || ""} ${name || ""}`.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  for (const { words, icon } of DOC_TYPE_ICONS) {
    if (words.some((w) => tokens.includes(w))) return icon;
  }
  return null;
}

function docIcon(mimeType, name, folderName) {
  const byType = detectDocTypeIcon(name, folderName);
  if (byType) return byType;
  const ext = (name.split(".").pop() || "").toLowerCase();
  if ((mimeType || "").startsWith("image/")) return "🖼️";
  if (mimeType === "application/pdf" || ext === "pdf") return "📕";
  if (/word/.test(mimeType) || ["doc", "docx"].includes(ext)) return "📝";
  if (/sheet|excel/.test(mimeType) || ["xls", "xlsx", "csv"].includes(ext)) return "📊";
  return "📄";
}

// Documents are stored as data URLs (like card images) but viewed/downloaded
// via object URLs instead — a data: URL this size can hit per-browser length
// limits when used as a navigation target or download href.
function dataUrlToBlob(dataUrl) {
  const [header, base64] = dataUrl.split(",");
  const mimeMatch = header.match(/data:(.*?);base64/);
  const mime = mimeMatch ? mimeMatch[1] : "application/octet-stream";
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: mime });
}

// Browsers only let a page hand a file to another app through the native share
// sheet (Web Share API) — there's no way to push a file into WhatsApp Web via a
// link. Where the share sheet supports files (most mobile browsers, some
// desktop ones), the user picks WhatsApp from it directly. Where it doesn't, we
// fall back to downloading the file and opening a WhatsApp chat so the user can
// attach it themselves in one extra tap. Everything here runs synchronously
// inside the click (no `await` before `window.open`/`a.click()`) — browsers
// only honor those as user-initiated if they fire before the handler yields,
// otherwise popup blockers silently swallow them.
function shareDocToWhatsApp(d) {
  const blob = dataUrlToBlob(d.dataUrl);
  const file = new File([blob], d.name, { type: d.mimeType || "application/octet-stream" });

  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    navigator.share({ files: [file], title: d.name }).catch((err) => {
      if (err && err.name === "AbortError") return; // user cancelled the share sheet
      console.error("Web Share failed", err);
    });
    return;
  }

  window.open(`https://wa.me/?text=${encodeURIComponent(`Sharing "${d.name}" — attaching it now.`)}`, "_blank");
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = d.name;
  a.click();
  URL.revokeObjectURL(url);
  toast("Your browser can't hand files to WhatsApp directly — downloaded it, attach it in the chat that just opened.");
}

function folderOptionsHtml(selectedId) {
  let html = `<option value="" ${!selectedId ? "selected" : ""}>Unfiled</option>`;
  for (const f of folders) {
    html += `<option value="${f.id}" ${selectedId === f.id ? "selected" : ""}>${escapeHtml(f.name)}</option>`;
  }
  return html;
}

function renderFolderBar() {
  const bar = $("#docsFolderBar");
  const allCount = documents.length;
  let html = `<button type="button" class="folder-pill ${currentDocFolder === null ? "active" : ""}" data-folder-select="">All (${allCount})</button>`;
  for (const f of folders) {
    const count = documents.filter((d) => docFolderId(d) === f.id).length;
    html += `
      <span class="folder-pill-group">
        <button type="button" class="folder-pill ${currentDocFolder === f.id ? "active" : ""}" data-folder-select="${f.id}">${escapeHtml(f.name)} (${count})</button>
        <button type="button" class="folder-delete-btn" data-folder-delete="${f.id}" title="Delete folder">✕</button>
      </span>
    `;
  }
  bar.innerHTML = html;
}

async function deleteFolder(id) {
  const f = folders.find((x) => x.id === id);
  if (!f) return;
  if (!confirm(`Delete folder "${f.name}"? Its documents will become Unfiled — they won't be deleted.`)) return;

  const affected = documents.filter((d) => docFolderId(d) === id);
  for (const d of affected) {
    d.folderId = null;
    const { id: docId, ...fields } = d;
    const encrypted = await encryptObj(cryptoKey, fields);
    await idbPut("documents", { id: docId, ...encrypted });
  }
  await idbDelete("folders", id);
  folders = folders.filter((x) => x.id !== id);
  if (currentDocFolder === id) {
    currentDocFolder = null;
  }
  renderFolderBar();
  renderDocuments();
  toast("Folder deleted");
  queueDriveSync();
}

$("#docsFolderBar").addEventListener("click", (e) => {
  const selId = e.target.dataset.folderSelect;
  const delId = e.target.dataset.folderDelete;
  if (selId !== undefined) {
    currentDocFolder = selId === "" ? null : selId;
    renderFolderBar();
    renderDocuments();
  } else if (delId) {
    deleteFolder(delId);
  }
});

// Case/whitespace-insensitive — "PAN" and "pan " are the same folder, so a
// mistaken second click on a preset (or a retyped name) reuses it instead of
// creating a confusing duplicate.
function findFolderByName(name) {
  const norm = name.trim().toLowerCase();
  return folders.find((f) => (f.name || "").trim().toLowerCase() === norm);
}

async function createFolder(name) {
  const id = crypto.randomUUID();
  const encrypted = await encryptObj(cryptoKey, { name });
  await idbPut("folders", { id, ...encrypted });
  folders.push({ id, name });
  folders.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
  renderFolderBar();
  renderDocuments();
  queueDriveSync();
  return id;
}

const newFolderModal = $("#newFolderModal");
const newFolderForm = $("#newFolderForm");
const newFolderNameInput = $("#newFolderName");
const newFolderError = $("#newFolderError");

$("#newFolderBtn").addEventListener("click", () => {
  newFolderForm.reset();
  newFolderError.classList.add("hidden");
  document.querySelectorAll(".preset-chip").forEach((chip) => chip.classList.remove("active"));
  newFolderModal.classList.remove("hidden");
  newFolderNameInput.focus();
});

$("#folderPresets").addEventListener("click", (e) => {
  const chip = e.target.closest(".preset-chip");
  if (!chip) return;
  document.querySelectorAll(".preset-chip").forEach((c) => c.classList.toggle("active", c === chip));
  newFolderNameInput.value = chip.dataset.preset;
  newFolderError.classList.add("hidden");
});

newFolderForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = newFolderNameInput.value.trim();
  if (!name) return;

  const existing = findFolderByName(name);
  if (existing) {
    currentDocFolder = existing.id;
    renderFolderBar();
    renderDocuments();
    newFolderModal.classList.add("hidden");
    toast(`Switched to the existing "${existing.name}" folder`);
    return;
  }

  try {
    await createFolder(name);
    newFolderModal.classList.add("hidden");
    toast("Folder created");
  } catch (err) {
    console.error("Failed to create folder", err);
    newFolderError.textContent = "Couldn't create that folder — try again.";
    newFolderError.classList.remove("hidden");
  }
});

function renderDocuments() {
  const grid = $("#docsGrid");
  const empty = $("#docsEmptyState");
  const emptyTitle = $("#docsEmptyTitle");
  grid.innerHTML = "";

  const q = $("#docSearchInput").value.trim().toLowerCase();
  const filtered = documents.filter((d) => {
    if (currentDocFolder !== null && docFolderId(d) !== currentDocFolder) return false;
    if (q && !(d.name || "").toLowerCase().includes(q)) return false;
    return true;
  });

  if (filtered.length === 0) {
    emptyTitle.textContent =
      documents.length === 0 ? "No documents yet" : q ? "No documents match your search" : "No documents in this folder";
    empty.classList.remove("hidden");
    grid.classList.add("hidden");
    return;
  }
  empty.classList.add("hidden");
  grid.classList.remove("hidden");

  for (const d of filtered) {
    const tile = document.createElement("div");
    tile.className = "doc-tile";
    const folderName = folders.find((f) => f.id === docFolderId(d))?.name;
    tile.innerHTML = `
      <div class="doc-tile-top">
        <div class="doc-icon">${docIcon(d.mimeType, d.name, folderName)}</div>
        <div class="doc-info">
          <div class="doc-name" title="${escapeHtml(d.name)}">${escapeHtml(d.name)}</div>
          <div class="doc-meta">${formatBytes(d.size)}</div>
        </div>
      </div>
      <select class="doc-folder-select" data-doc-folder="${d.id}">${folderOptionsHtml(docFolderId(d))}</select>
      <div class="doc-actions">
        <button type="button" class="btn btn-ghost btn-small" data-doc-view="${d.id}">View</button>
        <button type="button" class="btn btn-ghost btn-small" data-doc-download="${d.id}">Download</button>
        <button type="button" class="btn btn-whatsapp btn-small" data-doc-whatsapp="${d.id}" title="Share to WhatsApp">📲 WhatsApp</button>
        <button type="button" class="btn btn-ghost btn-small" data-doc-delete="${d.id}">Delete</button>
      </div>
    `;
    grid.appendChild(tile);
  }
}

$("#uploadDocBtn").addEventListener("click", () => $("#docFileInput").click());
$("#docsEmptyAddBtn").addEventListener("click", () => $("#docFileInput").click());

$("#docFileInput").addEventListener("change", async () => {
  const file = $("#docFileInput").files[0];
  $("#docFileInput").value = ""; // allow re-selecting the same file later
  if (!file) return;

  if (file.size > MAX_DOC_SIZE) {
    toast(`That file is too big (${formatBytes(file.size)}) — keep documents under ${formatBytes(MAX_DOC_SIZE)}.`);
    return;
  }

  try {
    const dataUrl = await readFileAsDataUrl(file);
    const id = crypto.randomUUID();
    const docObj = {
      name: file.name,
      mimeType: file.type || "application/octet-stream",
      size: file.size,
      dataUrl,
      addedAt: new Date().toISOString(),
      folderId: currentDocFolder,
    };
    const encrypted = await encryptObj(cryptoKey, docObj);
    await idbPut("documents", { id, ...encrypted });
    documents.push({ id, ...docObj });
    documents.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    renderFolderBar();
    renderDocuments();
    toast("Document uploaded");
    queueDriveSync();
  } catch (err) {
    console.error("Failed to upload document", err);
    toast("Couldn't upload that file — " + (err && err.message ? err.message : "something went wrong") + ".");
  }
});

$("#docsGrid").addEventListener("change", async (e) => {
  const moveId = e.target.dataset.docFolder;
  if (!moveId) return;
  const d = documents.find((x) => x.id === moveId);
  if (!d) return;
  try {
    d.folderId = e.target.value || null;
    const { id, ...fields } = d;
    const encrypted = await encryptObj(cryptoKey, fields);
    await idbPut("documents", { id, ...encrypted });
    renderFolderBar();
    renderDocuments();
    queueDriveSync();
  } catch (err) {
    console.error("Failed to move document", err);
    toast("Couldn't move that document — try again.");
  }
});

$("#docsGrid").addEventListener("click", async (e) => {
  const viewId = e.target.dataset.docView;
  const downloadId = e.target.dataset.docDownload;
  const whatsappId = e.target.dataset.docWhatsapp;
  const deleteId = e.target.dataset.docDelete;

  if (viewId) {
    const d = documents.find((x) => x.id === viewId);
    if (!d) return;
    if ((d.mimeType || "").startsWith("image/")) {
      $("#lightboxImg").src = d.dataUrl;
      $("#lightbox").classList.remove("hidden");
    } else {
      const url = URL.createObjectURL(dataUrlToBlob(d.dataUrl));
      window.open(url, "_blank");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    }
    return;
  }

  if (downloadId) {
    const d = documents.find((x) => x.id === downloadId);
    if (!d) return;
    const url = URL.createObjectURL(dataUrlToBlob(d.dataUrl));
    const a = document.createElement("a");
    a.href = url;
    a.download = d.name;
    a.click();
    URL.revokeObjectURL(url);
    return;
  }

  if (whatsappId) {
    const d = documents.find((x) => x.id === whatsappId);
    if (!d) return;
    shareDocToWhatsApp(d);
    return;
  }

  if (deleteId) {
    const d = documents.find((x) => x.id === deleteId);
    if (!d) return;
    if (!confirm(`Delete "${d.name}"? This cannot be undone.`)) return;
    await idbDelete("documents", deleteId);
    documents = documents.filter((x) => x.id !== deleteId);
    renderFolderBar();
    renderDocuments();
    toast("Document deleted");
    queueDriveSync();
  }
});

/* ---------------------- Credentials ---------------------- */

// The site's own favicon is a far better icon than any emoji guess — fetched directly
// from the site itself (not a third-party favicon service), so nothing about which
// sites are in this vault is leaked to anyone but the sites themselves. Falls back to
// a plain key icon when there's no website, or the favicon fails to load.
function credFaviconUrl(website) {
  if (!website) return null;
  try {
    const href = /^https?:\/\//i.test(website) ? website : `https://${website}`;
    return `${new URL(href).origin}/favicon.ico`;
  } catch {
    return null;
  }
}

function renderCredentials() {
  const grid = $("#credsGrid");
  const empty = $("#credsEmptyState");
  const emptyTitle = $("#credsEmptyTitle");
  grid.innerHTML = "";

  const q = $("#credSearchInput").value.trim().toLowerCase();
  const filtered = credentials.filter((c) => {
    if (!q) return true;
    return [c.name, c.username, c.website].filter(Boolean).some((f) => f.toLowerCase().includes(q));
  });

  if (filtered.length === 0) {
    emptyTitle.textContent = credentials.length === 0 ? "No credentials yet" : "No credentials match your search";
    empty.classList.remove("hidden");
    grid.classList.add("hidden");
    return;
  }
  empty.classList.add("hidden");
  grid.classList.remove("hidden");

  for (const c of filtered) {
    const tile = document.createElement("div");
    tile.className = "cred-tile";
    const faviconUrl = credFaviconUrl(c.website);
    tile.innerHTML = `
      <div class="cred-tile-top">
        <div class="cred-icon">
          <span class="cred-icon-fallback">🔑</span>
          ${faviconUrl ? `<img class="cred-icon-img hidden" src="${escapeHtml(faviconUrl)}" alt="" />` : ""}
        </div>
        <div class="cred-info">
          <div class="cred-name" title="${escapeHtml(c.name)}">${escapeHtml(c.name || "Unnamed")}</div>
          ${c.username ? `<div class="cred-username" title="${escapeHtml(c.username)}">${escapeHtml(c.username)}</div>` : ""}
          ${c.website ? `<div class="cred-website">${escapeHtml(c.website)}</div>` : ""}
        </div>
      </div>
    `;
    const faviconImg = tile.querySelector(".cred-icon-img");
    if (faviconImg) {
      faviconImg.addEventListener("load", () => {
        faviconImg.classList.remove("hidden");
        tile.querySelector(".cred-icon-fallback").classList.add("hidden");
      });
      faviconImg.addEventListener("error", () => faviconImg.remove());
    }
    tile.addEventListener("click", () => openCredViewModal(c.id));
    grid.appendChild(tile);
  }
}

$("#credSearchInput").addEventListener("input", renderCredentials);

/* ---- Add / Edit credential modal ---- */

const credModal = $("#credModal");
const credForm = $("#credForm");
let editingCredId = null;

// Mixed-case letters/digits/symbols, excluding visually-confusable characters
// (0/O, 1/l/I) so a generated password is never ambiguous when read off-screen.
const PASSWORD_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*()-_=+";

function generateStrongPassword(length) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return Array.from(bytes, (b) => PASSWORD_CHARS[b % PASSWORD_CHARS.length]).join("");
}

$("#credGenPassBtn").addEventListener("click", () => {
  const input = $("#cred_password");
  input.value = generateStrongPassword(16);
  // Show it immediately — generating a password you then can't see defeats
  // the point of showing it in a form at all.
  input.type = "text";
  $('[data-eye-toggle="cred_password"]').textContent = "🙈";
});

function resetCredForm() {
  credForm.reset();
  resetPasswordToggle("cred_password");
  $("#credFormError").classList.add("hidden");
  $("#credFormError").textContent = "";
}

function openAddCredModal() {
  editingCredId = null;
  resetCredForm();
  $("#credModalTitle").textContent = "Add credential";
  credModal.classList.remove("hidden");
  $("#cred_name").focus();
}

function openEditCredModal(id) {
  const c = credentials.find((x) => x.id === id);
  if (!c) return;
  editingCredId = id;
  resetCredForm();
  $("#credModalTitle").textContent = "Edit credential";
  $("#cred_name").value = c.name || "";
  $("#cred_username").value = c.username || "";
  $("#cred_password").value = c.password || "";
  $("#cred_website").value = c.website || "";
  $("#cred_notes").value = c.notes || "";
  credModal.classList.remove("hidden");
}

$("#addCredBtn").addEventListener("click", openAddCredModal);
$("#credsEmptyAddBtn").addEventListener("click", openAddCredModal);

credForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const formError = $("#credFormError");
  formError.classList.add("hidden");

  const saveBtn = credForm.querySelector('button[type="submit"]');
  const originalLabel = saveBtn.textContent;

  const credObj = {
    name: $("#cred_name").value.trim(),
    username: $("#cred_username").value.trim(),
    password: $("#cred_password").value,
    website: $("#cred_website").value.trim(),
    notes: $("#cred_notes").value.trim(),
  };

  if (!credObj.name) {
    formError.textContent = "Name is required.";
    formError.classList.remove("hidden");
    return;
  }

  try {
    saveBtn.disabled = true;
    saveBtn.textContent = "Saving…";

    const id = editingCredId || crypto.randomUUID();
    const encrypted = await encryptObj(cryptoKey, credObj);
    await idbPut("credentials", { id, ...encrypted });

    const idx = credentials.findIndex((c) => c.id === id);
    if (idx >= 0) {
      credentials[idx] = { id, ...credObj };
    } else {
      credentials.push({ id, ...credObj });
    }
    credentials.sort((a, b) => (a.name || "").localeCompare(b.name || ""));

    credModal.classList.add("hidden");
    renderCredentials();
    toast(editingCredId ? "Credential updated" : "Credential added");
    queueDriveSync();
  } catch (err) {
    console.error("Failed to save credential", err);
    formError.textContent = "Couldn't save the credential — " + (err && err.message ? err.message : "something went wrong") + ". Please try again.";
    formError.classList.remove("hidden");
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = originalLabel;
  }
});

/* ---- View credential modal ---- */

const credViewModal = $("#credViewModal");
let viewingCredId = null;
let credRevealed = false;

// Bitwarden-style colorized monospace rendering for a revealed password — digits and
// symbols each get their own color so easily-confused characters (1/l/I, 0/O) and
// character-class boundaries are easier to tell apart at a glance.
function passwordColorizedHtml(password) {
  let html = "";
  for (const ch of password) {
    const escaped = escapeHtml(ch);
    const cls = /[0-9]/.test(ch) ? "pw-digit" : /[a-zA-Z]/.test(ch) ? "pw-letter" : "pw-symbol";
    html += `<span class="pw-char ${cls}">${escaped}</span>`;
  }
  return html;
}

function setCredPasswordDisplay(password, revealed) {
  const el = $("#credViewPassword");
  if (!password) {
    el.textContent = "—";
    el.classList.remove("pw-mono");
    return;
  }
  if (!revealed) {
    el.textContent = "••••••••";
    el.classList.remove("pw-mono");
    return;
  }
  el.innerHTML = passwordColorizedHtml(password);
  el.classList.add("pw-mono");
}

function openCredViewModal(id) {
  const c = credentials.find((x) => x.id === id);
  if (!c) return;
  viewingCredId = id;
  credRevealed = false;

  $("#credViewName").textContent = c.name || "Unnamed";
  $("#credViewUsername").textContent = c.username || "—";
  setCredPasswordDisplay(c.password, false);
  $("#credRevealBtn").textContent = "👁 Reveal";

  if (c.website) {
    $("#credViewWebsite").textContent = c.website;
    $("#credViewWebsite").href = /^https?:\/\//i.test(c.website) ? c.website : `https://${c.website}`;
    $("#credViewWebsiteRow").classList.remove("hidden");
  } else {
    $("#credViewWebsiteRow").classList.add("hidden");
  }
  $("#credViewNotes").textContent = c.notes || "";

  credViewModal.classList.remove("hidden");
}

$("#credRevealBtn").addEventListener("click", () => {
  const c = credentials.find((x) => x.id === viewingCredId);
  if (!c) return;
  credRevealed = !credRevealed;
  setCredPasswordDisplay(c.password, credRevealed);
  $("#credRevealBtn").textContent = credRevealed ? "🙈 Hide" : "👁 Reveal";
});

$("#credCopyUsernameBtn").addEventListener("click", async () => {
  const c = credentials.find((x) => x.id === viewingCredId);
  if (!c) return;
  await copyToClipboard(c.username || "", "Username");
});

$("#credCopyPasswordBtn").addEventListener("click", async () => {
  const c = credentials.find((x) => x.id === viewingCredId);
  if (!c) return;
  await copyToClipboard(c.password || "", "Password");
});

$("#editCredBtn").addEventListener("click", () => {
  credViewModal.classList.add("hidden");
  openEditCredModal(viewingCredId);
});

$("#deleteCredBtn").addEventListener("click", async () => {
  const c = credentials.find((x) => x.id === viewingCredId);
  if (!c) return;
  if (!confirm(`Delete "${c.name || "this credential"}"? This cannot be undone.`)) return;
  await idbDelete("credentials", viewingCredId);
  credentials = credentials.filter((x) => x.id !== viewingCredId);
  credViewModal.classList.add("hidden");
  renderCredentials();
  toast("Credential deleted");
  queueDriveSync();
});

/* ---------------------- Export / Import (shared by file + Drive) ---------------------- */

async function buildBackupObject() {
  const meta = await idbGet("meta", "config");
  const cardRecords = await idbGetAll("cards");
  const documentRecords = await idbGetAll("documents");
  const folderRecords = await idbGetAll("folders");
  const credentialRecords = await idbGetAll("credentials");
  return {
    app: "vault",
    version: 1,
    exportedAt: new Date().toISOString(),
    meta,
    cards: cardRecords,
    documents: documentRecords,
    folders: folderRecords,
    credentials: credentialRecords,
  };
}

// A full export has `meta` (so it can restore an entire vault from scratch);
// a scoped export (cards-only / documents-only / credentials-only) doesn't —
// that's exactly the signal import uses to tell the two apart automatically.
function isValidBackupObject(backup) {
  return !!backup && typeof backup === "object" &&
    (Array.isArray(backup.cards) || Array.isArray(backup.documents) || Array.isArray(backup.folders) || Array.isArray(backup.credentials));
}

async function restoreFromBackupObject(backup) {
  if (!isValidBackupObject(backup)) {
    throw new Error("That doesn't look like a Vault backup.");
  }
  await idbClear("meta");
  await idbClear("cards");
  await idbClear("documents");
  await idbClear("folders");
  await idbClear("credentials");
  await idbPut("meta", backup.meta);
  for (const rec of backup.cards) {
    await idbPut("cards", rec);
  }
  // older backups (pre-Documents/Folders/Credentials features) simply won't have these fields
  for (const rec of backup.documents || []) {
    await idbPut("documents", rec);
  }
  for (const rec of backup.folders || []) {
    await idbPut("folders", rec);
  }
  for (const rec of backup.credentials || []) {
    await idbPut("credentials", rec);
  }

  // force a fresh unlock against the restored vault
  cryptoKey = null;
  cards = [];
  documents = [];
  folders = [];
  credentials = [];
  currentDocFolder = null;
  appEl.classList.add("hidden");
  showUnlockForm("Backup restored. Enter its master passphrase to unlock.");
  toast("Backup restored — please unlock");
}

// Replaces local data with a Drive snapshot WITHOUT forcing a re-lock —
// unlike restoreFromBackupObject (used by Import and the manual "Refresh
// from Drive" button), which always re-prompts for the passphrase because it
// can't assume the backup was encrypted with the same key. This is only safe
// to do silently in the background when the snapshot verifiably decrypts
// with the CURRENTLY unlocked key (checked via its own verifier, exactly
// like unlocking does), i.e. the passphrase hasn't changed on another
// device. Returns false (and leaves everything untouched) otherwise, so the
// caller can fall back to prompting the user instead of surprising them with
// a forced lock screen mid-task.
async function applyRemoteSnapshotSilently(backup) {
  if (!isValidBackupObject(backup)) return false;
  try {
    const check = await decryptObj(cryptoKey, backup.meta.verifier);
    if (check.check !== VERIFIER_PLAINTEXT) return false;
  } catch {
    return false;
  }

  await idbClear("meta");
  await idbClear("cards");
  await idbClear("documents");
  await idbClear("folders");
  await idbClear("credentials");
  await idbPut("meta", backup.meta);
  for (const rec of backup.cards) {
    await idbPut("cards", rec);
  }
  for (const rec of backup.documents || []) {
    await idbPut("documents", rec);
  }
  for (const rec of backup.folders || []) {
    await idbPut("folders", rec);
  }
  for (const rec of backup.credentials || []) {
    await idbPut("credentials", rec);
  }

  await loadCards();
  await loadDocuments();
  await loadFolders();
  await loadCredentials();
  renderGrid();
  renderFolderBar();
  renderDocuments();
  renderCredentials();
  return true;
}

// Adds a scoped export's records (cards-only / documents-only /
// credentials-only) into the vault that's already open, instead of replacing
// anything — the records are still ciphertext under the SAME
// passphrase-derived key, so this only works for a file exported from this
// very vault.
async function mergeImportBackup(backup) {
  const sample = (backup.cards && backup.cards[0]) || (backup.documents && backup.documents[0]) || (backup.folders && backup.folders[0]) || (backup.credentials && backup.credentials[0]);
  if (sample) {
    try {
      await decryptObj(cryptoKey, sample);
    } catch {
      throw new Error("This file belongs to a different vault (passphrase doesn't match) — it can't be imported here.");
    }
  }

  const addedCards = (backup.cards || []).length;
  const addedDocs = (backup.documents || []).length;
  const addedFolders = (backup.folders || []).length;
  const addedCreds = (backup.credentials || []).length;

  for (const rec of backup.cards || []) {
    await idbPut("cards", rec);
  }
  for (const rec of backup.folders || []) {
    await idbPut("folders", rec);
  }
  for (const rec of backup.documents || []) {
    await idbPut("documents", rec);
  }
  for (const rec of backup.credentials || []) {
    await idbPut("credentials", rec);
  }

  if (backup.cards) {
    await loadCards();
    renderGrid();
  }
  if (backup.documents || backup.folders) {
    await loadFolders();
    await loadDocuments();
    renderFolderBar();
    renderDocuments();
  }
  if (backup.credentials) {
    await loadCredentials();
    renderCredentials();
  }

  return { addedCards, addedDocs, addedFolders, addedCreds };
}

function describeMergeResult({ addedCards, addedDocs, addedFolders, addedCreds }) {
  const parts = [];
  if (addedCards) parts.push(`${addedCards} card${addedCards === 1 ? "" : "s"}`);
  if (addedFolders) parts.push(`${addedFolders} folder${addedFolders === 1 ? "" : "s"}`);
  if (addedDocs) parts.push(`${addedDocs} document${addedDocs === 1 ? "" : "s"}`);
  if (addedCreds) parts.push(`${addedCreds} credential${addedCreds === 1 ? "" : "s"}`);
  return parts.length ? `Imported ${parts.join(", ")}` : "Nothing to import — that file was empty.";
}

$("#exportBtn").addEventListener("click", () => {
  settingsModal.classList.add("hidden"); // opened from within Settings — swap it out instead of stacking on top
  $("#exportModal").classList.remove("hidden");
});

$("#exportModal").addEventListener("click", async (e) => {
  const scope = e.target.dataset.exportScope;
  if (!scope) return;

  let backup;
  let suffix;
  if (scope === "cards") {
    backup = { app: "vault", version: 1, exportedAt: new Date().toISOString(), cards: await idbGetAll("cards") };
    suffix = "cards";
  } else if (scope === "documents") {
    backup = {
      app: "vault",
      version: 1,
      exportedAt: new Date().toISOString(),
      documents: await idbGetAll("documents"),
      folders: await idbGetAll("folders"),
    };
    suffix = "documents";
  } else if (scope === "credentials") {
    backup = { app: "vault", version: 1, exportedAt: new Date().toISOString(), credentials: await idbGetAll("credentials") };
    suffix = "credentials";
  } else {
    backup = await buildBackupObject();
    suffix = "full";
  }

  const blob = new Blob([JSON.stringify(backup, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const stamp = new Date().toISOString().slice(0, 10);
  a.href = url;
  a.download = `vault-backup-${suffix}-${stamp}.json`;
  a.click();
  URL.revokeObjectURL(url);
  $("#exportModal").classList.add("hidden");
  toast("Encrypted backup downloaded");
});

$("#importBtn").addEventListener("click", () => $("#importFile").click());

$("#importFile").addEventListener("change", async () => {
  const file = $("#importFile").files[0];
  if (!file) return;
  const text = await file.text();
  let backup;
  try {
    backup = JSON.parse(text);
  } catch {
    alert("That doesn't look like a valid backup file.");
    $("#importFile").value = "";
    return;
  }
  if (!isValidBackupObject(backup)) {
    alert("That doesn't look like a Vault backup file.");
    $("#importFile").value = "";
    return;
  }

  if (backup.meta) {
    // A full-vault export — replace everything and unlock again.
    if (!confirm("Importing will REPLACE everything currently in this vault with the backup's contents. Continue?")) {
      $("#importFile").value = "";
      return;
    }
    pendingInitialPush = true; // push the imported data up to Drive once unlocked
    await restoreFromBackupObject(backup);
  } else {
    // A scoped export (cards-only / documents-only) — merge into the vault
    // that's already open; no need to lock/unlock again.
    try {
      const result = await mergeImportBackup(backup);
      queueDriveSync();
      toast(describeMergeResult(result));
    } catch (err) {
      console.error("Failed to import backup", err);
      alert(err.message || "Couldn't import that file.");
    }
  }
  $("#importFile").value = "";
});

/* ---------------------- Google Drive sync ---------------------- */

const GOOGLE_CLIENT_ID = "117136584317-i9a6f82m7b65cqn33prqokstu7l5lhrc.apps.googleusercontent.com";
const DRIVE_SCOPE =
  "https://www.googleapis.com/auth/drive.appdata " +
  "https://www.googleapis.com/auth/userinfo.email " +
  "https://www.googleapis.com/auth/userinfo.profile";
const DRIVE_FILE_NAME = "card-vault-data.json";

let driveTokenClient = null;
let driveAccessToken = null;
let googleProfile = null; // { name, email, picture } once signed in

function ensureDriveTokenClient() {
  if (driveTokenClient) return driveTokenClient;
  if (!window.google || !window.google.accounts || !window.google.accounts.oauth2) {
    throw new Error("Google sign-in hasn't finished loading yet — wait a second and try again.");
  }
  driveTokenClient = google.accounts.oauth2.initTokenClient({
    client_id: GOOGLE_CLIENT_ID,
    scope: DRIVE_SCOPE,
    callback: () => {}, // replaced per-request below
  });
  return driveTokenClient;
}

function requestDriveToken() {
  return new Promise((resolve, reject) => {
    let client;
    try {
      client = ensureDriveTokenClient();
    } catch (err) {
      reject(err);
      return;
    }
    client.callback = (resp) => {
      if (resp.error) {
        reject(new Error(resp.error_description || resp.error));
        return;
      }
      driveAccessToken = resp.access_token;
      resolve(driveAccessToken);
    };
    client.error_callback = (err) => {
      reject(new Error(err && err.message ? err.message : "Google sign-in was cancelled or failed."));
    };
    client.requestAccessToken({ prompt: "" });
  });
}

async function getDriveToken() {
  if (driveAccessToken) return driveAccessToken;
  return requestDriveToken();
}

async function fetchGoogleProfile(token) {
  const res = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error("Couldn't fetch your Google profile");
  return res.json(); // { name, given_name, email, picture, ... }
}

// Signs in (if needed) and returns the token right away — the profile is only
// used for the cosmetic name/avatar badge, so it's fetched in the background
// instead of delaying whatever the caller actually needs the token for.
async function ensureGoogleSignedIn() {
  if (DEV_MODE) return "dev-mode-fake-token"; // never opens the real Google OAuth popup
  const token = await getDriveToken();
  if (!googleProfile) {
    fetchGoogleProfile(token)
      .then((profile) => {
        googleProfile = profile;
        renderGoogleProfileUi();
      })
      .catch((err) => console.warn("Could not fetch Google profile", err));
  } else {
    renderGoogleProfileUi();
  }
  return token;
}

async function driveApiFetch(url, options, token) {
  const res = await fetch(url, {
    ...options,
    headers: { ...(options && options.headers), Authorization: `Bearer ${token}` },
  });
  if (res.status === 401) {
    // token expired/revoked — drop it so the next action re-prompts
    driveAccessToken = null;
    const err = new Error("Your Google session expired — click \"↻ Refresh\" (or the sync status) to sign in again.");
    err.status = 401;
    throw err;
  }
  if (!res.ok) {
    const err = new Error(`Google Drive request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return res;
}

// The vault file's Drive id almost never changes once created, so it's cached
// locally to skip the files.list lookup on every single sign-in/sync. If a
// request made with a cached id ever 404s (file recreated/removed elsewhere),
// callers drop the cache and re-resolve it fresh exactly once.
const DRIVE_FILE_ID_CACHE_KEY = "vaultDriveFileId";

function getCachedDriveFileId() {
  try {
    return localStorage.getItem(DRIVE_FILE_ID_CACHE_KEY);
  } catch {
    return null;
  }
}

function setCachedDriveFileId(id) {
  try {
    if (id) {
      localStorage.setItem(DRIVE_FILE_ID_CACHE_KEY, id);
    } else {
      localStorage.removeItem(DRIVE_FILE_ID_CACHE_KEY);
    }
  } catch (err) {
    // swallow-reason: this cache is a pure speed optimization (private
    // browsing / full storage can make it unavailable) — every caller still
    // works correctly by falling back to a fresh Drive lookup.
    console.warn("Couldn't cache the Drive file id", err);
  }
}

// The Drive file's modifiedTime we last synced to (push) or from (pull) — the
// baseline the background auto-pull check compares against to tell "another
// device changed this" apart from "we're already looking at the latest".
const LAST_SYNCED_MODIFIED_KEY = "vaultLastSyncedModifiedTime";

function getLastSyncedModifiedTime() {
  try {
    return localStorage.getItem(LAST_SYNCED_MODIFIED_KEY);
  } catch {
    return null;
  }
}

function setLastSyncedModifiedTime(iso) {
  try {
    if (iso) {
      localStorage.setItem(LAST_SYNCED_MODIFIED_KEY, iso);
    } else {
      localStorage.removeItem(LAST_SYNCED_MODIFIED_KEY);
    }
  } catch (err) {
    // swallow-reason: this only primes the auto-pull comparison baseline — a
    // failure here just means the next check may re-fetch a backup it
    // already has, which is harmless.
    console.warn("Couldn't record the last-synced Drive timestamp", err);
  }
}

async function driveGetFileMeta(token) {
  const q = encodeURIComponent(`name='${DRIVE_FILE_NAME}' and trashed=false`);
  const res = await driveApiFetch(
    `https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&q=${q}&fields=files(id,modifiedTime)`,
    {},
    token
  );
  const data = await res.json();
  return data.files && data.files[0] ? data.files[0] : null;
}

async function driveFindFileIdFresh(token) {
  const meta = await driveGetFileMeta(token);
  const id = meta ? meta.id : null;
  setCachedDriveFileId(id);
  return id;
}

async function driveFindFileId(token) {
  const cached = getCachedDriveFileId();
  if (cached) return cached;
  return driveFindFileIdFresh(token);
}

// Asks Drive to hand back the saved modifiedTime on every write, so the
// baseline the auto-pull check compares against stays accurate without a
// separate metadata round trip after every push.
async function drivePatchFile(fileId, body, token) {
  const res = await driveApiFetch(
    `https://www.googleapis.com/upload/drive/v3/files/${fileId}?uploadType=media&fields=id,modifiedTime`,
    { method: "PATCH", headers: { "Content-Type": "application/json" }, body },
    token
  );
  const updated = await res.json();
  if (updated && updated.modifiedTime) setLastSyncedModifiedTime(updated.modifiedTime);
}

async function driveUpload(token, backupObj) {
  if (DEV_MODE) return; // no real token to call the Drive API with
  let existingId = await driveFindFileId(token);
  const body = JSON.stringify(backupObj);
  if (existingId) {
    try {
      await drivePatchFile(existingId, body, token);
      return;
    } catch (err) {
      if (err.status !== 404) throw err;
      setCachedDriveFileId(null);
      existingId = await driveFindFileIdFresh(token);
      if (existingId) {
        await drivePatchFile(existingId, body, token);
        return;
      }
      // Fall through — the file is genuinely gone, so create a new one below.
    }
  }
  const boundary = "cardvaultboundary";
  const metadata = { name: DRIVE_FILE_NAME, parents: ["appDataFolder"] };
  const multipartBody =
    `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n` +
    `--${boundary}\r\nContent-Type: application/json\r\n\r\n${body}\r\n--${boundary}--`;
  const createRes = await driveApiFetch(
    "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,modifiedTime",
    { method: "POST", headers: { "Content-Type": `multipart/related; boundary=${boundary}` }, body: multipartBody },
    token
  );
  const created = await createRes.json();
  if (created && created.id) setCachedDriveFileId(created.id);
  if (created && created.modifiedTime) setLastSyncedModifiedTime(created.modifiedTime);
}

async function driveDownload(token) {
  if (DEV_MODE) return null; // no real token to call the Drive API with
  let fileId = await driveFindFileId(token);
  if (!fileId) return null;
  try {
    const res = await driveApiFetch(`https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`, {}, token);
    return res.json();
  } catch (err) {
    if (err.status !== 404) throw err;
    setCachedDriveFileId(null);
    fileId = await driveFindFileIdFresh(token);
    if (!fileId) return null;
    const res = await driveApiFetch(`https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`, {}, token);
    return res.json();
  }
}

function renderGoogleProfileUi() {
  if (!googleProfile) return;
  $("#driveProfile").classList.remove("hidden");
  const name = googleProfile.given_name || googleProfile.name || googleProfile.email || "Signed in";
  $("#driveName").textContent = name;
  $("#driveName").title = googleProfile.email || "";
  if (googleProfile.picture) {
    $("#driveAvatar").src = googleProfile.picture;
    $("#driveAvatar").classList.remove("hidden");
  } else {
    $("#driveAvatar").classList.add("hidden");
  }
}

// Disables the clicked button and swaps in a progress label for the
// duration of fn(), so a slow network call can't be fired twice by someone
// clicking again because nothing seemed to happen the first time.
async function withButtonBusy(btn, busyLabel, fn) {
  if (btn.disabled) return; // already running — ignore the repeat click
  // innerHTML (not textContent) so a button with an icon/SVG child — like the
  // Google logo — gets it back afterwards instead of losing it to the
  // busy-label text node that replaced it.
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.textContent = busyLabel;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.innerHTML = original;
  }
}

// The mandatory sign-in gate on the lock screen.
$("#googleSignInBtn").addEventListener("click", (e) =>
  withButtonBusy(e.currentTarget, "Signing in…", async () => {
    const errEl = $("#googleGateError");
    errEl.classList.add("hidden");
    try {
      await ensureGoogleSignedIn();
      await afterGoogleSignIn();
    } catch (err) {
      console.error("Google sign-in failed", err);
      errEl.textContent = err.message || "Couldn't sign in with Google.";
      errEl.classList.remove("hidden");
    }
  })
);

// Full sign-out: revokes the Drive token, drops the profile, re-locks the
// vault, and sends the user back to the sign-in gate (unlike the plain
// "Lock" button, which keeps the Google session and only re-locks).
$("#signOutBtn").addEventListener("click", () => {
  // Revoking the token with Google is best-effort cleanup, not a condition for
  // signing out locally — do every visible/state change first so a problem
  // reaching Google (network, an already-expired token, etc.) can never make
  // the button look like it did nothing.
  const tokenToRevoke = driveAccessToken;
  stopIdleTimer();
  stopAutoPull();
  driveAccessToken = null;
  googleProfile = null;
  driveNeedsReconnect = false;
  setCachedDriveFileId(null); // a different Google account may sign in next
  cryptoKey = null;
  cards = [];
  documents = [];
  folders = [];
  credentials = [];
  currentDocFolder = null;
  appEl.classList.add("hidden");
  showGoogleGate();
  toast("Signed out of Google");

  try {
    if (tokenToRevoke && window.google && window.google.accounts && window.google.accounts.oauth2) {
      google.accounts.oauth2.revoke(tokenToRevoke, () => {});
    }
  } catch (err) {
    // swallow-reason: sign-out already completed locally above; Google's own
    // token revocation is a courtesy cleanup step with nothing for the user
    // to act on if it fails (the token is already discarded from this app).
    console.warn("Couldn't revoke the Google token (already signed out locally)", err);
  }
});

// Best-effort: records Drive's current modifiedTime as the sync baseline so
// the background auto-pull check doesn't immediately re-detect (and
// re-download) a snapshot we just finished applying.
async function refreshSyncBaseline(token) {
  try {
    const meta = await driveGetFileMeta(token);
    if (meta && meta.modifiedTime) setLastSyncedModifiedTime(meta.modifiedTime);
  } catch (err) {
    console.warn("Couldn't refresh the Drive sync baseline", err);
  }
}

async function pullFromDrive(triggerBtn) {
  if (!confirm("This will REPLACE everything currently in this vault with what's stored in Google Drive. Continue?")) {
    return;
  }
  if (driveSyncBusy) return; // a push or background pull is already in flight
  driveSyncBusy = true;
  await withButtonBusy(triggerBtn, "Pulling…", async () => {
    try {
      const token = await ensureGoogleSignedIn();
      const backup = await driveDownload(token);
      if (!backup) {
        toast("No backup found in Google Drive yet.");
        return;
      }
      pendingInitialPush = false; // this data came from Drive — no need to echo it straight back
      driveNeedsRemoteRefresh = false;
      await restoreFromBackupObject(backup);
      await refreshSyncBaseline(token);
    } catch (err) {
      console.error("Drive restore failed", err);
      toast(err.message || "Restore from Google Drive failed.");
    } finally {
      driveSyncBusy = false;
    }
  });
}

$("#drivePullBtn").addEventListener("click", (e) => pullFromDrive(e.currentTarget));

/* ---------------------- Background auto-sync to Drive (push) ---------------------- */

const SYNC_DEBOUNCE_MS = 1500;
let syncDebounceTimer = null;
let driveNeedsReconnect = false;
let driveNeedsRemoteRefresh = false; // a newer version exists in Drive but couldn't be applied silently (see below)

// Mutual exclusion between push and pull so they can never race each other:
// a push in flight means the auto-pull check skips this round rather than
// downloading a snapshot that's about to be overwritten anyway; conversely
// a pull marks itself busy so a local edit mid-pull doesn't push half-applied
// data straight back to Drive.
let driveSyncBusy = false;
let localEditsPendingPush = false; // true from the moment an edit is queued until syncToDriveNow actually starts

function setSyncStatus(text) {
  const el = $("#syncStatus");
  if (el) el.textContent = text;
}

async function syncToDriveNow() {
  if (driveSyncBusy) return; // a pull is applying right now — let it finish first
  driveSyncBusy = true;
  localEditsPendingPush = false; // we're about to push whatever's current as of now
  try {
    setSyncStatus("Saving to Drive…");
    const token = await ensureGoogleSignedIn();
    const backup = await buildBackupObject();
    await driveUpload(token, backup);
    driveNeedsReconnect = false;
    setSyncStatus("Synced");
  } catch (err) {
    console.error("Background Drive sync failed", err);
    driveNeedsReconnect = true;
    setSyncStatus("Sync paused — click to reconnect");
  } finally {
    driveSyncBusy = false;
  }
}

// Debounced so a burst of edits (e.g. typing in a field that autosaves, or
// deleting several documents in a row) doesn't fire a Drive upload per
// keystroke — only once things settle for a moment.
function queueDriveSync() {
  localEditsPendingPush = true;
  clearTimeout(syncDebounceTimer);
  syncDebounceTimer = setTimeout(syncToDriveNow, SYNC_DEBOUNCE_MS);
}

// A background sync can fail silently (e.g. the Drive token expired while
// the tab was idle) because re-requesting one needs a user gesture — this
// gives that gesture a place to land instead of leaving sync stuck.
$("#syncStatus").addEventListener("click", () => {
  if (driveNeedsRemoteRefresh) {
    driveNeedsRemoteRefresh = false;
    pullFromDrive($("#syncStatus"));
  } else if (driveNeedsReconnect) {
    syncToDriveNow();
  }
});

/* ---------------------- Background auto-sync from Drive (pull) ---------------------- */

const AUTO_PULL_INTERVAL_MS = 2 * 60 * 1000; // check every 2 minutes while unlocked
let autoPullTimer = null;

// Runs periodically (and right after unlocking, and whenever the tab becomes
// visible again) while the vault is open: compares Drive's last-modified
// time against the last one we synced to/from, and pulls in anything newer —
// i.e. edited from another device/browser. Entirely async/non-blocking; it
// never interrupts whatever the user is doing.
//
// If the snapshot was encrypted under a different passphrase (changed on
// another device), it can't be decrypted with the key already unlocked here,
// so it can't be applied silently — that case surfaces as a click-to-refresh
// prompt instead of forcing a surprise re-lock mid-task.
async function checkForRemoteChangesAndPull() {
  if (driveSyncBusy || localEditsPendingPush || driveNeedsRemoteRefresh) return;
  if (appEl.classList.contains("hidden")) return; // locked/signed out — nothing to update in place
  try {
    const token = await ensureGoogleSignedIn();
    const meta = await driveGetFileMeta(token);
    if (!meta || !meta.modifiedTime) return; // nothing in Drive yet

    const lastKnown = getLastSyncedModifiedTime();
    if (lastKnown && meta.modifiedTime <= lastKnown) return; // nothing new

    driveSyncBusy = true;
    const backup = await driveDownload(token);
    if (backup) {
      const applied = await applyRemoteSnapshotSilently(backup);
      if (applied) {
        setLastSyncedModifiedTime(meta.modifiedTime);
        toast("Vault updated from another device");
      } else {
        driveNeedsRemoteRefresh = true;
        setSyncStatus("Update available — click to refresh");
      }
    }
  } catch (err) {
    // swallow-reason: a background convenience check that simply retries
    // next interval — surfacing an error here would be noise for something
    // the user didn't initiate, and nothing is lost by waiting for the next
    // cycle (a real auth problem will also surface via the push-side status).
    console.warn("Background auto-pull check failed", err);
  } finally {
    driveSyncBusy = false;
  }
}

function startAutoPull() {
  clearInterval(autoPullTimer);
  autoPullTimer = setInterval(checkForRemoteChangesAndPull, AUTO_PULL_INTERVAL_MS);
  // Also check right away — catches a vault that went stale while this
  // device/browser was locked, signed out, or simply closed.
  checkForRemoteChangesAndPull();
}

function stopAutoPull() {
  clearInterval(autoPullTimer);
  autoPullTimer = null;
}

// The interval alone can miss a long stretch where the tab just sat in the
// background; checking again the moment it's looked at closes that gap
// without needing a tighter (and more wasteful) polling interval.
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") {
    checkForRemoteChangesAndPull();
  }
});

/* ---------------------- Toast ---------------------- */

let toastTimer = null;
function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2200);
}

/* ---------------------- Esc to close modals ---------------------- */

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    // recoveryCodeModal is deliberately not Esc-dismissible — the user must
    // tick "I've saved it" so a freshly-generated code is never lost to a
    // stray keypress.
    document
      .querySelectorAll(".modal-backdrop:not(.hidden):not(#recoveryCodeModal)")
      .forEach((m) => m.classList.add("hidden"));
    $("#lightbox").classList.add("hidden");
  }
});
