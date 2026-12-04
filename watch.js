const CONFIG = {
  dataUrl: './videos.json',
  storageKey: 'family_book_auth',
  ttlMs: 8 * 60 * 60 * 1000 // 8 hours in milliseconds
};

// Base64 helpers
const b64ToBytes = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

// Derive a 256-bit AES-GCM key from the password + salt
async function deriveKey(password, saltBytes) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 100000,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

// Decrypt the video payload; throws an error if the password is wrong
async function decryptUrl(encryptedObj, password) {
  const salt = b64ToBytes(encryptedObj.salt);
  const iv = b64ToBytes(encryptedObj.iv);
  const ciphertext = b64ToBytes(encryptedObj.ciphertext);

  const key = await deriveKey(password, salt);
  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decryptedBuffer);
}

// Manage localStorage with TTL
function getSavedPassword() {
  try {
    const raw = localStorage.getItem(CONFIG.storageKey);
    if (!raw) return null;

    const { password, expiresAt } = JSON.parse(raw);
    if (Date.now() > expiresAt) {
      localStorage.removeItem(CONFIG.storageKey); // Expired
      return null;
    }
    return password;
  } catch {
    localStorage.removeItem(CONFIG.storageKey); // Corrupted JSON
    return null;
  }
}

function savePassword(password) {
  const payload = {
    password,
    expiresAt: Date.now() + CONFIG.ttlMs
  };
  localStorage.setItem(CONFIG.storageKey, JSON.stringify(payload));
}

// Main router logic
async function init() {
  const params = new URLSearchParams(window.location.search);
  const videoId = params.get('id');
  const form = document.getElementById('auth-form');
  const statusEl = document.getElementById('status');

  if (!videoId) {
    statusEl.textContent = 'No video ID provided.';
    return;
  }

  // 1. Fetch public encrypted JSON
  const response = await fetch(CONFIG.dataUrl);
  const videos = await response.json();
  const target = videos[videoId];

  if (!target) {
    statusEl.textContent = 'Video not found.';
    return;
  }

  // 2. Attempt automatic decryption if a valid TTL session exists
  const cachedPassword = getSavedPassword();
  if (cachedPassword) {
    try {
      const url = await decryptUrl(target, cachedPassword);
      window.location.replace(url);
      return;
    } catch {
      // Cached password failed (e.g., password was changed)
      localStorage.removeItem(CONFIG.storageKey);
    }
  }

  // 3. Otherwise, reveal the password form
  statusEl.textContent = '';
  form.hidden = false;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const inputPassword = document.getElementById('password-input').value;

    try {
      const url = await decryptUrl(target, inputPassword);
      savePassword(inputPassword);
      window.location.replace(url);
    } catch {
      statusEl.textContent = 'Incorrect password. Please try again.';
    }
  });
}

init();
