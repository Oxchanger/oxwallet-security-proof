/**
 * Encrypted Local Vault + Hardware-Backed Native Android Vault Bridge + IndexedDB Mirror.
 * - On HTTPS / localhost: WebCrypto PBKDF2-SHA256 (120k iters) + AES-GCM 256-bit.
 * - On plain HTTP staging preview: pure-JS PBKDF2-SHA256 + SHA-256 CTR + HMAC-SHA256 MAC.
 * - Inside OxWallet Native Android App (app.oxwallet):
 *     Mirrors the encrypted vault and user preferences into AndroidKeyStore-backed
 *     EncryptedSharedPreferences + private file vault (/data/data/app.oxwallet/),
 *     100% isolated from Chrome browser storage so clearing Chrome data NEVER wipes the wallet!
 */

import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';

const VAULT_KEY = 'oxwallet_tma_vault_v2';
const PREFS_KEY = 'oxwallet_tma_prefs_v3';
const IDB_NAME = 'oxwallet_secure_vault_idb';
const IDB_STORE = 'kv';

export interface OxNativeVaultBridge {
  isAvailable?: () => boolean;
  getChannel?: () => string;
  getAppVersion?: () => string;
  getVault?: () => string;
  setVault?: (json: string) => boolean;
  clearVault?: () => void;
  getPrefs?: () => string;
  setPrefs?: (json: string) => boolean;
  isBiometricAvailable?: () => boolean;
  hasBiometricPin?: () => boolean;
  saveBiometricPin?: (pin: string) => boolean;
  clearBiometricPin?: () => void;
  requestBiometricUnlock?: () => void;
  shareText?: (title: string, text: string) => boolean;
  haptic?: (kind: string) => void;
}

declare global {
  interface Window {
    OxNativeVault?: OxNativeVaultBridge;
    __oxBiometricResult?: (ok: boolean, pinOrError: string) => void;
  }
}

export interface EncryptedVault {
  v: number;
  alg?: 'aes-gcm' | 'noble-ctr-hmac';
  salt: string;
  iv: string;
  ct: string;
  mac?: string;
  btcMode: 'standard' | 'oxwallet';
  createdAt: number;
}

export interface CustomChainPref {
  key: string;
  chainId: number;
  name: string;
  symbol: string;
  rpc: string;
  explorer: string;
  color: string;
}

export function getNativeBridge(): OxNativeVaultBridge | null {
  try {
    if (typeof window !== 'undefined' && window.OxNativeVault) {
      return window.OxNativeVault;
    }
  } catch {
    // ignore
  }
  return null;
}

export function isNativeAndroidApp(): boolean {
  const b = getNativeBridge();
  try {
    if (b && (!b.isAvailable || b.isAvailable())) return true;
  } catch {
    // ignore
  }
  return false;
}

export function detectAppChannel(): string {
  try {
    const b = getNativeBridge();
    if (b && typeof b.getChannel === 'function') {
      const ch = (b.getChannel() || '').trim().toLowerCase();
      if (ch) return ch;
    }
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      const q = (params.get('channel') || params.get('store') || '').trim().toLowerCase();
      if (q) return q;
      const ua = (navigator.userAgent || '').toLowerCase();
      if (ua.includes('oxwalletandroid/googleplay')) return 'googleplay';
      if (ua.includes('oxwalletandroid/cafebazaar')) return 'cafebazaar';
      if ((window as any)?.Telegram?.WebApp?.initData) return 'telegram';
    }
  } catch {
    // ignore
  }
  return 'web';
}

// IndexedDB Secondary Mirror (extra resilience even on browser/PWA)
function openIdb(): Promise<IDBDatabase | null> {
  return new Promise((resolve) => {
    try {
      if (typeof indexedDB === 'undefined') return resolve(null);
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function idbSet(key: string, value: string): Promise<void> {
  const db = await openIdb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

async function idbGet(key: string): Promise<string | null> {
  const db = await openIdb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(key);
      req.onsuccess = () => resolve(typeof req.result === 'string' ? req.result : null);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function idbDelete(key: string): Promise<void> {
  const db = await openIdb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

function readRawVaultSync(): string | null {
  try {
    const local = localStorage.getItem(VAULT_KEY);
    if (local) {
      // Ensure native hardware vault is also mirrored if running in Android shell
      const b = getNativeBridge();
      if (b && typeof b.getVault === 'function' && typeof b.setVault === 'function') {
        try {
          if (!b.getVault()) b.setVault(local);
        } catch {
          // ignore
        }
      }
      return local;
    }
  } catch {
    // ignore
  }
  // Fallback to Native AndroidKeyStore Hardware Vault (survives Chrome & WebView cache wipes!)
  try {
    const b = getNativeBridge();
    if (b && typeof b.getVault === 'function') {
      const nativeRaw = b.getVault();
      if (nativeRaw && nativeRaw.trim().startsWith('{')) {
        try {
          localStorage.setItem(VAULT_KEY, nativeRaw);
        } catch {
          // ignore
        }
        return nativeRaw;
      }
    }
  } catch {
    // ignore
  }
  return null;
}

/**
 * Hydrates localStorage from Native AndroidKeyStore Vault or IndexedDB backup on app boot.
 * Returns true if a saved encrypted vault is present after hydration.
 */
export async function hydrateVaultFromPersistentBackups(): Promise<boolean> {
  // 1. Sync prefs from Native Vault if localStorage prefs missing
  try {
    const b = getNativeBridge();
    if (b && typeof b.getPrefs === 'function') {
      const localPrefs = localStorage.getItem(PREFS_KEY);
      const nativePrefs = b.getPrefs();
      if (!localPrefs && nativePrefs && nativePrefs.trim().startsWith('{')) {
        localStorage.setItem(PREFS_KEY, nativePrefs);
      } else if (localPrefs && !nativePrefs && typeof b.setPrefs === 'function') {
        b.setPrefs(localPrefs);
      }
    }
  } catch {
    // ignore
  }

  // 2. Sync vault from Native Vault (synchronous)
  const syncRaw = readRawVaultSync();
  if (syncRaw) {
    idbSet(VAULT_KEY, syncRaw).catch(() => undefined);
    return true;
  }

  // 3. Fallback to IndexedDB mirror (web / PWA)
  const idbRaw = await idbGet(VAULT_KEY);
  if (idbRaw && idbRaw.trim().startsWith('{')) {
    try {
      localStorage.setItem(VAULT_KEY, idbRaw);
    } catch {
      // ignore
    }
    try {
      getNativeBridge()?.setVault?.(idbRaw);
    } catch {
      // ignore
    }
    return true;
  }
  return false;
}

function toB64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromB64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function randomBytes(n: number): Uint8Array {
  const arr = new Uint8Array(n);
  crypto.getRandomValues(arr);
  return arr;
}

function hasSubtle(): boolean {
  return typeof crypto !== 'undefined' && !!crypto.subtle;
}

async function deriveAesKey(pin: string, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations: 120000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function nobleKeystreamXor(key: Uint8Array, iv: Uint8Array, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  let offset = 0;
  let counter = 0;
  while (offset < data.length) {
    const ctr = new Uint8Array(iv.length + 4);
    ctr.set(iv, 0);
    ctr[iv.length] = (counter >>> 24) & 0xff;
    ctr[iv.length + 1] = (counter >>> 16) & 0xff;
    ctr[iv.length + 2] = (counter >>> 8) & 0xff;
    ctr[iv.length + 3] = counter & 0xff;
    const block = hmac(sha256, key, ctr);
    const len = Math.min(block.length, data.length - offset);
    for (let i = 0; i < len; i++) out[offset + i] = data[offset + i] ^ block[i];
    offset += len;
    counter++;
  }
  return out;
}

export function hasSavedVault(): boolean {
  return !!readRawVaultSync();
}

export function getSavedVaultMeta(): EncryptedVault | null {
  try {
    const raw = readRawVaultSync();
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function requestPersistentVaultStorage(): void {
  try {
    if (typeof navigator !== 'undefined' && navigator.storage && typeof navigator.storage.persist === 'function') {
      navigator.storage.persist().catch(() => undefined);
    }
  } catch {
    // ignore
  }
}

function persistVaultRaw(serialized: string): void {
  try {
    localStorage.setItem(VAULT_KEY, serialized);
  } catch {
    // ignore
  }
  try {
    getNativeBridge()?.setVault?.(serialized);
  } catch {
    // ignore
  }
  idbSet(VAULT_KEY, serialized).catch(() => undefined);
  requestPersistentVaultStorage();
}

export async function saveEncryptedVault(
  mnemonic: string,
  pin: string,
  btcMode: 'standard' | 'oxwallet' = 'standard'
): Promise<void> {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const pt = new TextEncoder().encode(mnemonic);

  if (hasSubtle()) {
    const key = await deriveAesKey(pin, salt);
    const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, pt);
    const payload: EncryptedVault = {
      v: 2, alg: 'aes-gcm', salt: toB64(salt), iv: toB64(iv), ct: toB64(new Uint8Array(ctBuf)),
      btcMode, createdAt: Date.now(),
    };
    persistVaultRaw(JSON.stringify(payload));
    return;
  }

  const master = pbkdf2(sha256, new TextEncoder().encode(pin), salt, { c: 30000, dkLen: 64 });
  const encKey = master.slice(0, 32);
  const macKey = master.slice(32, 64);
  const ct = nobleKeystreamXor(encKey, iv, pt);
  const macInput = new Uint8Array(iv.length + ct.length);
  macInput.set(iv, 0);
  macInput.set(ct, iv.length);
  const mac = hmac(sha256, macKey, macInput);

  const payload: EncryptedVault = {
    v: 2, alg: 'noble-ctr-hmac', salt: toB64(salt), iv: toB64(iv), ct: toB64(ct), mac: toB64(mac),
    btcMode, createdAt: Date.now(),
  };
  persistVaultRaw(JSON.stringify(payload));
}

export async function unlockEncryptedVault(pin: string): Promise<{ mnemonic: string; btcMode: 'standard' | 'oxwallet' }> {
  const meta = getSavedVaultMeta();
  if (!meta) throw new Error('No wallet found');
  const salt = fromB64(meta.salt);
  const iv = fromB64(meta.iv);
  const ct = fromB64(meta.ct);

  if (meta.alg === 'noble-ctr-hmac') {
    const master = pbkdf2(sha256, new TextEncoder().encode(pin), salt, { c: 30000, dkLen: 64 });
    const encKey = master.slice(0, 32);
    const macKey = master.slice(32, 64);
    const macInput = new Uint8Array(iv.length + ct.length);
    macInput.set(iv, 0);
    macInput.set(ct, iv.length);
    const expected = toB64(hmac(sha256, macKey, macInput));
    if (expected !== meta.mac) throw new Error('Incorrect PIN');
    const pt = nobleKeystreamXor(encKey, iv, ct);
    return { mnemonic: new TextDecoder().decode(pt), btcMode: meta.btcMode || 'standard' };
  }

  if (!hasSubtle()) throw new Error('Open over HTTPS to unlock AES-GCM vault');
  const key = await deriveAesKey(pin, salt);
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, ct as BufferSource);
    return { mnemonic: new TextDecoder().decode(pt), btcMode: meta.btcMode || 'standard' };
  } catch {
    throw new Error('Incorrect PIN');
  }
}

export function clearVault(): void {
  try {
    localStorage.removeItem(VAULT_KEY);
  } catch {
    // ignore
  }
  try {
    const b = getNativeBridge();
    b?.clearVault?.();
    b?.clearBiometricPin?.();
  } catch {
    // ignore
  }
  idbDelete(VAULT_KEY).catch(() => undefined);
}

// Native Android BiometricPrompt Bridge Helpers
export function isNativeBiometricAvailable(): boolean {
  try {
    return !!getNativeBridge()?.isBiometricAvailable?.();
  } catch {
    return false;
  }
}

export function hasNativeBiometricPin(): boolean {
  try {
    return !!getNativeBridge()?.hasBiometricPin?.();
  } catch {
    return false;
  }
}

export function saveNativeBiometricPin(pin: string): boolean {
  try {
    return !!getNativeBridge()?.saveBiometricPin?.(pin);
  } catch {
    return false;
  }
}

export function clearNativeBiometricPin(): void {
  try {
    getNativeBridge()?.clearBiometricPin?.();
  } catch {
    // ignore
  }
}

export function promptNativeBiometricPin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const b = getNativeBridge();
    if (!b || typeof b.requestBiometricUnlock !== 'function') {
      return reject(new Error('Biometric unlock unavailable'));
    }
    const timer = setTimeout(() => {
      delete window.__oxBiometricResult;
      reject(new Error('Biometric prompt timed out'));
    }, 60000);
    window.__oxBiometricResult = (ok: boolean, pinOrErr: string) => {
      clearTimeout(timer);
      delete window.__oxBiometricResult;
      if (ok && pinOrErr) resolve(pinOrErr);
      else reject(new Error(pinOrErr || 'Biometric authentication cancelled'));
    };
    try {
      b.requestBiometricUnlock();
    } catch (e: any) {
      clearTimeout(timer);
      delete window.__oxBiometricResult;
      reject(new Error(e?.message || 'Biometric authentication failed'));
    }
  });
}

function loadPrefs(): any {
  try {
    const local = localStorage.getItem(PREFS_KEY);
    if (local) return JSON.parse(local);
    const nativePrefs = getNativeBridge()?.getPrefs?.();
    if (nativePrefs && nativePrefs.trim().startsWith('{')) {
      localStorage.setItem(PREFS_KEY, nativePrefs);
      return JSON.parse(nativePrefs);
    }
    return {};
  } catch {
    return {};
  }
}

function savePrefs(p: any) {
  const serialized = JSON.stringify(p);
  try {
    localStorage.setItem(PREFS_KEY, serialized);
  } catch {
    // ignore
  }
  try {
    getNativeBridge()?.setPrefs?.(serialized);
  } catch {
    // ignore
  }
}

export function getCustomTokens(): Record<string, string[]> {
  return loadPrefs().customTokens || {};
}

export function addCustomToken(chainKey: string, contractAddress: string): void {
  const prefs = loadPrefs();
  prefs.customTokens = prefs.customTokens || {};
  const list: string[] = prefs.customTokens[chainKey] || [];
  if (!list.some((x) => x.toLowerCase() === contractAddress.toLowerCase())) {
    list.push(contractAddress);
  }
  prefs.customTokens[chainKey] = list;
  savePrefs(prefs);
}

export function getSavedEnabledChains(): string[] | null {
  const p = loadPrefs();
  return Array.isArray(p.enabledChains) ? p.enabledChains : null;
}

export function saveEnabledChains(keys: string[]): void {
  const p = loadPrefs();
  p.enabledChains = keys;
  savePrefs(p);
}

export function getSavedCustomChains(): CustomChainPref[] {
  const p = loadPrefs();
  return Array.isArray(p.customChains) ? p.customChains : [];
}

export function saveCustomChain(chain: CustomChainPref): void {
  const p = loadPrefs();
  const list: CustomChainPref[] = Array.isArray(p.customChains) ? p.customChains : [];
  const idx = list.findIndex((c) => c.chainId === chain.chainId);
  if (idx >= 0) list[idx] = chain;
  else list.push(chain);
  p.customChains = list;
  savePrefs(p);
}
