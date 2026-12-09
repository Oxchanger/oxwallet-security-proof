/**
 * Universal Non-Custodial SMS / Share Link Escrow Engine for OxWallet.
 *
 * Works across ALL 28+ built-in networks (EVM, BTC, LTC, TON, SOL, TRX, DOGE, XMR, ZEC, DASH, FIRO, SCRT, PIVX)
 * AND ALL 1,623+ Chainlist custom EVM networks — with ZERO paid SMS APIs!
 *
 * Security Architecture:
 *  - Each transfer generates a fresh 128-bit BIP39 ephemeral escrow HD vault client-side.
 *  - Funds are sent directly on-chain to the ephemeral vault's address for that network.
 *  - The 16-byte entropy secret (optionally encrypted with a sender-chosen PIN via PBKDF2-SHA256 + CTR + HMAC)
 *    lives ONLY in the URL #fragment (#claim=<code>.<secret>), which browsers NEVER transmit to any server.
 *  - Sharing uses the sender's own phone native SMS app (sms: URI), native OS Share Sheet, Telegram, or WhatsApp.
 */

import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';
import { ethers } from 'ethers';
import {
  generateNewMnemonic,
  deriveAllChains,
  mnemonicToEntropyBytes,
  entropyBytesToMnemonic,
  addressForChainKind,
  supportsInstantLocalSigning,
  signEvmTransfer,
  signEvmSweep,
  signUtxoTransfer,
  signUtxoSweepAll,
  signTonTransfer,
  signTonSweepAll,
  signSolanaTransfer,
  signSolanaSweepAll,
  type DerivedWallet,
} from './crypto';
import { walletApi } from './api';

const SENT_LINKS_KEY = 'oxwallet_sms_sent_links_v1';

export interface LocalSentTransfer {
  code: string;
  secretPayload: string;
  claimUrl: string;
  chain: string;
  chainName: string;
  chainKind: string;
  symbol: string;
  decimals: number;
  tokenContract: string | null;
  isNative: boolean;
  amount: string;
  usdValue: number;
  escrowAddress: string;
  senderAddress: string;
  recipientPhone: string;
  note: string;
  hasPin: boolean;
  gasSponsored: boolean;
  status: string;
  fundTxHash: string;
  claimTxHash?: string;
  refundTxHash?: string;
  createdAt: number;
  remoteOnly?: boolean;
}

export interface ParsedClaimLink {
  code: string;
  secretPayload: string;
  isPinProtected: boolean;
}

// ==================== COMPACT URL-SAFE ENCODING & PIN ENCRYPTION ====================

function toB64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64Url(str: string): Uint8Array {
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function randBytes(n: number): Uint8Array {
  const arr = new Uint8Array(n);
  crypto.getRandomValues(arr);
  return arr;
}

function ctrXor(key: Uint8Array, iv: Uint8Array, data: Uint8Array): Uint8Array {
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

/** Encode 12-word ephemeral mnemonic into a tiny URL-safe fragment secret (24 chars plain, ~66 chars with PIN). */
export function encodeEscrowSecret(mnemonic: string, pin?: string): string {
  const entropy = mnemonicToEntropyBytes(mnemonic); // 16 bytes for 12-word BIP39
  const cleanPin = (pin || '').trim();
  if (!cleanPin) {
    return `r.${toB64Url(entropy)}`;
  }
  const salt = randBytes(8);
  const iv = randBytes(8);
  const derived = pbkdf2(sha256, new TextEncoder().encode(cleanPin), salt, { c: 25000, dkLen: 32 });
  const encKey = derived.slice(0, 16);
  const macKey = derived.slice(16, 32);
  const ct = ctrXor(encKey, iv, entropy);
  const macInput = new Uint8Array(salt.length + iv.length + ct.length);
  macInput.set(salt, 0);
  macInput.set(iv, 8);
  macInput.set(ct, 16);
  const mac = hmac(sha256, macKey, macInput).slice(0, 16);

  const blob = new Uint8Array(8 + 8 + ct.length + 16);
  blob.set(salt, 0);
  blob.set(iv, 8);
  blob.set(ct, 16);
  blob.set(mac, 16 + ct.length);
  return `p.${toB64Url(blob)}`;
}

/** Decode compact URL fragment secret back to 12-word ephemeral mnemonic (verifies PIN & MAC if protected). */
export function decodeEscrowSecret(secretPayload: string, pin?: string): string {
  const s = (secretPayload || '').trim();
  if (s.startsWith('r.')) {
    const entropy = fromB64Url(s.slice(2));
    if (entropy.length !== 16 && entropy.length !== 32) {
      throw new Error('Corrupted transfer link secret');
    }
    return entropyBytesToMnemonic(entropy);
  }
  if (s.startsWith('p.')) {
    const cleanPin = (pin || '').trim();
    if (!cleanPin) throw new Error('PIN required to unlock this transfer');
    const blob = fromB64Url(s.slice(2));
    if (blob.length < 48) throw new Error('Corrupted encrypted transfer link');
    const salt = blob.slice(0, 8);
    const iv = blob.slice(8, 16);
    const mac = blob.slice(blob.length - 16);
    const ct = blob.slice(16, blob.length - 16);

    const derived = pbkdf2(sha256, new TextEncoder().encode(cleanPin), salt, { c: 25000, dkLen: 32 });
    const encKey = derived.slice(0, 16);
    const macKey = derived.slice(16, 32);
    const macInput = blob.slice(0, blob.length - 16);
    const expectedMac = hmac(sha256, macKey, macInput).slice(0, 16);

    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= mac[i] ^ expectedMac[i];
    if (diff !== 0) throw new Error('Incorrect PIN — please check with the sender');

    const entropy = ctrXor(encKey, iv, ct);
    return entropyBytesToMnemonic(entropy);
  }
  throw new Error('Invalid OxWallet claim link format');
}

export function isSecretPinProtected(secretPayload: string): boolean {
  return (secretPayload || '').trim().startsWith('p.');
}

// ==================== URL BUILDING & DEEP LINK PARSING ====================

export function buildClaimUrl(code: string, secretPayload: string): string {
  const origin = window.location.origin;
  const isRootApp = window.location.hostname.includes('oxwallet.app');
  const basePath = isRootApp ? '/' : window.location.pathname.startsWith('/tma') ? '/tma/' : '/';
  return `${origin}${basePath}#claim=${encodeURIComponent(code)}.${encodeURIComponent(secretPayload)}`;
}

export function parseClaimFromString(input: string): ParsedClaimLink | null {
  try {
    let raw = (input || '').trim();
    if (!raw) return null;
    const m = raw.match(/claim=([^&#\s]+)/i);
    if (m && m[1]) {
      raw = decodeURIComponent(m[1]);
    }
    const dotIdx = raw.indexOf('.');
    if (dotIdx <= 0) return null;
    const code = raw.slice(0, dotIdx).trim().toUpperCase();
    const secretPayload = raw.slice(dotIdx + 1).trim();
    if (!code || !secretPayload) return null;
    return {
      code,
      secretPayload,
      isPinProtected: isSecretPinProtected(secretPayload),
    };
  } catch {
    return null;
  }
}

export function parseClaimFromLocation(): ParsedClaimLink | null {
  try {
    const hash = window.location.hash || '';
    const search = window.location.search || '';
    let raw = '';

    const hm = hash.match(/claim=([^&]+)/i);
    if (hm && hm[1]) {
      raw = decodeURIComponent(hm[1]);
    } else {
      const qs = new URLSearchParams(search);
      const qv = qs.get('claim');
      if (qv) raw = qv;
    }

    if (!raw) {
      const tgStart = (window as any)?.Telegram?.WebApp?.initDataUnsafe?.start_param || '';
      if (typeof tgStart === 'string' && tgStart.startsWith('claim_')) {
        raw = tgStart.slice(6);
      }
    }

    if (!raw) return null;
    const dotIdx = raw.indexOf('.');
    if (dotIdx <= 0) return null;
    const code = raw.slice(0, dotIdx).trim().toUpperCase();
    const secretPayload = raw.slice(dotIdx + 1).trim();
    if (!code || !secretPayload) return null;

    return {
      code,
      secretPayload,
      isPinProtected: isSecretPinProtected(secretPayload),
    };
  } catch {
    return null;
  }
}

export function clearClaimFromUrl(): void {
  try {
    if (window.location.hash && window.location.hash.includes('claim=')) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }
  } catch {
    // ignore
  }
}

// ==================== ZERO-API NATIVE SMS & SHARE HELPERS ====================

export function buildShareMessage(params: {
  amount: string;
  symbol: string;
  chainName: string;
  usdValue?: number;
  note?: string;
  hasPin?: boolean;
  claimUrl: string;
}): string {
  const usdPart = params.usdValue && params.usdValue > 0 ? ` (~$${params.usdValue.toFixed(2)})` : '';
  const lines = [
    `I sent you ${params.amount} ${params.symbol}${usdPart} on ${params.chainName} via OxWallet!`,
  ];
  if (params.note) lines.push(`Note: "${params.note}"`);
  if (params.hasPin) lines.push(`PIN-protected transfer — ask me for the PIN.`);
  lines.push(`Claim instantly into your wallet: ${params.claimUrl}`);
  return lines.join('\n');
}

/** Build platform-correct native sms: URI (iOS uses '&body=' even with empty phone, Android uses '?body=') */
export function buildNativeSmsUri(recipientPhone: string, message: string): string {
  const cleanPhone = (recipientPhone || '').replace(/[^\d+]/g, '');
  const encoded = encodeURIComponent(message);
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent || '' : '';
  const isIOS =
    /iPad|iPhone|iPod/i.test(ua) ||
    (typeof navigator !== 'undefined' && navigator.platform === 'MacIntel' && (navigator.maxTouchPoints || 0) > 1);
  if (isIOS) {
    // Modern iOS/Safari requires 'sms:&body=' (NOT 'sms:?&body=') when phone is blank, and 'sms:+123&body=' when set
    return cleanPhone ? `sms:${cleanPhone}&body=${encoded}` : `sms:&body=${encoded}`;
  }
  return cleanPhone ? `sms:${cleanPhone}?body=${encoded}` : `sms:?body=${encoded}`;
}

/**
 * Attempt to open the sender's native phone SMS composer (Zero API, $0 cost, iOS & Android compatible).
 * Returns true if the OS appeared to switch to the Messages app, or false if the WebView/browser
 * (e.g. Telegram iOS Mini App WKWebView or desktop) blocked/ignored the sms: URI so caller can run fallback.
 */
export function openNativeSms(recipientPhone: string, message: string): Promise<boolean> {
  const uri = buildNativeSmsUri(recipientPhone, message);
  return new Promise((resolve) => {
    let leftApp = false;
    const markLeft = () => {
      leftApp = true;
    };
    const onVis = () => {
      if (document.visibilityState === 'hidden') markLeft();
    };
    window.addEventListener('blur', markLeft);
    window.addEventListener('pagehide', markLeft);
    document.addEventListener('visibilitychange', onVis);

    try {
      const a = document.createElement('a');
      a.href = uri;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    } catch {
      try {
        window.location.href = uri;
      } catch {
        // handled by fallback below
      }
    }

    window.setTimeout(() => {
      window.removeEventListener('blur', markLeft);
      window.removeEventListener('pagehide', markLeft);
      document.removeEventListener('visibilitychange', onVis);
      resolve(leftApp);
    }, 650);
  });
}

/** Open the device's Native OS Share Sheet (SMS, iMessage, WhatsApp, Telegram, AirDrop, etc.) */
export async function openNativeShare(params: {
  title: string;
  text: string;
  url: string;
}): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && typeof navigator.share === 'function') {
      await navigator.share({
        title: params.title,
        text: params.text,
        url: params.url,
      });
      return true;
    }
  } catch (e: any) {
    if (e?.name === 'AbortError') return true;
  }
  return false;
}

/** Share via Telegram chat picker */
export function openTelegramShare(url: string, text: string): void {
  const tgUrl = `https://t.me/share/url?url=${encodeURIComponent(url)}&text=${encodeURIComponent(text)}`;
  const tg = (window as any)?.Telegram?.WebApp;
  if (tg && typeof tg.openTelegramLink === 'function') {
    tg.openTelegramLink(tgUrl);
  } else {
    window.open(tgUrl, '_blank', 'noopener');
  }
}

/** Share via WhatsApp (pre-filled phone if provided) */
export function openWhatsAppShare(recipientPhone: string, message: string): void {
  const digits = (recipientPhone || '').replace(/\D/g, '');
  const waUrl = digits
    ? `https://wa.me/${digits}?text=${encodeURIComponent(message)}`
    : `https://wa.me/?text=${encodeURIComponent(message)}`;
  window.open(waUrl, '_blank', 'noopener');
}

// ==================== LOCAL SENDER HISTORY STORAGE ====================

export function getSentTransfersLocal(): LocalSentTransfer[] {
  try {
    const raw = localStorage.getItem(SENT_LINKS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveSentTransferLocal(item: LocalSentTransfer): void {
  const list = getSentTransfersLocal().filter((x) => x.code !== item.code);
  list.unshift(item);
  localStorage.setItem(SENT_LINKS_KEY, JSON.stringify(list.slice(0, 100)));
}

export function updateSentTransferLocal(code: string, patch: Partial<LocalSentTransfer>): void {
  const list = getSentTransfersLocal();
  const idx = list.findIndex((x) => x.code === code);
  if (idx >= 0) {
    list[idx] = { ...list[idx], ...patch };
    localStorage.setItem(SENT_LINKS_KEY, JSON.stringify(list));
  }
}

/** Merge localStorage sent transfers (which hold the secretPayload) with server records for this wallet. */
export async function loadMergedSentTransfers(senderAddresses: string[]): Promise<LocalSentTransfer[]> {
  const local = getSentTransfersLocal();
  const cleanAddrs = (senderAddresses || []).filter(Boolean);
  let remoteRows: any[] = [];
  if (cleanAddrs.length) {
    try {
      const res = await walletApi.smsTransfersList(cleanAddrs);
      remoteRows = Array.isArray(res?.transfers) ? res.transfers : [];
    } catch {
      // offline fallback: return local list as-is
    }
  }

  const remoteMap: Record<string, any> = {};
  for (const r of remoteRows) {
    if (r?.code) remoteMap[r.code] = r;
  }

  const seen = new Set<string>();
  const merged: LocalSentTransfer[] = local.map((item) => {
    seen.add(item.code);
    const rem = remoteMap[item.code];
    if (!rem) return item;
    const next: LocalSentTransfer = {
      ...item,
      status: rem.status || item.status,
      claimTxHash: rem.claimTxHash || item.claimTxHash,
      refundTxHash: rem.refundTxHash || item.refundTxHash,
      remoteOnly: false,
    };
    updateSentTransferLocal(item.code, {
      status: next.status,
      claimTxHash: next.claimTxHash,
      refundTxHash: next.refundTxHash,
    });
    return next;
  });

  // Also include server-side transfers for this wallet that aren't in this browser's localStorage
  // so users never lose visibility into active escrows if they switch devices/browsers.
  for (const r of remoteRows) {
    if (!r?.code || seen.has(r.code)) continue;
    merged.push({
      code: r.code,
      secretPayload: '',
      claimUrl: '',
      chain: r.chain || '',
      chainName: r.chainName || r.chain || '',
      chainKind: r.chainKind || 'evm',
      symbol: r.symbol || '',
      decimals: Number(r.decimals || 18),
      tokenContract: r.tokenContract || null,
      isNative: !!r.isNative,
      amount: String(r.amount || '0'),
      usdValue: Number(r.usdValue || 0),
      escrowAddress: r.escrowAddress || '',
      senderAddress: r.senderAddress || '',
      recipientPhone: r.recipientPhone || '',
      note: r.note || '',
      hasPin: !!r.hasPin,
      gasSponsored: !!r.gasSponsored,
      status: r.status || 'FUNDED',
      fundTxHash: r.fundTxHash || '',
      claimTxHash: r.claimTxHash || '',
      refundTxHash: r.refundTxHash || '',
      createdAt: Number(r.createdAt || 0),
      remoteOnly: true,
    });
  }

  merged.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  return merged;
}

// ==================== UNIVERSAL MULTI-CHAIN FUNDING & SWEEPING ====================

export interface CreateTransferResult {
  localRecord: LocalSentTransfer;
  manualFundingRequired: boolean;
  ephemeralMnemonic: string;
}

/**
 * Create a new Universal SMS / Share Escrow Transfer on ANY of the 28+ built-in or 1,623+ Chainlist networks.
 * - For chains with instant local signing (ALL EVM native & ERC-20, BTC, LTC, TON, SOL):
 *   signs & broadcasts real on-chain funding tx straight into the ephemeral escrow address.
 *   For ERC-20 transfers, optionally includes a tiny native gas top-up (nonce+1) so the recipient claims gas-free!
 * - For remaining chains (TRX, DOGE, XMR, ZEC, DASH, FIRO, SCRT, PIVX):
 *   generates the real valid on-chain escrow address so sender can deposit & share immediately.
 */
export async function createUniversalEscrowTransfer(params: {
  senderWallet: DerivedWallet;
  senderName: string;
  asset: any;
  chainKind: string;
  amountStr: string;
  recipientPhone: string;
  note: string;
  pin: string;
  sponsorErc20Gas: boolean;
  expireDays?: number;
}): Promise<CreateTransferResult> {
  const { senderWallet, asset, chainKind } = params;
  const chainKey = asset.blockchain;
  const amtStr = params.amountStr.trim();
  const amtNum = parseFloat(amtStr);
  if (!amtNum || amtNum <= 0) throw new Error('Enter a valid amount');

  const ephemeralMnemonic = generateNewMnemonic();
  const ephemeralWallet = deriveAllChains(ephemeralMnemonic, 'standard');
  const escrowAddress = addressForChainKind(ephemeralWallet, chainKey, chainKind);
  const senderAddress = addressForChainKind(senderWallet, chainKey, chainKind);
  const usdValue = Number(((asset.priceUsd || 0) * amtNum).toFixed(2));
  const secretPayload = encodeEscrowSecret(ephemeralMnemonic, params.pin);

  let fundTxHash = '';
  let gasTxHash = '';
  let gasSponsored = false;
  let manualFundingRequired = false;

  if (supportsInstantLocalSigning(chainKind, !!asset.isNative)) {
    const txParams = await walletApi.txParams(chainKey, senderAddress);
    let signedTx = '';
    let feeHuman = '0';

    if (chainKind === 'evm') {
      signedTx = await signEvmTransfer({
        privateKey: senderWallet.privateKeys.evm,
        chainId: txParams.chainId,
        nonce: txParams.nonce,
        gasPriceWei: txParams.gasPrice,
        to: escrowAddress,
        amountHuman: amtStr,
        decimals: Number(asset.decimals || 18),
        tokenContract: asset.isNative ? null : asset.contractAddress,
      });
      const gas = asset.isNative ? 21000 : 75000;
      feeHuman = ((Number(txParams.gasPrice) * gas) / 1e18).toFixed(6);
    } else if (chainKind === 'utxo') {
      const feeRate = txParams.fees?.halfHourFee || 5;
      const isLtc = chainKey === 'Litecoin';
      const signed = signUtxoTransfer({
        coin: isLtc ? 'Litecoin' : 'Bitcoin',
        privateKeyHex: isLtc ? senderWallet.privateKeys.ltcHex : senderWallet.privateKeys.btcHex,
        fromAddress: senderAddress,
        toAddress: escrowAddress,
        amountCoin: amtStr,
        feeRateSatVb: feeRate,
        utxos: txParams.utxos || [],
      });
      signedTx = signed.rawHex;
      feeHuman = (signed.feeSats / 1e8).toFixed(8);
    } else if (chainKind === 'ton') {
      signedTx = signTonTransfer({
        tonSeed32: senderWallet.privateKeys.tonSeed32,
        tonPublicKey: senderWallet.privateKeys.tonPublicKey,
        toAddress: escrowAddress,
        amountTon: amtStr,
        seqno: Number(txParams.seqno || 0),
        comment: 'OxWallet Escrow Link',
      });
      feeHuman = '0.005';
    } else if (chainKind === 'solana') {
      signedTx = signSolanaTransfer({
        secretKey: senderWallet.privateKeys.solanaSecret,
        toAddress: escrowAddress,
        amountSol: amtStr,
        recentBlockhash: txParams.blockhash,
      });
      feeHuman = '0.000005';
    }

    const bcRes = await walletApi.broadcast(chainKey, {
      signedTx,
      from: senderAddress,
      to: escrowAddress,
      amount: amtStr,
      symbol: asset.symbol,
      tokenContract: asset.contractAddress || '',
      fee: feeHuman,
      type: 'send',
    });
    fundTxHash = bcRes.txHash || '';

    // For ERC-20 tokens: optionally send tiny native gas (100k gas * 1.25x) so recipient sweeps free!
    if (chainKind === 'evm' && !asset.isNative && params.sponsorErc20Gas) {
      try {
        const gasWeiNeeded = (100000n * BigInt(txParams.gasPrice) * 125n) / 100n;
        const gasHuman = ethers.formatEther(gasWeiNeeded);
        const signedGas = await signEvmTransfer({
          privateKey: senderWallet.privateKeys.evm,
          chainId: txParams.chainId,
          nonce: Number(txParams.nonce) + 1,
          gasPriceWei: txParams.gasPrice,
          to: escrowAddress,
          amountHuman: gasHuman,
          decimals: 18,
          tokenContract: null,
        });
        const gasRes = await walletApi.broadcast(chainKey, {
          signedTx: signedGas,
          from: senderAddress,
          to: escrowAddress,
          amount: gasHuman,
          symbol: 'GAS',
          tokenContract: '',
          fee: ((Number(txParams.gasPrice) * 21000) / 1e18).toFixed(6),
          type: 'send',
        });
        gasTxHash = gasRes.txHash || '';
        gasSponsored = true;
      } catch {
        // Non-fatal: recipient can still adopt/import escrow wallet or add tiny gas later
      }
    }
  } else {
    manualFundingRequired = true;
  }

  const reg = await walletApi.smsTransferCreate({
    chain: chainKey,
    chainName: asset.chainName || chainKey,
    chainKind,
    symbol: asset.symbol,
    decimals: Number(asset.decimals || 18),
    tokenContract: asset.isNative ? null : asset.contractAddress,
    isNative: !!asset.isNative,
    amount: amtStr,
    usdValue,
    escrowAddress,
    senderAddress,
    senderName: params.senderName || 'OxWallet User',
    recipientPhone: params.recipientPhone.trim(),
    note: params.note.trim(),
    hasPin: !!params.pin.trim(),
    gasSponsored,
    status: manualFundingRequired ? 'AWAITING_FUNDING' : 'FUNDED',
    fundTxHash,
    gasTxHash,
    expireDays: params.expireDays || 7,
  });

  const code = reg.transfer.code;
  const claimUrl = buildClaimUrl(code, secretPayload);

  const localRecord: LocalSentTransfer = {
    code,
    secretPayload,
    claimUrl,
    chain: chainKey,
    chainName: asset.chainName || chainKey,
    chainKind,
    symbol: asset.symbol,
    decimals: Number(asset.decimals || 18),
    tokenContract: asset.isNative ? null : asset.contractAddress || null,
    isNative: !!asset.isNative,
    amount: amtStr,
    usdValue,
    escrowAddress,
    senderAddress,
    recipientPhone: params.recipientPhone.trim(),
    note: params.note.trim(),
    hasPin: !!params.pin.trim(),
    gasSponsored,
    status: manualFundingRequired ? 'AWAITING_FUNDING' : 'FUNDED',
    fundTxHash,
    createdAt: Math.floor(Date.now() / 1000),
  };

  saveSentTransferLocal(localRecord);
  return { localRecord, manualFundingRequired, ephemeralMnemonic };
}

/**
 * Sweep 100% of on-chain funds out of an ephemeral escrow vault into `destinationAddress`
 * (used both for Recipient Claim AND Sender Refund!).
 */
export async function sweepEscrowToAddress(params: {
  ephemeralMnemonic: string;
  chain: string;
  chainKind: string;
  symbol: string;
  decimals: number;
  isNative: boolean;
  tokenContract?: string | null;
  destinationAddress: string;
  liveRawBalance?: string;
}): Promise<{ txHash: string; explorerUrl: string; sweptHuman: string }> {
  const eph = deriveAllChains(params.ephemeralMnemonic, 'standard');
  const escrowAddress = addressForChainKind(eph, params.chain, params.chainKind);
  const dest = params.destinationAddress.trim();

  if (!supportsInstantLocalSigning(params.chainKind, params.isNative)) {
    throw new Error(
      `Direct one-click sweep is not yet enabled for ${params.chain}. Use "Import / Restore Escrow Wallet" to take instant full control of the funds with 0 fee!`
    );
  }

  const txParams = await walletApi.txParams(params.chain, escrowAddress);
  let signedTx = '';
  let sweptHuman = '0';
  let feeHuman = '0';

  if (params.chainKind === 'evm') {
    let rawUnits = 0n;
    if (params.liveRawBalance && /^\d+$/.test(params.liveRawBalance)) {
      rawUnits = BigInt(params.liveRawBalance);
    }
    if (rawUnits <= 0n) {
      throw new Error('Escrow address has 0 confirmed balance yet. Wait a few seconds for confirmation and retry.');
    }
    const swept = await signEvmSweep({
      privateKey: eph.privateKeys.evm,
      chainId: txParams.chainId,
      nonce: txParams.nonce,
      gasPriceWei: txParams.gasPrice,
      to: dest,
      rawAmountUnits: rawUnits,
      tokenContract: params.isNative ? null : params.tokenContract,
    });
    signedTx = swept.signedTx;
    sweptHuman = ethers.formatUnits(swept.sweptUnits, params.decimals);
    feeHuman = ethers.formatEther(swept.feeWei);
  } else if (params.chainKind === 'utxo') {
    const isLtc = params.chain === 'Litecoin';
    const feeRate = txParams.fees?.halfHourFee || 5;
    const swept = signUtxoSweepAll({
      coin: isLtc ? 'Litecoin' : 'Bitcoin',
      privateKeyHex: isLtc ? eph.privateKeys.ltcHex : eph.privateKeys.btcHex,
      toAddress: dest,
      feeRateSatVb: feeRate,
      utxos: txParams.utxos || [],
    });
    signedTx = swept.rawHex;
    sweptHuman = (swept.sweptSats / 1e8).toFixed(8);
    feeHuman = (swept.feeSats / 1e8).toFixed(8);
  } else if (params.chainKind === 'ton') {
    signedTx = signTonSweepAll({
      tonSeed32: eph.privateKeys.tonSeed32,
      tonPublicKey: eph.privateKeys.tonPublicKey,
      toAddress: dest,
      seqno: Number(txParams.seqno || 0),
      comment: 'OxWallet Claim',
    });
    const rawNano = BigInt(params.liveRawBalance || '0');
    sweptHuman = rawNano > 0n ? (Number(rawNano) / 1e9).toFixed(6) : 'ALL';
    feeHuman = '0.005';
  } else if (params.chainKind === 'solana') {
    const totalLamports = Number(params.liveRawBalance || '0');
    const swept = signSolanaSweepAll({
      secretKey: eph.privateKeys.solanaSecret,
      toAddress: dest,
      totalLamports,
      recentBlockhash: txParams.blockhash,
    });
    signedTx = swept.signedTx;
    sweptHuman = (swept.sweptLamports / 1e9).toFixed(8);
    feeHuman = '0.000005';
  }

  const bcRes = await walletApi.broadcast(params.chain, {
    signedTx,
    from: escrowAddress,
    to: dest,
    amount: sweptHuman,
    symbol: params.symbol,
    tokenContract: params.tokenContract || '',
    fee: feeHuman,
    type: 'receive',
  });

  return {
    txHash: bcRes.txHash || '',
    explorerUrl: bcRes.explorerUrl || '',
    sweptHuman,
  };
}
