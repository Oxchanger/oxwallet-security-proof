/**
 * OxWallet Non-Custodial Multi-Chain Crypto Engine (100% Client-Side)
 * Derives ALL 26+ built-in (including Privacy Blockchains!) & 1,623+ Chainlist EVM chains from ONE BIP39 12-word recovery phrase:
 *   - EVM (ETH, POL, BSC, ARB, Base, OP, AVAX, Oasis Sapphire, FTM, Sonic, Linea, zkSync, opBNB, Cronos, Gnosis, Scroll, Mantle + ALL Chainlist): m/44'/60'/0'/0/0
 *   - Bitcoin SegWit (bc1q...): m/84'/0'/0'/0/0 (Standard) or m/84'/0'/0'/0/1 (OxWallet)
 *   - TON Wallet v4R2 (UQ...): m/44'/607'/0' (SLIP-0010 Ed25519)
 *   - Litecoin SegWit (ltc1q...): m/84'/2'/0'/0/0
 *   - Dogecoin (D...): m/44'/3'/0'/0/0
 *   - Tron (T...): m/44'/195'/0'/0/0
 *   - Solana: m/44'/501'/0'/0' (SLIP-0010 Ed25519)
 *   - Monero (4..., CryptoNote Ed25519 + Keccak256 + CN-Base58): m/44'/128'/0'/0/0
 *   - Zcash Transparent (t1...): m/44'/133'/0'/0/0
 *   - Dash (X...): m/44'/5'/0'/0/0
 *   - Firo (a...): m/44'/136'/0'/0/0
 *   - Secret Network (secret1..., Cosmos Bech32): m/44'/529'/0'/0/0
 *   - PIVX (D...): m/44'/119'/0'/0/0
 * Performs 100% local signing for EVM (incl. Oasis Sapphire & RAIL/ZEN/NYM), Bitcoin, Litecoin, TON, and Solana!
 */

import { Buffer } from 'buffer';
import * as bip39 from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';
import { HDKey } from '@scure/bip32';
import * as btc from '@scure/btc-signer';
import { base58, base58check, bech32, hex } from '@scure/base';
import { sha256 } from '@noble/hashes/sha256';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { hmac } from '@noble/hashes/hmac';
import { sha512 } from '@noble/hashes/sha512';
import { secp256k1 } from '@noble/curves/secp256k1';
import { ed25519 } from '@noble/curves/ed25519';
import { ethers } from 'ethers';
import {
  AddressLookupTableAccount,
  Keypair as SolKeypair,
  PublicKey as SolPublicKey,
  SystemProgram,
  Transaction as SolTransaction,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from '@solana/web3.js';
import { WalletContractV4, SendMode, internal, external, beginCell, storeMessage, toNano, Address as TonAddress, Cell } from '@ton/ton';

if (typeof window !== 'undefined' && !(window as any).Buffer) {
  (window as any).Buffer = Buffer;
}

const LTC_NETWORK = {
  bech32: 'ltc',
  pubKeyHash: 0x30,
  scriptHash: 0x32,
  wif: 0xb0,
};

export interface DerivedWallet {
  mnemonic: string;
  btcMode: 'standard' | 'oxwallet';
  addresses: {
    evm: string;
    btc: string;
    ton: string;
    ltc: string;
    doge: string;
    tron: string;
    solana: string;
    monero: string;
    zcash: string;
    dash: string;
    firo: string;
    secret: string;
    pivx: string;
  };
  privateKeys: {
    evm: string;
    btcHex: string;
    ltcHex: string;
    dogeHex: string;
    tronHex: string;
    tonSeed32: Uint8Array;
    tonPublicKey: Uint8Array;
    solanaSecret: Uint8Array;
    moneroSpendHex: string;
    moneroViewHex: string;
    zcashHex: string;
    dashHex: string;
    firoHex: string;
    secretHex: string;
    pivxHex: string;
  };
}

export function generateNewMnemonic(): string {
  return bip39.generateMnemonic(wordlist, 128);
}

export function validateMnemonicPhrase(phrase: string): boolean {
  return bip39.validateMnemonic(phrase.trim().toLowerCase().replace(/\s+/g, ' '), wordlist);
}

export function mnemonicToEntropyBytes(phrase: string): Uint8Array {
  const clean = phrase.trim().toLowerCase().replace(/\s+/g, ' ');
  return bip39.mnemonicToEntropy(clean, wordlist);
}

export function entropyBytesToMnemonic(entropy: Uint8Array): string {
  return bip39.entropyToMnemonic(entropy, wordlist);
}

export function addressForChainKind(wallet: DerivedWallet, chainKey: string, kind: string): string {
  if (kind === 'utxo') return chainKey === 'Litecoin' ? wallet.addresses.ltc : wallet.addresses.btc;
  if (kind === 'doge') return wallet.addresses.doge;
  if (kind === 'ton') return wallet.addresses.ton;
  if (kind === 'tron') return wallet.addresses.tron;
  if (kind === 'solana') return wallet.addresses.solana;
  if (kind === 'monero') return wallet.addresses.monero;
  if (kind === 'zcash') return wallet.addresses.zcash;
  if (kind === 'dash') return wallet.addresses.dash;
  if (kind === 'firo') return wallet.addresses.firo;
  if (kind === 'secret') return wallet.addresses.secret;
  if (kind === 'pivx') return wallet.addresses.pivx;
  return wallet.addresses.evm;
}

export function supportsInstantLocalSigning(kind: string, isNative: boolean): boolean {
  if (kind === 'evm') return true;
  if (kind === 'utxo') return true;
  if (kind === 'ton' && isNative) return true;
  if (kind === 'solana' && isNative) return true;
  return false;
}

/** SLIP-0010 Ed25519 hardened key derivation (used for Solana m/44'/501'/0'/0' & TON m/44'/607'/0') */
function deriveEd25519Seed(seed: Uint8Array, path: string): Uint8Array {
  let I = hmac(sha512, new TextEncoder().encode('ed25519 seed'), seed);
  let key = I.slice(0, 32);
  let chainCode = I.slice(32);

  const segments = path
    .replace(/^m\//, '')
    .split('/')
    .map((s) => parseInt(s.replace("'", ''), 10));

  for (const idx of segments) {
    const data = new Uint8Array(1 + 32 + 4);
    data[0] = 0;
    data.set(key, 1);
    const hardened = (idx + 0x80000000) >>> 0;
    data[33] = (hardened >>> 24) & 0xff;
    data[34] = (hardened >>> 16) & 0xff;
    data[35] = (hardened >>> 8) & 0xff;
    data[36] = hardened & 0xff;
    I = hmac(sha512, chainCode, data);
    key = I.slice(0, 32);
    chainCode = I.slice(32);
  }
  return key;
}

/** Derive Tron Base58Check address (T...) from 32-byte secp256k1 private key */
function privKeyToTronAddress(privBytes: Uint8Array): string {
  const uncompressed = secp256k1.getPublicKey(privBytes, false);
  const hashHex = ethers.keccak256(uncompressed.slice(1));
  const last20 = ethers.getBytes('0x' + hashHex.slice(-40));
  const addr21 = new Uint8Array(21);
  addr21[0] = 0x41;
  addr21.set(last20, 1);
  return base58check(sha256).encode(addr21);
}

/** Derive Dogecoin P2PKH Base58Check address (D..., version byte 0x1e) from compressed pubkey */
function pubKeyToDogeAddress(compressedPub: Uint8Array): string {
  const h160 = ripemd160(sha256(compressedPub));
  const payload = new Uint8Array(21);
  payload[0] = 0x1e;
  payload.set(h160, 1);
  return base58check(sha256).encode(payload);
}

/** Generic P2PKH Base58Check address builder (supports 1-byte or 2-byte version prefix: Zcash 0x1cb8, Dash 0x4c, Firo 0x52, PIVX 0x1e) */
function pubKeyToVersionedP2PKH(compressedPub: Uint8Array, prefix: number[]): string {
  const h160 = ripemd160(sha256(compressedPub));
  const payload = new Uint8Array(prefix.length + 20);
  prefix.forEach((b, i) => (payload[i] = b));
  payload.set(h160, prefix.length);
  return base58check(sha256).encode(payload);
}

/** Derive Secret Network Cosmos Bech32 address (secret1...) from compressed secp256k1 pubkey */
function pubKeyToSecretAddress(compressedPub: Uint8Array): string {
  const h160 = ripemd160(sha256(compressedPub));
  return bech32.encode('secret', bech32.toWords(h160));
}

// ==================== MONERO (XMR) CRYPTONOTE DERIVATION ====================
const ED25519_L = 7237005577332262213973186563042994240857116359379907606001950938285454250989n;
const CN_B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const CN_B58_BLOCK_SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11];

function bytesToBigIntLE(b: Uint8Array): bigint {
  let out = 0n;
  for (let i = b.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(b[i]);
  }
  return out;
}

function bigIntToBytesLE(n: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let v = n;
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function cnBase58EncodeBlock(block: Uint8Array): string {
  let num = 0n;
  for (let i = 0; i < block.length; i++) {
    num = (num << 8n) | BigInt(block[i]);
  }
  const targetLen = CN_B58_BLOCK_SIZES[block.length];
  let chars = '';
  while (num > 0n) {
    const rem = Number(num % 58n);
    chars = CN_B58_ALPHABET[rem] + chars;
    num /= 58n;
  }
  return chars.padStart(targetLen, '1');
}

function cnBase58Encode(data: Uint8Array): string {
  let res = '';
  for (let i = 0; i < data.length; i += 8) {
    const end = Math.min(i + 8, data.length);
    res += cnBase58EncodeBlock(data.subarray(i, end));
  }
  return res;
}

/** Derive 100% standard Monero Mainnet primary address (4..., 95 chars) + Spend/View keys from 32-byte seed */
function deriveMoneroFromSeed32(seed32: Uint8Array): {
  address: string;
  spendKeyHex: string;
  viewKeyHex: string;
} {
  let spendScalar = bytesToBigIntLE(seed32) % ED25519_L;
  if (spendScalar === 0n) spendScalar = 1n;
  const spendBytes = bigIntToBytesLE(spendScalar, 32);

  const viewHash = ethers.getBytes(ethers.keccak256(spendBytes));
  let viewScalar = bytesToBigIntLE(viewHash) % ED25519_L;
  if (viewScalar === 0n) viewScalar = 1n;
  const viewBytes = bigIntToBytesLE(viewScalar, 32);

  const pubSpend = ed25519.ExtendedPoint.BASE.multiply(spendScalar).toRawBytes();
  const pubView = ed25519.ExtendedPoint.BASE.multiply(viewScalar).toRawBytes();

  const payload = new Uint8Array(65);
  payload[0] = 0x12; // Monero Mainnet standard address prefix
  payload.set(pubSpend, 1);
  payload.set(pubView, 33);

  const checksum = ethers.getBytes(ethers.keccak256(payload)).slice(0, 4);
  const full = new Uint8Array(69);
  full.set(payload, 0);
  full.set(checksum, 65);

  return {
    address: cnBase58Encode(full),
    spendKeyHex: hex.encode(spendBytes),
    viewKeyHex: hex.encode(viewBytes),
  };
}

export function deriveAllChains(
  mnemonicInput: string,
  btcMode: 'standard' | 'oxwallet' = 'standard'
): DerivedWallet {
  const mnemonic = mnemonicInput.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!validateMnemonicPhrase(mnemonic)) {
    throw new Error('Invalid 12 or 24 word recovery phrase');
  }

  const seed = bip39.mnemonicToSeedSync(mnemonic);
  const root = HDKey.fromMasterSeed(seed);

  // 1. EVM (ALL 16 built-in EVM chains + 1,623+ Chainlist EVM chains)
  const evmNode = root.derive("m/44'/60'/0'/0/0");
  if (!evmNode.privateKey) throw new Error('EVM key derivation failed');
  const evmPrivHex = '0x' + hex.encode(evmNode.privateKey);
  const evmWallet = new ethers.Wallet(evmPrivHex);

  // 2. Bitcoin SegWit (P2WPKH bc1q...)
  const btcPath = btcMode === 'oxwallet' ? "m/84'/0'/0'/0/1" : "m/84'/0'/0'/0/0";
  const btcNode = root.derive(btcPath);
  if (!btcNode.privateKey || !btcNode.publicKey) throw new Error('BTC key derivation failed');
  const btcSegwit = btc.p2wpkh(btcNode.publicKey);
  if (!btcSegwit.address) throw new Error('BTC address derivation failed');

  // 3. Litecoin SegWit (P2WPKH ltc1q...)
  const ltcNode = root.derive("m/84'/2'/0'/0/0");
  if (!ltcNode.privateKey || !ltcNode.publicKey) throw new Error('LTC key derivation failed');
  const ltcSegwit = btc.p2wpkh(ltcNode.publicKey, LTC_NETWORK);
  if (!ltcSegwit.address) throw new Error('LTC address derivation failed');

  // 4. Dogecoin (P2PKH D...)
  const dogeNode = root.derive("m/44'/3'/0'/0/0");
  if (!dogeNode.privateKey || !dogeNode.publicKey) throw new Error('DOGE key derivation failed');
  const dogeAddress = pubKeyToDogeAddress(dogeNode.publicKey);

  // 5. TON Wallet v4R2 (UQ... non-bounceable standard Telegram user address)
  const tonSeed32 = deriveEd25519Seed(seed, "m/44'/607'/0'");
  const tonPub = ed25519.getPublicKey(tonSeed32);
  const tonContract = WalletContractV4.create({ workchain: 0, publicKey: Buffer.from(tonPub) });
  const tonAddress = tonContract.address.toString({ bounceable: false, urlSafe: true });

  // 6. Tron (T...)
  const tronNode = root.derive("m/44'/195'/0'/0/0");
  if (!tronNode.privateKey) throw new Error('Tron key derivation failed');
  const tronAddress = privKeyToTronAddress(tronNode.privateKey);

  // 7. Solana (Ed25519 m/44'/501'/0'/0')
  const solSeed32 = deriveEd25519Seed(seed, "m/44'/501'/0'/0'");
  const solKp = SolKeypair.fromSeed(solSeed32);

  // 8. Monero (CryptoNote Ed25519 m/44'/128'/0'/0/0 -> 4... 95-char Mainnet Address)
  const xmrNode = root.derive("m/44'/128'/0'/0/0");
  if (!xmrNode.privateKey) throw new Error('Monero key derivation failed');
  const monero = deriveMoneroFromSeed32(xmrNode.privateKey);

  // 9. Zcash Transparent (m/44'/133'/0'/0/0 -> t1...)
  const zecNode = root.derive("m/44'/133'/0'/0/0");
  if (!zecNode.privateKey || !zecNode.publicKey) throw new Error('Zcash key derivation failed');
  const zcashAddress = pubKeyToVersionedP2PKH(zecNode.publicKey, [0x1c, 0xb8]);

  // 10. Dash (m/44'/5'/0'/0/0 -> X...)
  const dashNode = root.derive("m/44'/5'/0'/0/0");
  if (!dashNode.privateKey || !dashNode.publicKey) throw new Error('Dash key derivation failed');
  const dashAddress = pubKeyToVersionedP2PKH(dashNode.publicKey, [0x4c]);

  // 11. Firo (m/44'/136'/0'/0/0 -> a...)
  const firoNode = root.derive("m/44'/136'/0'/0/0");
  if (!firoNode.privateKey || !firoNode.publicKey) throw new Error('Firo key derivation failed');
  const firoAddress = pubKeyToVersionedP2PKH(firoNode.publicKey, [0x52]);

  // 12. Secret Network (m/44'/529'/0'/0/0 -> secret1...)
  const scrtNode = root.derive("m/44'/529'/0'/0/0");
  if (!scrtNode.privateKey || !scrtNode.publicKey) throw new Error('Secret key derivation failed');
  const secretAddress = pubKeyToSecretAddress(scrtNode.publicKey);

  // 13. PIVX (m/44'/119'/0'/0/0 -> D...)
  const pivxNode = root.derive("m/44'/119'/0'/0/0");
  if (!pivxNode.privateKey || !pivxNode.publicKey) throw new Error('PIVX key derivation failed');
  const pivxAddress = pubKeyToVersionedP2PKH(pivxNode.publicKey, [0x1e]);

  return {
    mnemonic,
    btcMode,
    addresses: {
      evm: evmWallet.address,
      btc: btcSegwit.address,
      ton: tonAddress,
      ltc: ltcSegwit.address,
      doge: dogeAddress,
      tron: tronAddress,
      solana: solKp.publicKey.toBase58(),
      monero: monero.address,
      zcash: zcashAddress,
      dash: dashAddress,
      firo: firoAddress,
      secret: secretAddress,
      pivx: pivxAddress,
    },
    privateKeys: {
      evm: evmPrivHex,
      btcHex: hex.encode(btcNode.privateKey),
      ltcHex: hex.encode(ltcNode.privateKey),
      dogeHex: hex.encode(dogeNode.privateKey),
      tronHex: hex.encode(tronNode.privateKey),
      tonSeed32,
      tonPublicKey: tonPub,
      solanaSecret: solKp.secretKey,
      moneroSpendHex: monero.spendKeyHex,
      moneroViewHex: monero.viewKeyHex,
      zcashHex: hex.encode(zecNode.privateKey),
      dashHex: hex.encode(dashNode.privateKey),
      firoHex: hex.encode(firoNode.privateKey),
      secretHex: hex.encode(scrtNode.privateKey),
      pivxHex: hex.encode(pivxNode.privateKey),
    },
  };
}

/** Sign EVM Native or ERC-20 transfer locally (works on ALL 16+ built-in & 1,623 Chainlist EVM chains!) */
export async function signEvmTransfer(params: {
  privateKey: string;
  chainId: number;
  nonce: number;
  gasPriceWei: string;
  to: string;
  amountHuman: string;
  decimals: number;
  tokenContract?: string | null;
}): Promise<string> {
  const wallet = new ethers.Wallet(params.privateKey);
  const valueUnits = ethers.parseUnits(params.amountHuman, params.decimals);

  if (params.tokenContract) {
    const erc20 = new ethers.Interface(['function transfer(address to, uint256 value)']);
    const data = erc20.encodeFunctionData('transfer', [params.to, valueUnits]);
    return wallet.signTransaction({
      to: params.tokenContract,
      value: 0n,
      data,
      nonce: params.nonce,
      gasLimit: 75000n,
      gasPrice: BigInt(params.gasPriceWei),
      chainId: params.chainId,
    });
  }

  return wallet.signTransaction({
    to: params.to,
    value: valueUnits,
    nonce: params.nonce,
    gasLimit: 21000n,
    gasPrice: BigInt(params.gasPriceWei),
    chainId: params.chainId,
  });
}

/** Sign arbitrary pre-built EVM transaction (DEX approve/swap) */
export async function signRawEvmTx(privateKey: string, txObj: any): Promise<string> {
  const wallet = new ethers.Wallet(privateKey);
  const gasPriceVal = txObj.gasPrice || txObj.maxFeePerGas;
  return wallet.signTransaction({
    to: txObj.to,
    value: BigInt(txObj.value || 0),
    data: txObj.data || '0x',
    nonce: Number(txObj.nonce),
    gasLimit: BigInt(txObj.gasLimit || txObj.gas || 250000),
    gasPrice: BigInt(gasPriceVal),
    chainId: Number(txObj.chainId),
  });
}

/** Build & sign a Bitcoin OR Litecoin SegWit (P2WPKH) transaction locally */
export function signUtxoTransfer(params: {
  coin: 'Bitcoin' | 'Litecoin';
  privateKeyHex: string;
  fromAddress: string;
  toAddress: string;
  amountCoin: string;
  feeRateSatVb: number;
  utxos: Array<{ txid: string; vout: number; satoshis: number }>;
}): { rawHex: string; feeSats: number } {
  const net = params.coin === 'Litecoin' ? LTC_NETWORK : undefined;
  const privBytes = hex.decode(params.privateKeyHex);
  const pubKey = secp256k1.getPublicKey(privBytes, true);
  const p2wpkh = btc.p2wpkh(pubKey, net);

  const sendSats = Math.round(parseFloat(params.amountCoin) * 1e8);
  if (sendSats <= 546) throw new Error(`Amount is below dust limit (546 sats)`);

  const tx = new btc.Transaction();
  const sorted = [...params.utxos].sort((a, b) => b.satoshis - a.satoshis);

  let inputTotal = 0;
  let inputCount = 0;
  let estFee = 0;

  for (const u of sorted) {
    tx.addInput({
      txid: u.txid,
      index: u.vout,
      witnessUtxo: {
        script: p2wpkh.script,
        amount: BigInt(u.satoshis),
      },
    });
    inputTotal += u.satoshis;
    inputCount++;
    const vbytes = 11 + inputCount * 68 + 62;
    estFee = Math.ceil(vbytes * Math.max(1, params.feeRateSatVb));
    if (inputTotal >= sendSats + estFee) break;
  }

  if (inputTotal < sendSats + estFee) {
    throw new Error(
      `Insufficient ${params.coin} balance. Need ${((sendSats + estFee) / 1e8).toFixed(8)}, have ${(inputTotal / 1e8).toFixed(8)}`
    );
  }

  tx.addOutputAddress(params.toAddress.trim(), BigInt(sendSats), net);
  const change = inputTotal - sendSats - estFee;
  if (change > 546) {
    tx.addOutputAddress(params.fromAddress, BigInt(change), net);
  }

  tx.sign(privBytes);
  tx.finalize();
  return { rawHex: hex.encode(tx.extract()), feeSats: estFee };
}

/** Sign a Bitcoin or Litecoin transfer with an optional second atomic fee-split output (for Wish Board donations) */
export function signUtxoSplitTransfer(params: {
  coin: 'Bitcoin' | 'Litecoin';
  privateKeyHex: string;
  fromAddress: string;
  toAddress: string;
  amountCoin: string;
  feeCollectorAddress?: string;
  feeAmountCoin?: string;
  feeRateSatVb: number;
  utxos: Array<{ txid: string; vout: number; satoshis: number }>;
}): { rawHex: string; feeSats: number } {
  const net = params.coin === 'Litecoin' ? LTC_NETWORK : undefined;
  const privBytes = hex.decode(params.privateKeyHex);
  const pubKey = secp256k1.getPublicKey(privBytes, true);
  const p2wpkh = btc.p2wpkh(pubKey, net);

  const sendSats = Math.round(parseFloat(params.amountCoin) * 1e8);
  const rawFeeSats = params.feeCollectorAddress && params.feeAmountCoin ? Math.round(parseFloat(params.feeAmountCoin) * 1e8) : 0;
  const includeFeeOut = Boolean(params.feeCollectorAddress && rawFeeSats >= 546);
  const totalOutSats = sendSats + (includeFeeOut ? rawFeeSats : 0);
  if (sendSats < 546) throw new Error('Amount is below network dust limit (546 sats)');

  const tx = new btc.Transaction();
  let inputTotal = 0;
  let inputCount = 0;
  let estFee = 0;

  for (const u of params.utxos) {
    tx.addInput({
      txid: u.txid,
      index: u.vout,
      witnessUtxo: { script: p2wpkh.script, amount: BigInt(u.satoshis) },
    });
    inputTotal += u.satoshis;
    inputCount++;
    const vbytes = 11 + inputCount * 68 + (includeFeeOut ? 93 : 62);
    estFee = Math.ceil(vbytes * Math.max(1, params.feeRateSatVb));
    if (inputTotal >= totalOutSats + estFee) break;
  }

  if (inputTotal < totalOutSats + estFee) {
    throw new Error(
      `Insufficient ${params.coin} balance. Need ${((totalOutSats + estFee) / 1e8).toFixed(8)}, have ${(inputTotal / 1e8).toFixed(8)}`
    );
  }

  tx.addOutputAddress(params.toAddress.trim(), BigInt(sendSats), net);
  if (includeFeeOut && params.feeCollectorAddress) {
    tx.addOutputAddress(params.feeCollectorAddress.trim(), BigInt(rawFeeSats), net);
  }
  const change = inputTotal - totalOutSats - estFee;
  if (change > 546) {
    tx.addOutputAddress(params.fromAddress, BigInt(change), net);
  }
  tx.sign(privBytes);
  tx.finalize();
  return { rawHex: hex.encode(tx.extract()), feeSats: estFee };
}

/** Build & sign a TON Wallet v4R2 transfer BOC locally (returns base64 BOC ready for Toncenter broadcast!) */
export function signTonTransfer(params: {
  tonSeed32: Uint8Array;
  tonPublicKey: Uint8Array;
  toAddress: string;
  amountTon: string;
  seqno: number;
  comment?: string;
  feeCollectorAddress?: string;
  feeAmountTon?: string;
}): string {
  const secretKey64 = new Uint8Array(64);
  secretKey64.set(params.tonSeed32, 0);
  secretKey64.set(params.tonPublicKey, 32);

  const contract = WalletContractV4.create({ workchain: 0, publicKey: Buffer.from(params.tonPublicKey) });
  const msgs = [
    internal({
      to: params.toAddress.trim(),
      value: toNano(params.amountTon),
      bounce: false,
      body: params.comment || undefined,
    }),
  ];
  if (params.feeCollectorAddress && params.feeAmountTon && parseFloat(params.feeAmountTon) >= 0.001) {
    msgs.push(
      internal({
        to: params.feeCollectorAddress.trim(),
        value: toNano(params.feeAmountTon),
        bounce: false,
        body: 'OxWallet Wish Fee',
      })
    );
  }
  const bodyCell = contract.createTransfer({
    seqno: params.seqno,
    timeout: Math.floor(Date.now() / 1000) + 180,
    secretKey: Buffer.from(secretKey64),
    sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
    messages: msgs,
  });

  const extMsg = external({
    to: contract.address,
    init: params.seqno === 0 ? contract.init : undefined,
    body: bodyCell,
  });
  const boc = beginCell().store(storeMessage(extMsg)).endCell().toBoc();
  return boc.toString('base64');
}

/** Sign a Solana native SOL transfer locally (supports atomic platform fee split in same tx!) */
export function signSolanaTransfer(params: {
  secretKey: Uint8Array;
  toAddress: string;
  amountSol: string;
  recentBlockhash: string;
  feeCollectorAddress?: string;
  feeAmountSol?: string;
}): string {
  const kp = SolKeypair.fromSecretKey(params.secretKey);
  const lamports = Math.round(parseFloat(params.amountSol) * 1e9);
  if (lamports <= 0) throw new Error('Amount must be greater than 0');

  const tx = new SolTransaction({
    feePayer: kp.publicKey,
    recentBlockhash: params.recentBlockhash,
  }).add(
    SystemProgram.transfer({
      fromPubkey: kp.publicKey,
      toPubkey: new SolPublicKey(params.toAddress.trim()),
      lamports,
    })
  );
  if (params.feeCollectorAddress && params.feeAmountSol) {
    const feeLamports = Math.round(parseFloat(params.feeAmountSol) * 1e9);
    if (feeLamports >= 1000) {
      tx.add(
        SystemProgram.transfer({
          fromPubkey: kp.publicKey,
          toPubkey: new SolPublicKey(params.feeCollectorAddress.trim()),
          lamports: feeLamports,
        })
      );
    }
  }
  tx.sign(kp);
  return Buffer.from(tx.serialize()).toString('base64');
}

/** Sign an EIP-191 personal_sign message locally with the user's EVM private key (for Social auth) */
export async function signEvmAuthMessage(privateKey: string, message: string): Promise<string> {
  const w = new ethers.Wallet(privateKey);
  return await w.signMessage(message);
}

/** Sweep exact raw wei (native) or exact ERC-20 raw units out of an ephemeral EVM escrow address */
export async function signEvmSweep(params: {
  privateKey: string;
  chainId: number;
  nonce: number;
  gasPriceWei: string;
  to: string;
  rawAmountUnits: bigint;
  tokenContract?: string | null;
}): Promise<{ signedTx: string; sweptUnits: bigint; feeWei: bigint }> {
  const wallet = new ethers.Wallet(params.privateKey);
  const gasPrice = BigInt(params.gasPriceWei);

  if (params.tokenContract) {
    const gasLimit = 75000n;
    const feeWei = gasLimit * gasPrice;
    if (params.rawAmountUnits <= 0n) throw new Error('Escrow token balance is zero');
    const erc20 = new ethers.Interface(['function transfer(address to, uint256 value)']);
    const data = erc20.encodeFunctionData('transfer', [params.to, params.rawAmountUnits]);
    const signedTx = await wallet.signTransaction({
      to: params.tokenContract,
      value: 0n,
      data,
      nonce: params.nonce,
      gasLimit,
      gasPrice,
      chainId: params.chainId,
    });
    return { signedTx, sweptUnits: params.rawAmountUnits, feeWei };
  }

  const gasLimit = 21000n;
  const feeWei = gasLimit * gasPrice;
  const bufferedFee = (feeWei * 115n) / 100n;
  if (params.rawAmountUnits <= bufferedFee) {
    throw new Error('Escrow balance is too small to cover network gas fee');
  }
  const sendWei = params.rawAmountUnits - bufferedFee;
  const signedTx = await wallet.signTransaction({
    to: params.to,
    value: sendWei,
    nonce: params.nonce,
    gasLimit,
    gasPrice,
    chainId: params.chainId,
  });
  return { signedTx, sweptUnits: sendWei, feeWei: bufferedFee };
}

/** Sweep ALL UTXOs from an ephemeral Bitcoin or Litecoin SegWit escrow address (single output, zero change) */
export function signUtxoSweepAll(params: {
  coin: 'Bitcoin' | 'Litecoin';
  privateKeyHex: string;
  toAddress: string;
  feeRateSatVb: number;
  utxos: Array<{ txid: string; vout: number; satoshis: number }>;
}): { rawHex: string; feeSats: number; sweptSats: number } {
  const net = params.coin === 'Litecoin' ? LTC_NETWORK : undefined;
  const privBytes = hex.decode(params.privateKeyHex);
  const pubKey = secp256k1.getPublicKey(privBytes, true);
  const p2wpkh = btc.p2wpkh(pubKey, net);

  if (!params.utxos.length) {
    throw new Error(`No confirmed/unconfirmed ${params.coin} UTXOs found in escrow yet`);
  }

  const tx = new btc.Transaction();
  let totalSats = 0;
  for (const u of params.utxos) {
    tx.addInput({
      txid: u.txid,
      index: u.vout,
      witnessUtxo: {
        script: p2wpkh.script,
        amount: BigInt(u.satoshis),
      },
    });
    totalSats += u.satoshis;
  }

  const vbytes = 11 + params.utxos.length * 68 + 31;
  const feeSats = Math.ceil(vbytes * Math.max(1, params.feeRateSatVb));
  const sweptSats = totalSats - feeSats;
  if (sweptSats <= 546) {
    throw new Error(`${params.coin} escrow balance (${(totalSats / 1e8).toFixed(8)}) is below fee + dust limit`);
  }

  tx.addOutputAddress(params.toAddress.trim(), BigInt(sweptSats), net);
  tx.sign(privBytes);
  tx.finalize();
  return { rawHex: hex.encode(tx.extract()), feeSats, sweptSats };
}

/** Sweep 100% of TON balance from an ephemeral TON Wallet v4R2 escrow using CARRY_ALL_REMAINING_BALANCE */
export function signTonSweepAll(params: {
  tonSeed32: Uint8Array;
  tonPublicKey: Uint8Array;
  toAddress: string;
  seqno: number;
  comment?: string;
}): string {
  const secretKey64 = new Uint8Array(64);
  secretKey64.set(params.tonSeed32, 0);
  secretKey64.set(params.tonPublicKey, 32);

  const contract = WalletContractV4.create({ workchain: 0, publicKey: Buffer.from(params.tonPublicKey) });
  const bodyCell = contract.createTransfer({
    seqno: params.seqno,
    timeout: Math.floor(Date.now() / 1000) + 180,
    secretKey: Buffer.from(secretKey64),
    sendMode: SendMode.CARRY_ALL_REMAINING_BALANCE + SendMode.IGNORE_ERRORS,
    messages: [
      internal({
        to: params.toAddress.trim(),
        value: 0n,
        bounce: false,
        body: params.comment || 'OxWallet Claim',
      }),
    ],
  });

  const extMsg = external({
    to: contract.address,
    init: params.seqno === 0 ? contract.init : undefined,
    body: bodyCell,
  });
  const boc = beginCell().store(storeMessage(extMsg)).endCell().toBoc();
  return boc.toString('base64');
}

/** Sweep 100% of SOL balance (minus exact 5000 lamports fee) from an ephemeral Solana escrow */
export function signSolanaSweepAll(params: {
  secretKey: Uint8Array;
  toAddress: string;
  totalLamports: number;
  recentBlockhash: string;
}): { signedTx: string; sweptLamports: number } {
  const kp = SolKeypair.fromSecretKey(params.secretKey);
  const feeLamports = 5000;
  const sweptLamports = params.totalLamports - feeLamports;
  if (sweptLamports <= 0) {
    throw new Error('Solana escrow balance is insufficient to cover network fee');
  }
  const tx = new SolTransaction({
    feePayer: kp.publicKey,
    recentBlockhash: params.recentBlockhash,
  }).add(
    SystemProgram.transfer({
      fromPubkey: kp.publicKey,
      toPubkey: new SolPublicKey(params.toAddress.trim()),
      lamports: sweptLamports,
    })
  );
  tx.sign(kp);
  return { signedTx: Buffer.from(tx.serialize()).toString('base64'), sweptLamports };
}

/** Convert any TON address (UQ... / EQ... / raw) into bounceable EQ... format expected by Relay Protocol */
export function toBounceableTonAddress(addr: string): string {
  try {
    return TonAddress.parse(addr.trim()).toString({ bounceable: true, urlSafe: true });
  } catch {
    return addr.trim();
  }
}

/** Sign one or more Relay TON messages (with raw base64 BOC payloads) locally on TON Wallet v4R2 */
export function signTonRelayMessages(params: {
  tonSeed32: Uint8Array;
  tonPublicKey: Uint8Array;
  seqno: number;
  messages: Array<{ to: string; value: string; bounce?: boolean; mode?: number; body?: string }>;
}): string {
  const secretKey64 = new Uint8Array(64);
  secretKey64.set(params.tonSeed32, 0);
  secretKey64.set(params.tonPublicKey, 32);

  const contract = WalletContractV4.create({ workchain: 0, publicKey: Buffer.from(params.tonPublicKey) });
  const internalMsgs = params.messages.map((m) =>
    internal({
      to: m.to.trim(),
      value: BigInt(m.value || '0'),
      bounce: m.bounce ?? false,
      body: m.body ? Cell.fromBase64(m.body) : undefined,
    })
  );

  const bodyCell = contract.createTransfer({
    seqno: params.seqno,
    timeout: Math.floor(Date.now() / 1000) + 180,
    secretKey: Buffer.from(secretKey64),
    sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
    messages: internalMsgs,
  });

  const extMsg = external({
    to: contract.address,
    init: params.seqno === 0 ? contract.init : undefined,
    body: bodyCell,
  });
  const boc = beginCell().store(storeMessage(extMsg)).endCell().toBoc();
  return boc.toString('base64');
}

/** Sign a Relay-constructed Bitcoin BIP-174 PSBT locally with the user's SegWit private key */
export function signBitcoinPsbtHex(params: { privateKeyHex: string; psbtHex: string }): string {
  const privBytes = hex.decode(params.privateKeyHex.replace(/^0x/i, ''));
  const psbtBytes = hex.decode(params.psbtHex.replace(/^0x/i, ''));
  const tx = btc.Transaction.fromPSBT(psbtBytes, {
    allowUnknownInputs: true,
    allowUnknownOutputs: true,
  });
  tx.sign(privBytes);
  tx.finalize();
  return hex.encode(tx.extract());
}

/** Sign Relay-constructed Solana instructions (v0 VersionedTransaction with optional Address Lookup Tables) */
export function signSolanaRelayInstructions(params: {
  secretKey: Uint8Array;
  recentBlockhash: string;
  instructions: Array<{
    programId: string;
    keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
    data: string;
  }>;
  lookupTableAccounts?: Array<{ address: string; dataBase64: string }>;
}): string {
  const kp = SolKeypair.fromSecretKey(params.secretKey);
  const solInstructions = params.instructions.map((ix) => {
    const cleanHex = String(ix.data || '').replace(/^0x/i, '');
    const dataBuf = cleanHex ? Buffer.from(cleanHex, 'hex') : Buffer.alloc(0);
    return new TransactionInstruction({
      programId: new SolPublicKey(ix.programId),
      keys: (ix.keys || []).map((k) => ({
        pubkey: new SolPublicKey(k.pubkey),
        isSigner: !!k.isSigner,
        isWritable: !!k.isWritable,
      })),
      data: dataBuf,
    });
  });

  const altAccounts: AddressLookupTableAccount[] = [];
  for (const item of params.lookupTableAccounts || []) {
    if (!item.address || !item.dataBase64) continue;
    try {
      const state = AddressLookupTableAccount.deserialize(Buffer.from(item.dataBase64, 'base64'));
      altAccounts.push(
        new AddressLookupTableAccount({
          key: new SolPublicKey(item.address),
          state,
        })
      );
    } catch {
      // ignore malformed ALT
    }
  }

  const msgV0 = new TransactionMessage({
    payerKey: kp.publicKey,
    recentBlockhash: params.recentBlockhash,
    instructions: solInstructions,
  }).compileToV0Message(altAccounts.length ? altAccounts : undefined);

  const vtx = new VersionedTransaction(msgV0);
  vtx.sign([kp]);
  return Buffer.from(vtx.serialize()).toString('base64');
}

export function isValidAddress(chainKey: string, kind: string, addr: string): boolean {
  const a = (addr || '').trim();
  if (!a) return false;
  if (kind === 'evm') return ethers.isAddress(a);
  if (chainKey === 'Bitcoin') return /^(bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(a);
  if (chainKey === 'Litecoin') return /^(ltc1[a-zA-HJ-NP-Z0-9]{25,62}|[LM3][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(a);
  if (kind === 'doge') return /^D[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}$/.test(a);
  if (kind === 'ton') {
    try {
      TonAddress.parse(a);
      return true;
    } catch {
      return false;
    }
  }
  if (kind === 'tron') return /^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(a);
  if (kind === 'solana') {
    try {
      return base58.decode(a).length === 32;
    } catch {
      return false;
    }
  }
  if (kind === 'monero') {
    return /^([48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}|4[0-9AB][1-9A-HJ-NP-Za-km-z]{104})$/.test(a);
  }
  if (kind === 'zcash') {
    return /^((t1|t3)[1-9A-HJ-NP-Za-km-z]{33}|zs1[a-z0-9]{75}|u1[a-z0-9]{100,250})$/.test(a);
  }
  if (kind === 'dash') return /^[X7][1-9A-HJ-NP-Za-km-z]{33}$/.test(a);
  if (kind === 'firo') return /^[aZ34][1-9A-HJ-NP-Za-km-z]{33}$/.test(a);
  if (kind === 'secret') return /^secret1[a-z0-9]{38}$/.test(a);
  if (kind === 'pivx') return /^D[1-9A-HJ-NP-Za-km-z]{33}$/.test(a);
  return false;
}
