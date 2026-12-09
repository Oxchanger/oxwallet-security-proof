/**
 * OxWallet Non-Custodial Perpetuals & Margin Trading Engine
 * Powered by Hyperliquid L1 + Builder Codes (100% Client-Side EIP-712 Signing)
 *
 * Security Guarantee:
 *   - User EVM private keys NEVER leave the browser/device.
 *   - Every order, leverage change, margin adjustment, builder approval, and withdrawal
 *     is signed locally with ethers.Wallet + @nktkas/hyperliquid.
 *   - Requests route through OxWallet's geo-resilient /v1/wallet/perps proxy with automatic
 *     fallback to direct api.hyperliquid.xyz if the proxy is unavailable.
 */

import { ethers } from 'ethers';
import { HttpTransport, InfoClient, ExchangeClient } from '@nktkas/hyperliquid';
import { formatPrice, formatSize } from '@nktkas/hyperliquid/utils';
import { walletApi } from './api';

export interface PerpsBuilderConfig {
  address: string;
  feeTenthsBps: number; // e.g., 50 = 5 bps = 0.05%
  feeBps: number;
  feePct: string;
  maxApproveFeeRate: string; // e.g., "0.1%"
  active: boolean; // true once builder address holds >= 100 USDC equity on Hyperliquid
  accountValueUsd: number;
  minBuilderEquityUsdc: number;
}

export interface PerpsBridgeConfig {
  chain: string;
  chainId: number;
  usdcContract: string;
  usdcDecimals: number;
  bridgeContract: string;
  minDepositUsdc: number;
  withdrawFeeUsdc: number;
}

export interface PerpsRuntimeConfig {
  enabled: boolean;
  engine: 'hyperliquid';
  network: 'mainnet' | 'testnet';
  isTestnet: boolean;
  proxyBase: string;
  directApiUrl: string;
  builder: PerpsBuilderConfig;
  bridge: PerpsBridgeConfig;
}

export interface PerpMarket {
  assetIndex: number;
  coin: string;
  maxLeverage: number;
  szDecimals: number;
  markPx: number;
  midPx: number;
  oraclePx: number;
  prevDayPx: number;
  change24hPct: number;
  fundingRate1h: number;
  fundingRate8h: number;
  openInterestUsd: number;
  volume24hUsd: number;
}

export interface PerpPosition {
  coin: string;
  assetIndex: number;
  side: 'LONG' | 'SHORT';
  size: number; // absolute size in base units
  signedSize: number;
  entryPx: number;
  markPx: number;
  positionValue: number;
  unrealizedPnl: number;
  roePct: number;
  liquidationPx: number | null;
  marginUsed: number;
  leverage: number;
  isCross: boolean;
}

export interface PerpOpenOrder {
  oid: number;
  coin: string;
  assetIndex: number;
  side: 'LONG' | 'SHORT';
  limitPx: number;
  triggerPx: number | null;
  size: number;
  origSize: number;
  reduceOnly: boolean;
  isTrigger: boolean;
  orderType: string;
  timestamp: number;
}

export interface PerpFill {
  coin: string;
  side: 'BUY' | 'SELL';
  px: number;
  sz: number;
  closedPnl: number;
  fee: number;
  dir: string;
  time: number;
  hash: string;
}

export interface PerpAccountState {
  accountValue: number;
  totalMarginUsed: number;
  totalNtlPos: number;
  withdrawable: number;
  marginRatioPct: number;
  positions: PerpPosition[];
  openOrders: PerpOpenOrder[];
  recentFills: PerpFill[];
}

export interface PerpCandle {
  t: number;
  o: number;
  h: number;
  l: number;
  c: number;
  v: number;
}

export interface PerpOrderBook {
  bids: { px: number; sz: number; total: number }[];
  asks: { px: number; sz: number; total: number }[];
  spreadUsd: number;
  spreadPct: number;
  buyPressurePct: number;
}

const DEFAULT_FALLBACK_CONFIG: PerpsRuntimeConfig = {
  enabled: true,
  engine: 'hyperliquid',
  network: 'mainnet',
  isTestnet: false,
  proxyBase: '/v1/wallet/perps',
  directApiUrl: 'https://api.hyperliquid.xyz',
  builder: {
    address: '0x8c4E74dB5B6077d36D2844A47C179dE130B889E3',
    feeTenthsBps: 50,
    feeBps: 5,
    feePct: '0.05%',
    maxApproveFeeRate: '0.1%',
    active: false,
    accountValueUsd: 0,
    minBuilderEquityUsdc: 100,
  },
  bridge: {
    chain: 'Arbitrum',
    chainId: 42161,
    usdcContract: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
    usdcDecimals: 6,
    bridgeContract: '0x2Df1c51E09aECF9cacB7bc98cb1742757f163dF7',
    minDepositUsdc: 5,
    withdrawFeeUsdc: 1,
  },
};

function resolveProxyApiUrl(cfg: PerpsRuntimeConfig): string {
  const apiBase = String((import.meta as any)?.env?.VITE_API_BASE || '').trim().replace(/\/+$/, '');
  const proxyPath = (cfg.proxyBase || '/v1/wallet/perps').replace(/\/+$/, '');
  if (apiBase) {
    return `${apiBase}${proxyPath}/`;
  }
  if (typeof window !== 'undefined' && window.location?.origin && window.location.origin.startsWith('http')) {
    return `${window.location.origin}${proxyPath}/`;
  }
  return cfg.directApiUrl;
}

let _useDirectFallback = false;

function createTransport(cfg: PerpsRuntimeConfig, forceDirect = false): HttpTransport {
  const apiUrl = forceDirect || _useDirectFallback ? cfg.directApiUrl : resolveProxyApiUrl(cfg);
  return new HttpTransport({
    isTestnet: cfg.isTestnet,
    apiUrl,
    timeout: 14_000,
  });
}

async function withInfoFallback<T>(cfg: PerpsRuntimeConfig, fn: (info: InfoClient) => Promise<T>): Promise<T> {
  try {
    const info = new InfoClient({ transport: createTransport(cfg) });
    return await fn(info);
  } catch (err) {
    if (!_useDirectFallback) {
      try {
        const directInfo = new InfoClient({ transport: createTransport(cfg, true) });
        const res = await fn(directInfo);
        _useDirectFallback = true;
        return res;
      } catch {
        throw err;
      }
    }
    throw err;
  }
}

function createExchange(evmPrivateKey: string, cfg: PerpsRuntimeConfig): ExchangeClient {
  const pk = evmPrivateKey.startsWith('0x') ? evmPrivateKey : `0x${evmPrivateKey}`;
  const signer = new ethers.Wallet(pk);
  const transport = createTransport(cfg);
  return new ExchangeClient({
    transport,
    wallet: signer,
  });
}

export async function loadPerpsConfig(): Promise<PerpsRuntimeConfig> {
  try {
    const res = await walletApi.perpsConfig();
    if (res && res.ok) {
      return {
        ...DEFAULT_FALLBACK_CONFIG,
        ...res,
        builder: { ...DEFAULT_FALLBACK_CONFIG.builder, ...(res.builder || {}) },
        bridge: { ...DEFAULT_FALLBACK_CONFIG.bridge, ...(res.bridge || {}) },
      };
    }
  } catch {
    // Fallback to direct mainnet config if backend endpoint unavailable
    _useDirectFallback = true;
  }
  return { ...DEFAULT_FALLBACK_CONFIG };
}

export async function fetchPerpsMarkets(cfg: PerpsRuntimeConfig): Promise<PerpMarket[]> {
  const res: any = await withInfoFallback(cfg, (info) => info.metaAndAssetCtxs());
  const meta = res?.[0];
  const ctxs = res?.[1];
  if (!meta?.universe || !Array.isArray(ctxs)) return [];

  const markets: PerpMarket[] = [];
  for (let i = 0; i < meta.universe.length; i++) {
    const u = meta.universe[i];
    const c = ctxs[i];
    if (!u || !c || u.isDelisted) continue;
    const markPx = Number(c.markPx || 0);
    const midPx = Number(c.midPx || markPx || 0);
    const oraclePx = Number(c.oraclePx || markPx || 0);
    const prevDayPx = Number(c.prevDayPx || markPx || 0);
    const change24hPct = prevDayPx > 0 ? ((markPx - prevDayPx) / prevDayPx) * 100 : 0;
    const fundingRate1h = Number(c.funding || 0) * 100; // in %
    const openInterest = Number(c.openInterest || 0);
    const volume24hUsd = Number(c.dayNtlVlm || 0);
    if (markPx <= 0) continue;

    markets.push({
      assetIndex: i,
      coin: String(u.name),
      maxLeverage: Number(u.maxLeverage || 20),
      szDecimals: Number(u.szDecimals ?? 3),
      markPx,
      midPx,
      oraclePx,
      prevDayPx,
      change24hPct,
      fundingRate1h,
      fundingRate8h: fundingRate1h * 8,
      openInterestUsd: openInterest * markPx,
      volume24hUsd,
    });
  }

  // Sort by 24h trading volume descending (BTC, ETH, SOL, HYPE, etc. at top)
  markets.sort((a, b) => b.volume24hUsd - a.volume24hUsd);
  return markets;
}

export async function fetchPerpsAccount(
  userAddress: string,
  marketsByCoin: Map<string, PerpMarket>,
  cfg: PerpsRuntimeConfig
): Promise<PerpAccountState> {
  const user = userAddress as `0x${string}`;
  const [state, orders, fills]: any[] = await Promise.all([
    withInfoFallback(cfg, (info) => info.clearinghouseState({ user })),
    withInfoFallback(cfg, (info) => info.frontendOpenOrders({ user })).catch(() => []),
    withInfoFallback(cfg, (info) => info.userFills({ user })).catch(() => []),
  ]);

  const ms = state?.marginSummary || state?.crossMarginSummary || {};
  const accountValue = Number(ms.accountValue || 0);
  const totalMarginUsed = Number(ms.totalMarginUsed || 0);
  const totalNtlPos = Number(ms.totalNtlPos || 0);
  const withdrawable = Number(state?.withdrawable || 0);
  const marginRatioPct = accountValue > 0 ? (totalMarginUsed / accountValue) * 100 : 0;

  const positions: PerpPosition[] = [];
  for (const ap of state?.assetPositions || []) {
    const p = ap?.position;
    if (!p) continue;
    const szi = Number(p.szi || 0);
    if (Math.abs(szi) < 1e-12) continue;
    const coin = String(p.coin || '');
    const mkt = marketsByCoin.get(coin);
    const entryPx = Number(p.entryPx || 0);
    const markPx = mkt?.markPx || (Math.abs(szi) > 0 ? Number(p.positionValue || 0) / Math.abs(szi) : entryPx);
    const positionValue = Math.abs(Number(p.positionValue || szi * markPx));
    const unrealizedPnl = Number(p.unrealizedPnl || 0);
    const marginUsed = Number(p.marginUsed || 0);
    const roePct = Number(p.returnOnEquity || 0) * 100;
    const liqRaw = p.liquidationPx != null ? Number(p.liquidationPx) : null;
    const levObj = p.leverage || {};

    positions.push({
      coin,
      assetIndex: mkt?.assetIndex ?? 0,
      side: szi > 0 ? 'LONG' : 'SHORT',
      size: Math.abs(szi),
      signedSize: szi,
      entryPx,
      markPx,
      positionValue,
      unrealizedPnl,
      roePct,
      liquidationPx: liqRaw && liqRaw > 0 ? liqRaw : null,
      marginUsed,
      leverage: Number(levObj.value || 1),
      isCross: String(levObj.type || 'cross').toLowerCase() === 'cross',
    });
  }

  const openOrders: PerpOpenOrder[] = (Array.isArray(orders) ? orders : []).map((o: any) => {
    const coin = String(o.coin || '');
    const mkt = marketsByCoin.get(coin);
    return {
      oid: Number(o.oid),
      coin,
      assetIndex: mkt?.assetIndex ?? 0,
      side: String(o.side).toUpperCase() === 'B' ? 'LONG' : 'SHORT',
      limitPx: Number(o.limitPx || 0),
      triggerPx: o.triggerPx ? Number(o.triggerPx) : null,
      size: Number(o.sz || 0),
      origSize: Number(o.origSz || o.sz || 0),
      reduceOnly: Boolean(o.reduceOnly),
      isTrigger: Boolean(o.isTrigger),
      orderType: String(o.orderType || (o.isTrigger ? 'Trigger' : 'Limit')),
      timestamp: Number(o.timestamp || 0),
    };
  });

  const recentFills: PerpFill[] = (Array.isArray(fills) ? fills.slice(0, 30) : []).map((f: any) => ({
    coin: String(f.coin || ''),
    side: String(f.side).toUpperCase() === 'B' ? 'BUY' : 'SELL',
    px: Number(f.px || 0),
    sz: Number(f.sz || 0),
    closedPnl: Number(f.closedPnl || 0),
    fee: Number(f.fee || 0),
    dir: String(f.dir || ''),
    time: Number(f.time || 0),
    hash: String(f.hash || ''),
  }));

  return {
    accountValue,
    totalMarginUsed,
    totalNtlPos,
    withdrawable,
    marginRatioPct,
    positions,
    openOrders,
    recentFills,
  };
}

const INTERVAL_MS: Record<string, number> = {
  '5m': 5 * 60_000,
  '15m': 15 * 60_000,
  '1h': 60 * 60_000,
  '4h': 4 * 60 * 60_000,
  '1d': 24 * 60 * 60_000,
};

export async function fetchPerpsCandles(
  coin: string,
  interval: '5m' | '15m' | '1h' | '4h' | '1d',
  limit = 60,
  cfg: PerpsRuntimeConfig
): Promise<PerpCandle[]> {
  const endTime = Date.now();
  const startTime = endTime - (INTERVAL_MS[interval] || 3_600_000) * limit;
  const rows: any[] = await withInfoFallback(cfg, (info) =>
    info.candleSnapshot({ coin, interval, startTime, endTime })
  );
  if (!Array.isArray(rows)) return [];
  return rows.map((r) => ({
    t: Number(r.t),
    o: Number(r.o),
    h: Number(r.h),
    l: Number(r.l),
    c: Number(r.c),
    v: Number(r.v || 0),
  }));
}

export async function fetchPerpsOrderBook(coin: string, cfg: PerpsRuntimeConfig): Promise<PerpOrderBook> {
  const book: any = await withInfoFallback(cfg, (info) => info.l2Book({ coin }));
  const rawBids = book?.levels?.[0] || [];
  const rawAsks = book?.levels?.[1] || [];

  let bidCum = 0;
  const bids = rawBids.slice(0, 6).map((lv: any) => {
    const px = Number(lv.px || 0);
    const sz = Number(lv.sz || 0);
    bidCum += sz;
    return { px, sz, total: bidCum };
  });

  let askCum = 0;
  const asks = rawAsks.slice(0, 6).map((lv: any) => {
    const px = Number(lv.px || 0);
    const sz = Number(lv.sz || 0);
    askCum += sz;
    return { px, sz, total: askCum };
  });

  const bestBid = bids[0]?.px || 0;
  const bestAsk = asks[0]?.px || 0;
  const spreadUsd = bestAsk > 0 && bestBid > 0 ? bestAsk - bestBid : 0;
  const spreadPct = bestBid > 0 ? (spreadUsd / bestBid) * 100 : 0;
  const buyPressurePct = bidCum + askCum > 0 ? (bidCum / (bidCum + askCum)) * 100 : 50;

  return { bids, asks, spreadUsd, spreadPct, buyPressurePct };
}

/** Returns currently approved max builder fee in tenths of a basis point (e.g., 100 = 0.1%). */
export async function fetchApprovedBuilderFeeTenthsBps(
  userAddress: string,
  builderAddress: string,
  cfg: PerpsRuntimeConfig
): Promise<number> {
  if (!builderAddress || !builderAddress.startsWith('0x')) return 0;
  try {
    const res: any = await withInfoFallback(cfg, (info) =>
      info.maxBuilderFee({
        user: userAddress as `0x${string}`,
        builder: builderAddress as `0x${string}`,
      })
    );
    return Number(res || 0);
  } catch {
    return 0;
  }
}

export async function approveOxBuilderFee(evmPrivateKey: string, cfg: PerpsRuntimeConfig): Promise<void> {
  const exchange = createExchange(evmPrivateKey, cfg);
  await exchange.approveBuilderFee({
    builder: cfg.builder.address.toLowerCase() as `0x${string}`,
    maxFeeRate: cfg.builder.maxApproveFeeRate,
  });
}

export async function setMarketLeverage(
  evmPrivateKey: string,
  assetIndex: number,
  leverage: number,
  isCross: boolean,
  cfg: PerpsRuntimeConfig
): Promise<void> {
  const exchange = createExchange(evmPrivateKey, cfg);
  await exchange.updateLeverage({
    asset: assetIndex,
    isCross,
    leverage: Math.max(1, Math.round(leverage)),
  });
}

export interface PlacePerpOrderParams {
  market: PerpMarket;
  side: 'LONG' | 'SHORT';
  orderType: 'MARKET' | 'LIMIT';
  sizeBase: number;
  limitPrice?: number;
  leverage: number;
  isCross: boolean;
  reduceOnly?: boolean;
  takeProfitPx?: number | null;
  stopLossPx?: number | null;
  slippagePct?: number; // default 1.5% for market IOC fill protection
  attachBuilder?: boolean;
}

export async function placePerpOrder(
  evmPrivateKey: string,
  params: PlacePerpOrderParams,
  cfg: PerpsRuntimeConfig
): Promise<{ status: string; fillPx?: string; fillSz?: string; oid?: number; raw: any }> {
  const exchange = createExchange(evmPrivateKey, cfg);
  const { market, side, orderType, sizeBase, leverage, isCross } = params;
  const isBuy = side === 'LONG';
  const szDecimals = market.szDecimals;

  // 1. Update leverage & margin mode on-chain before opening non-reduce-only positions
  if (!params.reduceOnly) {
    await exchange.updateLeverage({
      asset: market.assetIndex,
      isCross,
      leverage: Math.min(market.maxLeverage, Math.max(1, Math.round(leverage))),
    });
  }

  // 2. Format size & execution price per Hyperliquid tick/lot rules
  const formattedSize = formatSize(sizeBase, szDecimals);
  const slippage = (params.slippagePct ?? 1.5) / 100;
  const rawExecPx =
    orderType === 'MARKET'
      ? market.markPx * (isBuy ? 1 + slippage : 1 - slippage)
      : Number(params.limitPrice || market.markPx);
  const formattedPrice = formatPrice(rawExecPx, szDecimals, 'perp');

  const orders: any[] = [
    {
      a: market.assetIndex,
      b: isBuy,
      p: formattedPrice,
      s: formattedSize,
      r: Boolean(params.reduceOnly),
      t: {
        limit: {
          tif: orderType === 'MARKET' ? 'FrontendMarket' : 'Gtc',
        },
      },
    },
  ];

  let grouping: 'na' | 'normalTpsl' = 'na';

  // Optional Take Profit trigger order
  if (!params.reduceOnly && params.takeProfitPx && params.takeProfitPx > 0) {
    const tpStr = formatPrice(params.takeProfitPx, szDecimals, 'perp');
    orders.push({
      a: market.assetIndex,
      b: !isBuy,
      p: tpStr,
      s: formattedSize,
      r: true,
      t: {
        trigger: {
          isMarket: true,
          triggerPx: tpStr,
          tpsl: 'tp',
        },
      },
    });
    grouping = 'normalTpsl';
  }

  // Optional Stop Loss trigger order
  if (!params.reduceOnly && params.stopLossPx && params.stopLossPx > 0) {
    const slStr = formatPrice(params.stopLossPx, szDecimals, 'perp');
    orders.push({
      a: market.assetIndex,
      b: !isBuy,
      p: slStr,
      s: formattedSize,
      r: true,
      t: {
        trigger: {
          isMarket: true,
          triggerPx: slStr,
          tpsl: 'sl',
        },
      },
    });
    grouping = 'normalTpsl';
  }

  const orderReq: any = {
    orders,
    grouping,
  };

  if (params.attachBuilder && cfg.builder.active && cfg.builder.feeTenthsBps > 0 && cfg.builder.address) {
    orderReq.builder = {
      b: cfg.builder.address.toLowerCase(),
      f: Math.min(100, Math.max(1, Math.round(cfg.builder.feeTenthsBps))),
    };
  }

  const res: any = await exchange.order(orderReq);
  const firstStatus = res?.response?.data?.statuses?.[0];
  if (firstStatus?.filled) {
    return {
      status: 'FILLED',
      fillPx: firstStatus.filled.avgPx,
      fillSz: firstStatus.filled.totalSz,
      oid: firstStatus.filled.oid,
      raw: res,
    };
  }
  if (firstStatus?.resting) {
    return {
      status: 'RESTING',
      oid: firstStatus.resting.oid,
      raw: res,
    };
  }
  return { status: 'SUBMITTED', raw: res };
}

export async function closePerpPosition(
  evmPrivateKey: string,
  pos: PerpPosition,
  market: PerpMarket,
  closeRatio = 1.0,
  attachBuilder = false,
  cfg: PerpsRuntimeConfig
): Promise<{ status: string; fillPx?: string; fillSz?: string }> {
  const closeSide: 'LONG' | 'SHORT' = pos.side === 'LONG' ? 'SHORT' : 'LONG';
  const sizeToClose = pos.size * Math.min(1, Math.max(0.05, closeRatio));
  const res = await placePerpOrder(
    evmPrivateKey,
    {
      market,
      side: closeSide,
      orderType: 'MARKET',
      sizeBase: sizeToClose,
      leverage: pos.leverage,
      isCross: pos.isCross,
      reduceOnly: true,
      slippagePct: 2.5,
      attachBuilder,
    },
    cfg
  );
  return { status: res.status, fillPx: res.fillPx, fillSz: res.fillSz };
}

export async function cancelPerpOrder(
  evmPrivateKey: string,
  assetIndex: number,
  oid: number,
  cfg: PerpsRuntimeConfig
): Promise<void> {
  const exchange = createExchange(evmPrivateKey, cfg);
  await exchange.cancel({ cancels: [{ a: assetIndex, o: oid }] });
}

export async function adjustIsolatedMargin(
  evmPrivateKey: string,
  assetIndex: number,
  isLong: boolean,
  deltaUsdc: number,
  cfg: PerpsRuntimeConfig
): Promise<void> {
  const exchange = createExchange(evmPrivateKey, cfg);
  await exchange.updateIsolatedMargin({
    asset: assetIndex,
    isBuy: isLong,
    ntli: Math.round(deltaUsdc * 1_000_000),
  });
}

export async function withdrawPerpUsdc(
  evmPrivateKey: string,
  destinationAddress: string,
  amountUsdc: number,
  cfg: PerpsRuntimeConfig
): Promise<void> {
  const exchange = createExchange(evmPrivateKey, cfg);
  await exchange.withdraw3({
    destination: destinationAddress as `0x${string}`,
    amount: amountUsdc.toFixed(2).replace(/\.?0+$/, ''),
  });
}

/**
 * Execute an instant, gasless, non-custodial withdrawal from Hyperliquid Perps (1337)
 * directly to ANY coin (BTC, SOL, TON, ETH, BNB, POL, TRX, USDT, USDC, etc.) via Relay.
 *
 * Security: 100% client-side EIP-712 signing. Private key never leaves the browser.
 *   1) Signs RelayNonceMapping EIP-712 message -> POST /v1/wallet/perps/relay-authorize
 *   2) Signs HyperliquidTransaction:SendAsset EIP-712 action with Relay's exact nonce -> POST /v1/wallet/perps/exchange
 */
export async function executeRelayHyperliquidWithdraw(
  evmPrivateKey: string,
  quote: {
    authorizeStep?: {
      sign: { domain: any; types: any; value: any; primaryType?: string };
      post: { endpoint: string; body: Record<string, any> };
    } | null;
    sendAssetStep: {
      action: { type: string; parameters: Record<string, any> };
      nonce: number;
      eip712Types: Record<string, Array<{ name: string; type: string }>>;
      eip712PrimaryType?: string;
    };
  },
  cfg: PerpsRuntimeConfig
): Promise<{ ok: boolean; hlResponse: any }> {
  const pk = evmPrivateKey.startsWith('0x') ? evmPrivateKey : `0x${evmPrivateKey}`;
  const signer = new ethers.Wallet(pk);

  // Step 1: Authorize Relay nonce mapping (maps Hyperliquid sendAsset nonce to Relay intent)
  if (quote.authorizeStep?.sign && quote.authorizeStep?.post) {
    const { domain, types, value } = quote.authorizeStep.sign;
    const cleanTypes = { ...types };
    delete cleanTypes.EIP712Domain;
    const authSig = await signer.signTypedData(domain, cleanTypes, value);
    await walletApi.perpsRelayAuthorize({
      endpoint: quote.authorizeStep.post.endpoint || '/authorize',
      signature: authSig,
      body: quote.authorizeStep.post.body || {},
    });
  }

  // Step 2: Sign Hyperliquid User-Signed EIP-712 SendAsset action with exact Relay nonce
  const params = quote.sendAssetStep.action?.parameters || {};
  const nonce = Number(quote.sendAssetStep.nonce || params.nonce);
  const sigChainIdHex = cfg.isTestnet ? '0x66eee' : '0xa4b1'; // Arbitrum Sepolia / Arbitrum One
  const sigChainIdNum = parseInt(sigChainIdHex, 16);

  const action = {
    type: 'sendAsset',
    signatureChainId: sigChainIdHex,
    hyperliquidChain: params.hyperliquidChain || (cfg.isTestnet ? 'Testnet' : 'Mainnet'),
    destination: String(params.destination || ''),
    sourceDex: String(params.sourceDex ?? ''),
    destinationDex: String(params.destinationDex ?? ''),
    token: String(params.token || ''),
    amount: String(params.amount || ''),
    fromSubAccount: String(params.fromSubAccount ?? ''),
    nonce,
  };

  const eip712Types = quote.sendAssetStep.eip712Types || {
    'HyperliquidTransaction:SendAsset': [
      { name: 'hyperliquidChain', type: 'string' },
      { name: 'destination', type: 'string' },
      { name: 'sourceDex', type: 'string' },
      { name: 'destinationDex', type: 'string' },
      { name: 'token', type: 'string' },
      { name: 'amount', type: 'string' },
      { name: 'fromSubAccount', type: 'string' },
      { name: 'nonce', type: 'uint64' },
    ],
  };

  const rawSig = await signer.signTypedData(
    {
      name: 'HyperliquidSignTransaction',
      version: '1',
      chainId: sigChainIdNum,
      verifyingContract: '0x0000000000000000000000000000000000000000',
    },
    eip712Types,
    action
  );
  const parsed = ethers.Signature.from(rawSig);
  const payload = {
    action,
    nonce,
    signature: {
      r: parsed.r,
      s: parsed.s,
      v: parsed.v,
    },
  };

  // Submit through OxWallet geo-resilient /v1/wallet/perps/exchange proxy with direct fallback
  const proxyUrl = `${resolveProxyApiUrl(cfg)}exchange`;
  const directUrl = `${cfg.directApiUrl.replace(/\/+$/, '')}/exchange`;
  const postExchange = async (url: string) => {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data?.response || data?.error || `Hyperliquid exchange error (${res.status})`);
    }
    return data;
  };

  let hlRes: any;
  try {
    hlRes = await postExchange(_useDirectFallback ? directUrl : proxyUrl);
  } catch (err) {
    if (!_useDirectFallback) {
      hlRes = await postExchange(directUrl);
    } else {
      throw err;
    }
  }

  if (hlRes?.status === 'err') {
    throw new Error(typeof hlRes.response === 'string' ? hlRes.response : JSON.stringify(hlRes.response));
  }
  return { ok: true, hlResponse: hlRes };
}

/** Smart number formatter for crypto prices of any scale (BTC $95,000 down to PEPE $0.000012). */
export function fmtPerpPrice(px: number): string {
  if (!Number.isFinite(px) || px <= 0) return '0';
  if (px >= 10000) return px.toLocaleString('en-US', { maximumFractionDigits: 1 });
  if (px >= 100) return px.toLocaleString('en-US', { maximumFractionDigits: 2 });
  if (px >= 1) return px.toLocaleString('en-US', { maximumFractionDigits: 4 });
  if (px >= 0.01) return px.toLocaleString('en-US', { maximumFractionDigits: 5 });
  return px.toLocaleString('en-US', { maximumFractionDigits: 7 });
}

export function fmtCompactUsd(val: number): string {
  if (!Number.isFinite(val)) return '$0';
  const abs = Math.abs(val);
  const sign = val < 0 ? '-' : '';
  if (abs >= 1e9) return `${sign}$${(abs / 1e9).toFixed(2)}B`;
  if (abs >= 1e6) return `${sign}$${(abs / 1e6).toFixed(2)}M`;
  if (abs >= 1e3) return `${sign}$${(abs / 1e3).toFixed(1)}K`;
  return `${sign}$${abs.toFixed(2)}`;
}
