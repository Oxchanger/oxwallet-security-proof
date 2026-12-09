# OxWallet — Public Client-Side Security & Cryptography Proof

**Live App:** [https://oxwallet.app](https://oxwallet.app) • **OxPay Gateway:** [https://oxwallet.app/oxpay](https://oxwallet.app/oxpay) • **WooCommerce Plugin:** [Oxchanger/oxpay-woocommerce](https://github.com/Oxchanger/oxpay-woocommerce) • **Telegram Mini App:** [@OxWalletAppBot](https://t.me/OxWalletAppBot/wallet) • **Security Page:** [https://oxwallet.app/security](https://oxwallet.app/security)

This repository publishes the exact client-side cryptographic modules running in **OxWallet** so anyone can independently audit and verify our **100% Non-Custodial** guarantees.

## Audited Client Modules (`src/wallet/`)

| File | Cryptographic Responsibility |
|---|---|
| `src/wallet/crypto.ts` | Client-side BIP39 12-word mnemonic generation (`@scure/bip39`), BIP32/SLIP-0010 HD key derivation across 30+ chains (BTC, ETH/EVMs, TON, SOL, TRON, LTC, DOGE, Monero XMR, Zcash ZEC, Dash, Firo, Secret, PIVX, Oasis), and local raw transaction signing. |
| `src/wallet/vault.ts` | Local AES-256-GCM + PBKDF2-SHA256 vault encryption, isolated persistent backup hydration, and AndroidKeyStore hardware biometric binding. Mnemonics and PINs never leave the user's device. |
| `src/wallet/smsTransfer.ts` | **Zero-Server `#fragment` SMS / Share-Link Escrow Engine:** Generates a fresh 128-bit ephemeral HD wallet client-side per transfer and encodes the entropy (optionally encrypted with a sender-chosen PIN via PBKDF2-SHA256 + CTR + HMAC) strictly inside the URL `#claim=<code>.<secret>` fragment, which browsers never send over HTTP to any server. |
| `src/wallet/hyperliquid.ts` | Client-side EIP-712 order, leverage, margin, and withdrawal signing for Hyperliquid Perpetuals (`@nktkas/hyperliquid`). Zero KYC, zero exchange custody. |

## Verify Offline in 30 Seconds

1. Open [https://oxwallet.app](https://oxwallet.app) and open Browser DevTools → **Network** tab.
2. Enable **Offline / Airplane Mode**.
3. Tap **Create New Wallet** — OxWallet generates your BIP39 phrase and derives all multi-chain addresses with **zero network requests**.
4. Inspect outgoing network calls during sends, swaps, or Hyperliquid Perps orders: only public addresses and pre-signed raw transactions are ever transmitted.

## Transparent Fee Schedule

- **Wallet storage, Send & Receive:** `0%` (network gas only)
- **SMS / Share-Link Transfers & 500-Winner Red Packets:** `0%`
- **Cross-Chain & Privacy Swaps (incl. Monero XMR):** `1.50%`
- **P2P Escrow Marketplace:** `1.50%`
- **OxPay Crypto Payment Gateway (Non-Custodial Direct Wallet or Custodial Vault + WooCommerce Plugin):** `0.50%` flat
- **Hyperliquid Perpetuals Builder Code:** `0.05%` (5 bps)
- **Partner / Affiliate Rev-Share:** `20%–30%` of platform fees paid directly to referrers in USDT

Live JSON manifest: [https://oxwallet.app/v1/wallet/security-proof](https://oxwallet.app/v1/wallet/security-proof)

## License

MIT License — inspect, verify, and report security issues responsibly via [https://t.me/oxchangerlabs](https://t.me/oxchangerlabs).
