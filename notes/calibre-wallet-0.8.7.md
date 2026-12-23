# CALIBRE Wallet 0.8.7 (test networks)

Released 23 Dec 2026. Built from calibre-wallet commit 8f1c609. Test networks only; CLX has no value.

## New

- **The CALIBRE applications are the wallet's own pages.** Swap and Perps are the MBM DEX, Market is AGORIX, Staking is
  CALIBRE Stake and **Governance**, new in the menu, is CALIBRE Governance: the application itself, live, inside the
  wallet's window, each with its own icon. No second window and no copied page.
- An application that is not running says so. The wallet's own swap and pages stay one press away in the bar above it.
- Using an application keeps the wallet unlocked; leaving it alone locks it as before.
- **With Real coins** the applications open only to look at: they are not connected to the wallet.

## Security

- A review is shown only after the wallet has confirmed that no application is on the screen; otherwise the request is
  refused.
- An application cannot keep the wallet unlocked by sending requests.
- es-toolkit (inside WalletConnect) updated for GHSA-mc5p-3gj7-h877.

## Not finished yet

- MBM DEX, Stake, NEBULA and Governance may still show "Connect wallet"; connecting by itself comes with their own
  updates.

## Install

Open the wallet and press **Update now**. (Manual install, if ever needed:
`sudo apt install ./calibre-wallet_0.8.7_amd64.deb`.)

SHA-256: `2e1f7341fb3b4a4923d81109ba39fa3eb228c3da56eec63e05ca7eb01b28ae2f` (103,559,392 bytes).
