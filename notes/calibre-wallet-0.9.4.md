# CALIBRE Wallet 0.9.4 (test networks)

Released 28 Dec 2026. Built from calibre-wallet commit f3be0e1. Test networks only; CLX has no value. This version also
brings the changes of 0.9.3, which was not released on its own.

## New

- **A site's request opens in a small wallet window on top of the site.** Enter your password if the wallet is locked,
  look at the request, then approve or reject it. The window goes away by itself and you are back in the site.
  "Open the full wallet" shows everything. The window approves nothing by itself.
- **A tick before a signature that can move real money.** A permit, an order, or data the wallet cannot read is signed
  only after you tick that you understand it. Signing in to a site with a readable message is as before.

## Install

Open the wallet and press **Upgrade**. (Manual install, if ever needed:
`sudo apt install ./calibre-wallet_0.9.4_amd64.deb`.)

SHA-256: `3be1da00cb44b04388d7d76ca6de4f698bb36e615f593728a659581cab916fac` (103,739,148 bytes).
