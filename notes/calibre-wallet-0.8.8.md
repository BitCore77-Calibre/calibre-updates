# CALIBRE Wallet 0.8.8 (test networks)

Released 23 Dec 2026. Built from calibre-wallet commit 2f8cbeb. Test networks only; CLX has no value.

## New

- **Every application in view.** Explore always shows AGORIX, NEBULA, Stake, Governance and the MBM DEX, also with Real
  coins on, where they open only to look at. AGORIX has its own card.
- **NEBULA** is in the menu, under Governance.
- **Upgrade button.** When there is an update, the wallet shows "Upgrade" at the top and a small window in the lower
  right corner. Pressing it shows a bar with the real download progress; if it does not finish, the window says why and
  offers "Try again". You will see it with the update after this one.

## Security

- The update window never lies over a payment, a signature, a cancel question or a help window.
- The checks of an update are unchanged: the signed list, the exact size, the SHA-256 and your computer's password.

## Not finished yet

- MBM DEX, Stake, NEBULA and Governance may still show "Connect wallet"; connecting by itself comes with their own
  updates.

## Install

Open the wallet and press **Update now**. (Manual install, if ever needed:
`sudo apt install ./calibre-wallet_0.8.8_amd64.deb`.)

SHA-256: `e8975cbe030991399aa2d69bdce7ae9fdb018922333339f7f7a0424651778994` (103,569,328 bytes).
