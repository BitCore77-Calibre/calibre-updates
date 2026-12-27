# CALIBRE Wallet 0.9.2 (test networks)

Released 27 Dec 2026. Built from calibre-wallet commit d8f2064. Test networks only; CLX has no value.

## New

- **One click on a CALIBRE site can open the wallet** and show the site's request to connect. The click approves
  nothing: you confirm the connection, and every payment, in the wallet. While the wallet is locked it asks for the
  password first.
- **A repair for a damaged list of sent payments.** If that file is ever damaged, Home and Activity say so and offer
  **Repair the list**: the damaged file is kept on this device under another name and a new list starts, so you can
  send again. If a payment is still waiting on its network, wait until it shows there before you send again.
- A list that cannot be read just now is said, never shown as "nothing sent".

## Install

Open the wallet and press **Upgrade**. (Manual install, if ever needed:
`sudo apt install ./calibre-wallet_0.9.2_amd64.deb`.)

SHA-256: `90e34b701663f100fe4c2e84074fe82aa22f0b8cc57135bdb81c31f0bbb670be` (103,739,854 bytes).
