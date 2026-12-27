# CALIBRE Wallet 0.9.1 (test networks)

Released 27 Dec 2026. Built from calibre-wallet commit c5f3731. Test networks only; CLX has no value.

## New

- **CALIBRE's applications inside the wallet are connected with Real coins too**, when they run on this computer:
  no Connect step. Every payment and signature is shown on the wallet's own review screen and needs your
  confirmation.
- **Safer reviews:** with Real coins the wallet itself asks for the "real money" confirmation before a payment; a
  review of a message says that a signed message is valid on every network; a sign-in message for another site,
  with another scheme ("https" for an "http" page) or with hidden characters in it is not signed.
- **Safer records:** a list of sent payments that cannot be read is never replaced by an empty one, and no payment
  that is written in it goes out until it can be read.
- **The bar names the network's chain:** "CALIBRE TESTNET".

## Install

Open the wallet and press **Upgrade**. (Manual install, if ever needed:
`sudo apt install ./calibre-wallet_0.9.1_amd64.deb`.)

SHA-256: `048b58efb70212bd801ef23b4937143997d9d1e3059c7285fd22ef2449081169` (103,715,626 bytes).
