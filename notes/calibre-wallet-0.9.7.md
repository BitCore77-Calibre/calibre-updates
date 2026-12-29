# CALIBRE Wallet 0.9.7 (test networks)

Released 29 Dec 2026. Built from calibre-wallet main (de7625e). Test networks only; CLX has no value.

## New

- **Smaller CLX payments with a lower network fee.** After your first payment the chain knows your public key, so the
  wallet no longer sends it in full each time.
- **A CLX payment that the network does not take ends after about an hour.** Until then the wallet keeps what it spends
  reserved, also after you close the wallet. Afterwards Activity says "Not sent".
- **"Outcome unknown".** If the wallet cannot confirm that a CLX payment was taken, it says so and sends you to
  Activity. It no longer shows "Confirm and send" again.
- When a delegation needs a payment to your own address first, the wallet shows its network fee and asks you.
- A double click can no longer send a payment before you have seen its fee.

## Before you install

After 0.9.7, do not go back to 0.9.4 or an earlier version: they cannot read a payment marked "Not sent", and CLX
payments then stop there. If you come from 0.9.4 or earlier, update CALIBRE Stake first.

## Install

Open the wallet and press **Upgrade**. (Manual install, if ever needed:
`sudo apt install ./calibre-wallet_0.9.7_amd64.deb`.)

SHA-256: `7f2578cc3f276f88777e9c1288e9db6ed31a0a4f1562738e8531e7c249e4486a` (103,761,304 bytes).
