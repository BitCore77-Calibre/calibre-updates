# CALIBRE Wallet 0.8.0 (test networks)

Released 21 Dec 2026. Built from calibre-wallet commit 3dd31e5. Test networks only; CLX has no value.

## New

- **Update now.** From this version on, a new wallet version shows a notice with an Update now button. The wallet
  downloads the file named in this signed list, checks its size and SHA-256, and installs it (Linux .deb: the
  system asks for your computer password).
- **Desktop layout** that uses the whole screen: menu on the left, Portfolio, Tokens, Market, Explore, Activity.
- **Apps inside the wallet:** NEBULA and CALIBRE Stake open from Explore, already connected (test coins only).
- **Sign in to NEBULA** with the wallet.
- **Fees** of every CLX payment are checked against the network's own limits before signing.
- **NEBULA launchpad registration** from the site, with the deposit checked again right before signing.
- **Atomic swaps:** a sent claim is tried again while the solver's lock is open, and a swap is completed only when the
  chain itself shows the claim; default lock times 48 h (this wallet) and 24 h (the solver).

## Install

This version is installed once by hand (earlier versions have no Update now button):
`sudo apt install ./calibre-wallet_0.8.0_amd64.deb`. Later versions update from the wallet itself.

SHA-256: `0897ab6cce7af9ada97d305ae9997d0c6da28878e5feab11b0197447575de988` (101,721,940 bytes).
