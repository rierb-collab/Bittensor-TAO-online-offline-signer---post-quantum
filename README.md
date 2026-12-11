# TAO-Signer

Air-gapped signer for **Bittensor (TAO)**, made of two programs:

| Program | Device | What it does |
|---|---|---|
| `tao-signer-offline.html` | old phone / tablet / laptop that **never goes online** | create or import a seed, store it encrypted, show the account QR, read transfers with the camera, show them in plain text and sign them |
| `tao-signer-online.html` | phone / PC with internet | add accounts by QR, balance, receive, prepare a transfer, read the signature with the camera, let the chain check it, send |

The two devices exchange **QR codes only**: no cable, no Bluetooth, no Wi-Fi. The seed never leaves the offline device.

## Getting started: three ways to set up the offline device

- **PC or laptop:** download `tao-signer-offline.html` from the [latest release](https://github.com/rierb-collab/Bittensor-TAO-online-offline-signer---post-quantum/releases/latest), copy it to the offline computer and open it. The camera works right away.
- **Android phone, install from the web:** on a phone that is still online, open **https://rierb-collab.github.io/Bittensor-TAO-online-offline-signer---post-quantum/** in Chrome → menu ⋮ → **Install app**, open the app once, then take the phone offline for good. Do this *before* creating or entering any seed. If you ever want to bring the phone back online, **uninstall the app first** as a precaution.
- **Android phone, never online:** install the app over a USB cable from your PC with `install-app-usb.ps1`. More effort, but the phone never has to go online.

Supported:
- **Classic accounts** (sr25519): same address as btcli / Polkadot.js for the same words (no derivation path).
- **Quantum-safe accounts** (ML-DSA-65, Bittensor profile 5): needs 24 words.
- **Transfers only.** The online program sends `balances.transferKeepAlive` (the account always keeps Bittensor's tiny minimum balance of 0.0000005 TAO). The offline signer also accepts `balances.transferAllowDeath` from other tools and refuses everything else (staking, batch, …).

## Security model

- **The offline file cannot reach the network.** Its Content-Security-Policy forbids every connection (`connect-src 'none'`). Everything is embedded (code, QR reader); nothing is loaded later.
- **The seed is stored encrypted:** PBKDF2-SHA256 with 600,000 rounds + AES-256-GCM. The PIN is optional; without a PIN anyone holding the device can sign. A PIN can be set or removed later.
- **What you see is what you sign – without metadata updates.** Each transaction QR carries a small metadata proof (RFC-0078, the same scheme Ledger devices use). The offline signer verifies the proof, computes the metadata checksum from it, decodes the transaction with only the types in the proof, and signs only if the transaction commits to exactly that checksum (`CheckMetadataHash`). The network compares the checksum with its real metadata and rejects the transaction on any mismatch – a forged proof or manipulated display cannot produce a valid transaction. That is why Bittensor runtime upgrades need no update on the offline device.
- **The online program holds no secrets**, only addresses. Before sending it checks the signature against exactly the prepared transfer and lets the chain validate the finished transaction (`validate_transaction`) without submitting it. It only sends after you press "Send now".

## Usage

1. Copy `tao-signer-offline.html` to the offline device with a USB stick (airplane mode, Wi-Fi/Bluetooth off, no SIM) and open it in the browser. See *Camera* below.
2. Set up the seed:
   - **Create new**: randomness from the device, optionally mixed with your own dice or coin throws, or dice only (verifiable). Write the words on paper; then the program asks for 3 of them (can be skipped after a warning).
   - **Own words + last word**: enter 23 (or 11) words of your choice; the program computes the valid last words.
   - **Enter existing seed**: 12 or 24 words, one field per word, with suggestions and auto-complete. Pasted words are spread over the fields.
   - Optional passphrase (entered twice) and optional PIN.
   - With 24 words you get both accounts at once: **quantum-safe** (ML-DSA-65) and classic (sr25519).
3. Offline: **👤 Accounts** shows the account QR. Online: **➕ Account**, scan that QR.
4. Send: online **📤 Send** → recipient and amount → a QR appears. Offline **🔏 Sign** → scan it → compare recipient and amount → PIN if set → signature QR. Online "Scan signature" → check → **Send now**.

Test with a small amount first.

### Camera

- **PC / laptop (Chrome, Edge):** the HTML file opened by double-click gets camera access. Simplest offline device.
- **Android:** Chrome does not give a locally opened HTML file access to the camera. Install the offline signer as an app instead, one of two ways:
  - **From the web (easiest):** on a freshly reset phone, *before* creating or entering any seed, open **https://rierb-collab.github.io/Bittensor-TAO-online-offline-signer---post-quantum/** in Chrome → menu ⋮ → **Install app**. Open the app once, then switch the phone offline for good (airplane mode, Wi-Fi off). The app keeps working offline and never updates itself while the phone stays offline.
  - **Without ever going online:** over a USB cable from your PC: `node build.mjs`, then run `install-app-usb.ps1` (Windows, needs `adb`).
- Without a camera, every QR step also has a text fallback.

### QR check (what leaves the offline device?)

The online program has a **🔍 QR check** page. Scan any QR code from the offline signer and it lists every byte: a classic signature is exactly 65 bytes, a quantum-safe signature is the signature plus the account's public key (5,367 bytes, all fixed fields checked), an account QR holds only the address and network. Anything else is flagged. The seed words are never part of a QR code. It runs locally – no external website is involved.

What it cannot do: prove that a signature itself hides nothing. A manipulated program could encode secret data in the random part of a signature (kleptography), and such a signature looks exactly like a normal one. The real protection is to run only the release files after comparing their SHA-256 checksum, never take the offline device online again, and set a PIN.

## Verify the files

`SHA256SUMS.txt` contains the checksums. On Windows:

```powershell
Get-FileHash .\tao-signer-offline.html -Algorithm SHA256
```

On Linux/macOS: `sha256sum -c SHA256SUMS.txt`

## Build it yourself

```sh
npm install
npm run build
```

Output in `dist/`. Tests: `node test/mainnet-check.mjs` (dry run against mainnet, sends nothing), `node test/e2e.mjs` and `node test/app-check.mjs` (UI in Chrome; set `CHROME` to your Chrome path if needed).

## Limits

- No warranty, see [LICENSE](LICENSE). Use at your own risk and test with small amounts first.
- A browser is a weaker environment than a dedicated hardware signer. Keep the offline device offline for good.
