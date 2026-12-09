# TAO-Signierer

Air-Gap-Signierer für **Bittensor (TAO)**, bestehend aus zwei Programmen:

| Programm | Gerät | Was es tut |
|---|---|---|
| `tao-signer-offline.html` | altes Handy/Tablet, **nie online** | Seed erzeugen oder eingeben, PIN-verschlüsselt speichern, Konto-QR zeigen, Überweisungen per Kamera lesen, im Klartext anzeigen und signieren |
| `tao-signer-online.html` | Handy/PC mit Internet | Konten per QR hinzufügen, Guthaben, Empfangen, Überweisung vorbereiten, Signatur per Kamera lesen, von der Chain prüfen lassen, senden |

Die Oberfläche beider Programme ist englisch. Zwischen beiden Geräten gibt es **nur QR-Codes** – kein Kabel, kein Bluetooth, kein WLAN. Der Seed verlässt das Offline-Gerät nie.

Unterstützt:
- **Klassische Konten** (sr25519) – gleiche Adresse wie btcli / Polkadot.js mit denselben Wörtern (ohne Ableitungspfad).
- **Quantensichere Konten** (ML-DSA-65, Bittensor-Standard Profil 5) – braucht 24 Wörter.
- **Nur Überweisungen** (`balances.transferKeepAlive`, `balances.transferAllowDeath`). Alles andere (Staking, Batch, …) lehnt der Offline-Signierer ab.

## Sicherheitsmodell

- **Offline-Datei kann nicht ins Netz:** Die Content-Security-Policy der Datei verbietet jede Verbindung (`connect-src 'none'`). Alles ist eingebettet (Code, QR-Leser, Bittensor-Metadaten); es wird nichts nachgeladen.
- **Seed verschlüsselt gespeichert:** PBKDF2-SHA256 mit 600.000 Runden + AES-256-GCM. Die PIN ist optional; ohne PIN kann jeder signieren, der das Gerät in der Hand hat. PIN lässt sich später setzen oder entfernen.
- **Was angezeigt wird, wird signiert:** Der Offline-Signierer entschlüsselt die Transaktion selbst mit den Bittensor-Metadaten und signiert nur, wenn die Transaktion genau diese Metadaten-Prüfsumme mitsigniert (`CheckMetadataHash`, RFC-0078) und der mitgelieferte Metadaten-Beweis stimmt. Eine manipulierte Anzeige ergäbe eine ungültige Transaktion.
- **Online-Programm kennt keine Geheimnisse:** nur Adressen. Vor dem Senden prüft es die Signatur gegen genau die vorbereitete Überweisung und lässt die Chain die fertige Transaktion prüfen (`validate_transaction`), ohne sie zu senden. Gesendet wird erst nach „Jetzt senden“.

## Benutzung

1. `tao-signer-offline.html` per USB-Stick aufs Offline-Gerät kopieren (Flugmodus, WLAN/Bluetooth aus, keine SIM) und im Browser öffnen.
2. Seed einrichten:
   - **Neu erzeugen** – Zufall vom Gerät, optional gemischt mit eigenen Würfel- oder Münzwürfen, oder nur aus Würfeln (nachprüfbar). Wörter auf Papier notieren, danach fragt das Programm 3 Wörter ab (lässt sich nach Warnhinweis überspringen).
   - **Eigene Wörter + letztes Wort** – 23 (bzw. 11) selbst gewählte Wörter eingeben, das Programm berechnet die gültigen letzten Wörter.
   - **Vorhandenen Seed eingeben** – 12 oder 24 Wörter, ein Feld pro Wort. Nach den ersten Buchstaben wird das Wort ergänzt, Vorschläge zum Antippen; eingefügte Wörter werden auf die Felder verteilt.
   - Optional eine Passphrase (zweimal eingeben) und optional eine PIN.
   - Bei 24 Wörtern entstehen direkt beide Konten: **quantensicher** (ML-DSA-65) und klassisch (sr25519).
3. Offline: **👤 Konten** zeigt den Konto-QR. Online: **➕ Konto** und den QR scannen.
4. Senden: Online **📤 Senden** → Empfänger und Betrag → QR erscheint. Offline **🔏 Signieren** → QR scannen → Empfänger und Betrag vergleichen → ggf. PIN → Signatur-QR. Online „Signatur scannen“ → Prüfung → **Jetzt senden**.

### Nach einem Bittensor-Update

Meldet der Offline-Signierer „gehört zur Bittensor-Version …“, im Online-Programm unter **📄 Metadaten** die Datei herunterladen, per USB-Stick aufs Offline-Gerät kopieren und dort unter **📄 Version** laden.

## Dateien prüfen

`dist/SHA256SUMS.txt` enthält die Prüfsummen. Unter Windows:

```powershell
Get-FileHash .\tao-signer-offline.html -Algorithm SHA256
```

## Selbst bauen

```powershell
npm ci
npm run build
```

Ergebnis in `dist/`. Tests: `node test/mainnet-check.mjs` (Trockenlauf gegen Mainnet, sendet nichts) und `node test/e2e.mjs` (Oberfläche in Chrome).

## Herkunft

Die Kern-Module (`src/lib/`) stammen aus der Krypto-Wallet desselben Autors und sind dort gegen Ledger, Polkadot Vault und Mainnet getestet. Konto-Formate und Signaturen sind mit ihr kompatibel: Ein Konto aus diesem Signierer lässt sich auch dort verwenden und umgekehrt.

## Grenzen

- Keine Garantie. Erst mit kleinen Beträgen testen.
- Der Browser des Offline-Geräts muss Kamera-Zugriff für lokale Dateien erlauben (Chrome/Android: ja). Alternativ Text kopieren.
- Geplant: Android-App (APK) für den Offline-Teil.
