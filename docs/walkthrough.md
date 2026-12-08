# Walkthrough — the quantencrypt demo in 2 minutes

> Written walkthrough (no video). Follow it with the interactive demo
> open: serve the repository locally and open `demo/index.html`.
>
> ```bash
> python3 -m http.server 8000
> # then open http://localhost:8000/demo/
> ```
>
> The demo runs entirely in your browser. Nothing is sent to a server.
> Prototype disclaimer: this is a demo, not production software — see
> the disclaimer at the top of the demo page.

## 0:00 — Open the demo

Open `demo/index.html`. At the top you will see the prototype
disclaimer — read it first. Below it are two cards: "1. Run the key
exchange" and "2. Encrypt a message with the exchanged key".

## 0:15 — Run a clean key exchange

Leave Eve **off**. Click **"Run one exchange"**.

- **Sifted key length** should be roughly half the qubits sent
  (about 128 bits from 256 qubits), because Alice and Bob only keep
  the positions where they happened to pick the same basis.
- **QBER** should be near **0%**. Nobody disturbed the channel, so
  Bob's bits match Alice's.
- **Verdict** says "Looks clean".

## 0:40 — Turn Eve on and watch QBER jump

Tick **"Eve is listening"** and click **"Run one exchange"** again.

- QBER jumps to roughly **25%**. Eve measures every photon in a
  random basis and re-sends it, which disturbs about a quarter of
  the sifted bits.
- The verdict changes to **"Unsafe — do not use this key"**, and the
  encrypt step is blocked.
- The live chart now shows two points: a low one (Eve off) and a
  high one (Eve on), with the dashed red line at 11% between them.
  That 11% line is the abort threshold: above it, the key is thrown
  away.

Click **"Run 10 exchanges"** with Eve still on to see the pattern
hold — the points cluster around 25%, well above the line.

## 1:10 — Run clean again and encrypt a message

Untick Eve and click **"Run one exchange"**. QBER should drop back
near 0% and the verdict should say "Looks clean".

Now, in card 2, leave the message as it is (or type your own) and
click **"Encrypt & decrypt"**.

- The **key fingerprint** shows the first 16 hex characters of the
  SHA-256 of the sifted key — the key itself is never displayed.
- The **ciphertext** is a base64 blob: a random 12-byte nonce, then
  the AES-256-GCM ciphertext and tag. Change the message and encrypt
  again: the ciphertext changes completely, even for the same key.
- The **decrypted message** matches what you typed. That is the
  round-trip: BB84 key exchange → key derivation → AES-GCM
  encrypt → AES-GCM decrypt.

## 1:45 — What you just saw, in one sentence

Alice and Bob agreed on a key without Eve being able to read it
undetected — and when Eve did try, the error rate gave her away, so
the key was thrown away instead of used.

## After the 2 minutes

- Read [explainer.md](explainer.md) for what breaks (RSA/ECC) and
  what doesn't (AES-256), in plain language.
- Try the Python version of the same loop:
  `python -m quantencrypt.cli demo --bits 256 --seed 42`
- Try the examples: encrypt a file
  (`examples/encrypt_file.py`) and a chat message
  (`examples/encrypt_message.py`) — see the README.
- If you want to reproduce a run exactly, use the same seed: the
  same seed always produces the same exchange.
