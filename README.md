# Secure Chatroom

A real-time, room-based chat application built with Express and Socket.IO. Users
create an account, log in, make or join named rooms, and exchange messages that
are encrypted in the browser before they leave the client.

> **Status:** learning / portfolio project. The cryptography uses standard
> primitives but has **not** been audited, and there are known trust assumptions
> (see [Security notes](#security-notes)). Don't use it to protect anything that
> actually matters.

## Features

- Account creation and login (passwords hashed with **bcrypt**, cost factor 12)
- Session-based authentication with **single active session per user** — logging
  in elsewhere kicks the previous session
- Create and join chat rooms; empty rooms are deleted automatically
- Live room list with per-room user counts
- **Client-side message encryption**: each client generates an RSA-OAEP keypair,
  the room's AES-GCM key is shared encrypted under each member's RSA key, and all
  chat messages are AES-GCM encrypted/decrypted in the browser
- In-chat slash commands: `/help`, `/roll`, `/coin`, `/users`, `/count`,
  `/clear`, `/kick <username>`
- Rate limiting (express-rate-limit) and security headers + CSP (helmet)

## Tech stack

- **Backend:** Node.js, Express, Socket.IO, express-session, express-rate-limit, helmet
- **Database:** MySQL (via `mysql2`)
- **Views:** Pug
- **Auth:** bcrypt
- **Crypto:** browser-native Web Crypto API (RSA-OAEP 2048, AES-GCM 256)

## Requirements

- Node.js (v18+ recommended)
- A running MySQL server

## Setup

1. **Clone and install**

   ```bash
   git clone https://github.com/<your-username>/<repo>.git
   cd <repo>
   npm install
   ```

2. **Create the database**

   ```bash
   mysql -u root -p < schema.sql
   ```

3. **Configure environment variables**

   Copy the example file and fill in your values:

   ```bash
   cp .env.example .env
   ```

   ```env
   MYSQL_HOST=localhost
   MYSQL_USER=root
   MYSQL_PASSWORD=your_password
   MYSQL_DATABASE=users
   SESSION_SECRET=replace_with_a_long_random_string
   ```

4. **Run**

   ```bash
   npm start        # production
   npm run devStart # auto-reload with nodemon
   ```

5. Open <http://localhost:3000>, create an account, and start a room.

## How the encryption works

1. On joining a room, each client generates an RSA-OAEP keypair and broadcasts
   its **public** key.
2. The first client in a room generates the shared AES-GCM room key.
3. When a new member's public key arrives, existing members encrypt the room's
   AES key with that public key and send it back.
4. All chat messages are encrypted with the shared AES key (unique IV per
   message) and only decrypted in the recipients' browsers.

The server only ever relays ciphertext and encrypted key material.

## Security notes

This project is a demonstration, not a hardened product. Known limitations:

- **The server is trusted to relay keys honestly.** Public keys are exchanged
  through the server without authentication, so a malicious or compromised
  server could substitute its own keys and perform a man-in-the-middle attack.
  This is therefore *not* end-to-end security against the server itself.
- **No message persistence.** Messages exist only in memory during a session.
- **No transport encryption out of the box** — run it behind HTTPS in any real
  deployment, and set the session cookie `secure` and `sameSite` flags.
- The app is hardcoded to `localhost:3000` (client connection and CORS origin)
  and is intended for local use as written.

## License

See [LICENSE](LICENSE). <!-- add a LICENSE file before publishing -->
