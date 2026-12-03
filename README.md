# QuMail

QuMail is a proof-of-concept application demonstrating how standard email infrastructure can integrate with Quantum Key Distribution (QKD) technology to provide theoretically unbreakable encryption for email payloads.

## Overview

This project simulates an ETSI GS QKD 014 Key Management System (KMS) that securely generates and stores "quantum" keys. These keys are used to encrypt email bodies before transmission using standard AES-256 encryption. By distributing matching encryption/decryption keys securely using QKD rather than over standard internet channels, QuMail ensures the communication is secure even against hypothetical future quantum computers.

## Core Components

The QuMail architecture is split into several primary modules:

* **Key Manager Client (`km_client/`)**: Simulates the ETSI GS QKD 014 REST API interface and a quantum Key Management System (`km_simulator.py`). In production, this would make network calls to physical QKD hardware appliances to retrieve genuine quantum keys.
* **Email Client (`email_client/`)**: Connects to SMTP to send out encrypted payloads and IMAP to retrieve incoming encrypted emails, leveraging standard secure mail protocols.
* **Security (`security/`)**: Contains the AES/CBC encryption algorithms responsible for encrypting and decrypting email body contents using the symmetric keys provided by the KMS.
* **Web Server (`web_server.py` & `web/`)**: A Flask-based backend with a static web frontend demonstrating the inbox, secure compose screen, and integration with the Key Manager API.

## Installation & Setup

1. **Requirements**: Python 3.x
2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
   *Note: This includes Flask, Cryptography, Requests, and an optional PyQt5 module for a desktop GUI fallback.*

3. **Running the Web Server**:
   ```bash
   python web_server.py
   ```
   The Flask server will start and you can access the frontend at `http://127.0.0.1:5000`. 
   
   The server endpoints include:
   * **Web Interface**: `http://127.0.0.1:5000`
   * **Key Manager API**: `http://127.0.0.1:5000/api/v1/km/status`

## How it Works (Simulated)

1. **Composing**: A user types a message and clicks send.
2. **Key Retrieval**: QuMail fetches a symmetric key from the local QKD Key Manager (`km_client`).
3. **Encryption**: The body of the email is encrypted using AES-256 with the fetched key.
4. **Transmission**: The ciphertext (with the corresponding Key ID included in the metadata/payload) is sent via SMTP to the recipient.
5. **Decryption**: The recipient downloads the encrypted email via IMAP. Using the attached Key ID, their local QuMail client requests the corresponding, synchronized symmetric key from their side of the QKD network. The payload is then successfully decrypted for the recipient to read.

## Limitations & Disclaimer

This is a **simulator**. It relies on Python's pseudo-random number generator (`os.urandom`) rather than physical quantum properties, meaning true eavesdropping detection via Quantum Bit Error Rate (QBER) monitoring is not inherently possible within this software. This repository is meant as a software prototype to demonstrate integrating applications with QKD networks and APIs, not as a physical cryptographic safeguard itself.
