# 🔒 ZETA VAULT — Three-Factor Secure File Vault

ZETA VAULT is an advanced, multi-factor file-encryption system built entirely in Python and PyQt6.  
It focuses on **anti-forensic design, physical key separation, memory zeroization, and irreversible secure deletion**.

This project is **not a toy** — losing ANY of the 3 factors means permanent loss of all encrypted data.  
There is **no recovery**, no backdoor, and nothing stored in app memory after operations.

---

## 🚀 Features

### 🔐 **Three-Factor Physical Separation**
ZETA VAULT splits the vault into three independent components:

1. **Vault Directory** — encrypted files (`*.zeta`)
2. **Salt File** — Argon2id/Scrypt salt
3. **Key File** — encrypted master key

Compromise one factor?  
You get nothing.

Lose one?  
Your data is gone forever (by design).

---

### 🛡️ **Security Highlights**
- **Segmented password entry** (3 random segments to confuse keyloggers)
- **Memory zeroization at C-level**
- **Argon2id (or Scrypt fallback) memory-hard KDF**
- **Cryptographically strong random key generation**
- **Authenticated encryption (Fernet)**
- **Full integrity validation for existing vaults**

---

### ☢️ **Anti-Forensic Features**
- **7-pass Gutmann secure file shredding**
- **No residual key material kept in RAM**
- **No recovery paths**
- **No caching**
- **No plaintext ever stored on disk**

---

## 🖥 UI
- Full PyQt6 interface  
- Modern Apple-style design  
- Real-time logs, validation, and progress indicators  
- Multi-threaded worker system for safe crypto operations

---

## 📦 Installation

```bash
pip install -r requirements.txt


```bash
python main.py