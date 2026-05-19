# AES-128 Educational Implementation (From Scratch)

This project is a **from-scratch educational implementation** of the Advanced Encryption Standard (AES-128) in Python.  
It was built step-by-step to understand how modern symmetric encryption works internally.

---

## Overview

We implemented the full encryption pipeline of:

Advanced Encryption Standard (AES-128)

including:

- Key Expansion (Key Scheduling)
- SubBytes (S-box substitution)
- ShiftRows (row shifting)
- MixColumns (GF(2^8) matrix multiplication)
- AddRoundKey (XOR with round keys)

---

## What This Project Demonstrates

- How plaintext is converted into a 4×4 byte matrix (state)
- How AES transforms data through 10 rounds of encryption
- How round keys are derived from a single 128-bit key
- How finite field (GF(2^8)) arithmetic is used in encryption
- How confusion and diffusion are achieved in block ciphers

---

## Core Concepts Used

### 1. State Representation

- 16-byte input is arranged into a 4×4 matrix

### 2. S-Box (SubBytes)

- Non-linear substitution using a fixed lookup table
- Introduces confusion

### 3. ShiftRows

- Cyclic row shifting
- Provides diffusion across columns

### 4. MixColumns

- Column-wise matrix multiplication
- Uses GF(2^8) arithmetic (not normal math)
- Strong diffusion step

### 5. AddRoundKey

- XOR between state and round key
- Introduces secrecy using key material

### 6. Key Expansion

- Expands one 128-bit key into 11 round keys
- Uses:
  - RotWord
  - SubWord (S-box)
  - RCON constants
  - XOR chaining

---

## AES Encryption Flow

### Initial Step:

- AddRoundKey

### Rounds 1–9:

- SubBytes
- ShiftRows
- MixColumns
- AddRoundKey

### Final Round (Round 10):

- SubBytes
- ShiftRows
- AddRoundKey (NO MixColumns)

---

## Project Structure

AES/
│
├── aes.py # Core AES transformations
├── key_management.py # Key expansion logic
├── mathTools.py # GF arithmetic + MixColumns helpers
├── main.py # Execution pipeline

---

## Input Example

Plaintext:HELLOWORLD123456
Key:ABCDEFGHIJKLMNOP

---

## Output Behavior

After full AES rounds:

- Data becomes completely unreadable
- Values are uniformly distributed (0–255)
- No ASCII structure remains
- Strong diffusion and confusion achieved

Example final output:

[[44, 231, 112, 99],
[119, 98, 108, 123],
[13, 171, 149, 30],
[239, 205, 151, 188]]

---

## Key Observations

- AES works entirely on bytes (0–255)
- XOR is the backbone operation
- Multiplication uses GF(2^8), not normal arithmetic
- Each round increases randomness
- Small input change drastically changes output

---

## Limitations (Educational Scope)

- No encryption modes (ECB/CBC/CTR not implemented yet)
- No padding handling
- No decryption implemented yet
- Not optimized for production security

This is strictly for learning purposes.

---

## What We Achieved Today

✔ Built full AES-128 encryption pipeline  
✔ Implemented key expansion manually  
✔ Implemented all 4 core AES transformations  
✔ Ran full 10-round encryption successfully  
✔ Verified diffusion and confusion behavior

---

## Next Steps (Future Work)

- AES Decryption (Inverse operations)
- Secure Chat System using AES
- Session Key Handling
- Man-in-the-Middle Attack Simulation
- Key exchange mechanism (basic DH-style or simplified model)

---

## Final Note

This project is not just code — it is a **step-by-step reconstruction of modern cryptography principles** used in real-world secure systems like HTTPS and messaging apps.

---
