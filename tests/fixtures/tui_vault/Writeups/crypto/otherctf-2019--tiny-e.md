---
challenge: "Tiny e"
ctf: "OtherCTF"
year: 2019
category: crypto
techniques: [rsa-small-e-cube-root]
tools: [gmpy2]
---

## Key idea

e = 3 and m^3 < n, so take the integer cube root of the ciphertext.
