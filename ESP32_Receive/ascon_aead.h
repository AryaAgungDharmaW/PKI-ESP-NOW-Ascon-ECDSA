#ifndef ASCON_AEAD_H
#define ASCON_AEAD_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

struct AsconState {
  uint64_t x0, x1, x2, x3, x4;
};

static inline uint64_t ascon_rotr(uint64_t x, int n) {
  return (x >> n) | (x << (64 - n));
}

static inline uint64_t ascon_load64_be(const uint8_t *b) {
  return ((uint64_t)b[0] << 56) | ((uint64_t)b[1] << 48) |
         ((uint64_t)b[2] << 40) | ((uint64_t)b[3] << 32) |
         ((uint64_t)b[4] << 24) | ((uint64_t)b[5] << 16) |
         ((uint64_t)b[6] << 8)  | ((uint64_t)b[7]);
}

static inline void ascon_store64_be(uint8_t *b, uint64_t v) {
  b[0] = (uint8_t)(v >> 56); b[1] = (uint8_t)(v >> 48);
  b[2] = (uint8_t)(v >> 40); b[3] = (uint8_t)(v >> 32);
  b[4] = (uint8_t)(v >> 24); b[5] = (uint8_t)(v >> 16);
  b[6] = (uint8_t)(v >> 8);  b[7] = (uint8_t)(v);
}

static inline void ascon_permute(AsconState &s, int rounds) {
  for (int i = 12 - rounds; i < 12; i++) {
    s.x2 ^= (uint64_t)(((0x0F - i) << 4) | i);

    s.x0 ^= s.x4; s.x4 ^= s.x3; s.x2 ^= s.x1;
    uint64_t t0 = (~s.x0) & s.x1;
    uint64_t t1 = (~s.x1) & s.x2;
    uint64_t t2 = (~s.x2) & s.x3;
    uint64_t t3 = (~s.x3) & s.x4;
    uint64_t t4 = (~s.x4) & s.x0;
    s.x0 ^= t1; s.x1 ^= t2; s.x2 ^= t3; s.x3 ^= t4; s.x4 ^= t0;
    s.x1 ^= s.x0; s.x0 ^= s.x4; s.x3 ^= s.x2; s.x2 = ~s.x2;

    s.x0 ^= ascon_rotr(s.x0, 19) ^ ascon_rotr(s.x0, 28);
    s.x1 ^= ascon_rotr(s.x1, 61) ^ ascon_rotr(s.x1, 39);
    s.x2 ^= ascon_rotr(s.x2, 1)  ^ ascon_rotr(s.x2, 6);
    s.x3 ^= ascon_rotr(s.x3, 10) ^ ascon_rotr(s.x3, 17);
    s.x4 ^= ascon_rotr(s.x4, 7)  ^ ascon_rotr(s.x4, 41);
  }
}

static inline void ascon128a_init_and_ad(AsconState &s,
                                         const uint8_t key[16],
                                         const uint8_t nonce[16],
                                         const uint8_t *ad, size_t adlen) {
  const uint64_t K0 = ascon_load64_be(key);
  const uint64_t K1 = ascon_load64_be(key + 8);

  s.x0 = 0x80800C0800000000ULL;
  s.x1 = K0;
  s.x2 = K1;
  s.x3 = ascon_load64_be(nonce);
  s.x4 = ascon_load64_be(nonce + 8);

  ascon_permute(s, 12);
  s.x3 ^= K0;
  s.x4 ^= K1;

  if (adlen > 0) {
    while (adlen >= 16) {
      s.x0 ^= ascon_load64_be(ad);
      s.x1 ^= ascon_load64_be(ad + 8);
      ascon_permute(s, 8);
      ad += 16;
      adlen -= 16;
    }
    if (adlen < 8) {
      for (size_t i = 0; i < adlen; i++) {
        s.x0 ^= ((uint64_t)ad[i] << (56 - 8 * i));
      }
      s.x0 ^= (0x80ULL << (56 - 8 * adlen));
    } else {
      s.x0 ^= ascon_load64_be(ad);
      for (size_t i = 0; i < adlen - 8; i++) {
        s.x1 ^= ((uint64_t)ad[8 + i] << (56 - 8 * i));
      }
      s.x1 ^= (0x80ULL << (56 - 8 * (adlen - 8)));
    }
    ascon_permute(s, 8);
  }
  s.x4 ^= 1ULL;
}

static inline void ascon128a_encrypt(const uint8_t key[16],
                                     const uint8_t nonce[16],
                                     const uint8_t *ad, size_t adlen,
                                     const uint8_t *pt, size_t ptlen,
                                     uint8_t *ct, uint8_t tag[16]) {
  AsconState s;
  ascon128a_init_and_ad(s, key, nonce, ad, adlen);

  while (ptlen >= 16) {
    s.x0 ^= ascon_load64_be(pt);
    s.x1 ^= ascon_load64_be(pt + 8);
    ascon_store64_be(ct, s.x0);
    ascon_store64_be(ct + 8, s.x1);
    ascon_permute(s, 8);
    pt += 16; ct += 16; ptlen -= 16;
  }

  if (ptlen < 8) {
    for (size_t i = 0; i < ptlen; i++) {
      s.x0 ^= ((uint64_t)pt[i] << (56 - 8 * i));
      ct[i] = (uint8_t)(s.x0 >> (56 - 8 * i));
    }
    s.x0 ^= (0x80ULL << (56 - 8 * ptlen));
  } else {
    s.x0 ^= ascon_load64_be(pt);
    ascon_store64_be(ct, s.x0);
    for (size_t i = 0; i < ptlen - 8; i++) {
      s.x1 ^= ((uint64_t)pt[8 + i] << (56 - 8 * i));
      ct[8 + i] = (uint8_t)(s.x1 >> (56 - 8 * i));
    }
    s.x1 ^= (0x80ULL << (56 - 8 * (ptlen - 8)));
  }

  const uint64_t K0 = ascon_load64_be(key);
  const uint64_t K1 = ascon_load64_be(key + 8);
  s.x2 ^= K0;
  s.x3 ^= K1;
  ascon_permute(s, 12);
  ascon_store64_be(tag, s.x3 ^ K0);
  ascon_store64_be(tag + 8, s.x4 ^ K1);
}

static inline bool ascon128a_decrypt(const uint8_t key[16],
                                     const uint8_t nonce[16],
                                     const uint8_t *ad, size_t adlen,
                                     const uint8_t *ct, size_t ctlen,
                                     const uint8_t rxTag[16],
                                     uint8_t *pt) {
  AsconState s;
  ascon128a_init_and_ad(s, key, nonce, ad, adlen);

  uint8_t *ptOrig = pt;
  size_t totalLen = ctlen;

  while (ctlen >= 16) {
    uint64_t c0 = ascon_load64_be(ct);
    uint64_t c1 = ascon_load64_be(ct + 8);
    ascon_store64_be(pt, s.x0 ^ c0);
    ascon_store64_be(pt + 8, s.x1 ^ c1);
    s.x0 = c0;
    s.x1 = c1;
    ascon_permute(s, 8);
    ct += 16; pt += 16; ctlen -= 16;
  }

  if (ctlen < 8) {
    for (size_t i = 0; i < ctlen; i++) {
      uint8_t ks = (uint8_t)(s.x0 >> (56 - 8 * i));
      pt[i] = ct[i] ^ ks;
      s.x0 ^= ((uint64_t)pt[i] << (56 - 8 * i));
    }
    s.x0 ^= (0x80ULL << (56 - 8 * ctlen));
  } else {
    uint64_t c0 = ascon_load64_be(ct);
    ascon_store64_be(pt, s.x0 ^ c0);
    s.x0 = c0;
    for (size_t i = 0; i < ctlen - 8; i++) {
      uint8_t ks = (uint8_t)(s.x1 >> (56 - 8 * i));
      pt[8 + i] = ct[8 + i] ^ ks;
      s.x1 ^= ((uint64_t)pt[8 + i] << (56 - 8 * i));
    }
    s.x1 ^= (0x80ULL << (56 - 8 * (ctlen - 8)));
  }

  const uint64_t K0 = ascon_load64_be(key);
  const uint64_t K1 = ascon_load64_be(key + 8);
  s.x2 ^= K0;
  s.x3 ^= K1;
  ascon_permute(s, 12);

  uint8_t calcTag[16];
  ascon_store64_be(calcTag, s.x3 ^ K0);
  ascon_store64_be(calcTag + 8, s.x4 ^ K1);

  uint8_t diff = 0;
  for (int i = 0; i < 16; i++) {
    diff |= (calcTag[i] ^ rxTag[i]);
  }
  if (diff != 0) {
    memset(ptOrig, 0, totalLen);
    return false;
  }
  return true;
}

#endif