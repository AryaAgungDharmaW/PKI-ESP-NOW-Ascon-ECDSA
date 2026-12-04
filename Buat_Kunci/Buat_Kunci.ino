#include <Arduino.h>
#include <WiFi.h>
#include <esp_random.h>
#include "mbedtls/ecp.h"

int espHwRng(void *p_rng, unsigned char *output, size_t len) {
  (void)p_rng;
  esp_fill_random(output, len);
  return 0;
}

void printCArray(const char *name, const uint8_t *buf, size_t len) {
  Serial.printf("const uint8_t %s[%u] = {\n  ", name, (unsigned)len);
  for (size_t i = 0; i < len; i++) {
    Serial.printf("0x%02X%s", buf[i], (i + 1 < len) ? ", " : "");
    if ((i + 1) % 8 == 0 && (i + 1) < len) Serial.print("\n  ");
  }
  Serial.println("\n};\n");
}

void setup() {
  Serial.begin(115200);
  delay(1000);

  // Aktifkan Wi-Fi agar Hardware TRNG ESP32 menghasilkan entropi fisik penuh
  WiFi.mode(WIFI_STA);

  uint8_t asconKey[16];
  esp_fill_random(asconKey, sizeof(asconKey));

  mbedtls_ecp_group grp;
  mbedtls_mpi d;
  mbedtls_ecp_point Q;
  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_ecp_point_init(&Q);

  mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  mbedtls_ecp_gen_keypair(&grp, &d, &Q, espHwRng, NULL);

  uint8_t privKey[32];
  uint8_t pubKey[65];
  size_t pubLen = 0;

  mbedtls_mpi_write_binary(&d, privKey, sizeof(privKey));
  mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &pubLen, pubKey, sizeof(pubKey));

  Serial.println("=== SALIN KUNCI DI BAWAH INI ===\n");
  printCArray("ASCON_KEY", asconKey, sizeof(asconKey));        // Tempel di ESP 1 & ESP 2
  printCArray("ECDSA_PRIV_KEY", privKey, sizeof(privKey));     // Tempel HANYA di ESP 1
  printCArray("ECDSA_PUB_KEY", pubKey, pubLen);                // Tempel HANYA di ESP 2

  mbedtls_ecp_point_free(&Q);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
}

void loop() {}