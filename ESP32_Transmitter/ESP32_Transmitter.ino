#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_now.h>
#include <esp_idf_version.h>
#include <esp_random.h>
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include "ascon_aead.h"

// =========================================================================
// 1. KONFIGURASI WI-FI (WAJIB DISESUAIKAN)
// Ganti dengan nama SSID Wi-Fi 2,4 GHz yang SAMA PERSIS dengan yang dipakai
// di ESP32_Receive.ino. ESP32 Transmitter tidak perlu password Wi-Fi karena
// SSID ini hanya dipakai untuk scan & sinkronisasi kanal radio ESP-NOW.
// =========================================================================
constexpr char WIFI_SSID[] = "NAMA_WIFI_ANDA";

// --- Pin Sensor ESP 1 (ADC1 aman saat ESP-NOW aktif; DO murni input digital) ---
constexpr uint8_t PIN_MQ2_AO = 34;  // ADC1_CH6 (input-only)
constexpr uint8_t PIN_MQ2_DO = 25;  // Digital input
constexpr uint8_t PIN_MQ7_AO = 35;  // ADC1_CH7 (input-only)
constexpr uint8_t PIN_MQ7_DO = 26;  // Digital input

// =========================================================================
// 2. MAC ADDRESS ESP32 RECEIVER (WAJIB DISESUAIKAN)
// Upload ESP32_Receive.ino terlebih dahulu, buka Serial Monitor (115200 baud),
// lalu salin MAC Address yang muncul (contoh: 8C:94:DF:47:EF:B4) ke array ini.
// =========================================================================
uint8_t receiverMacAddress[] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};

// =========================================================================
// 3. KUNCI KRIPTOGRAFI ASCON-128a & ECDSA P-256 (WAJIB DIGENERATE SENDIRI!)
// Jalankan sketch Buat_Kunci/Buat_Kunci.ino pada salah satu ESP32, lalu
// salin hasil output Serial Monitor ke sini:
//   - ASCON_KEY      : HARUS SAMA di ESP32_Transmitter.ino & ESP32_Receive.ino
//   - ECDSA_PRIV_KEY : RAHASIA! Tempel HANYA di ESP32_Transmitter.ino
// =========================================================================
const uint8_t ASCON_KEY[16] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

const uint8_t ECDSA_PRIV_KEY[32] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

constexpr unsigned long SEND_INTERVAL_MS = 2000;
constexpr uint8_t ADC_SAMPLES = 16;

// --- Struktur Plaintext Sensor (6 byte) ---
typedef struct __attribute__((packed)) {
  uint16_t mq2Analog;
  uint16_t mq7Analog;
  uint8_t  mq2Digital;
  uint8_t  mq7Digital;
} SensorPayload;

// --- Struktur Paket Aman ESP-NOW (107 byte) ---
typedef struct __attribute__((packed)) {
  uint8_t  version;
  uint32_t seqNum;
  uint8_t  nonce[16];
  uint8_t  ciphertext[sizeof(SensorPayload)];
  uint8_t  tag[16];
  uint8_t  signature[64];
} SecureEspNowPacket;

constexpr size_t AD_LEN = 5;
constexpr size_t SIGNED_LEN = offsetof(SecureEspNowPacket, signature);

mbedtls_ecp_group ecdsaGrp;
mbedtls_mpi ecdsaPrivD;

esp_now_peer_info_t peerInfo;
unsigned long lastSendMillis = 0;
uint32_t txSeqCounter = 0;
int32_t currentWifiChannel = 1;
volatile uint8_t consecutiveFailCount = 0;
volatile bool needChannelResync = false;

// Variabel simulasi uji manipulasi lewat Serial Monitor
SecureEspNowPacket lastSentPkt;
bool hasLastPkt = false;
char pendingAttack = '\0';

bool isKeyAllZero(const uint8_t *buf, size_t len) {
  for (size_t i = 0; i < len; i++) {
    if (buf[i] != 0x00) return false;
  }
  return true;
}

int32_t findWiFiChannel(const char *ssid) {
  int32_t n = WiFi.scanNetworks();
  int32_t ch = 1;
  for (int32_t i = 0; i < n; i++) {
    if (strcmp(ssid, WiFi.SSID(i).c_str()) == 0) {
      ch = WiFi.channel(i);
      break;
    }
  }
  WiFi.scanDelete();
  return ch;
}

void syncEspNowChannel(int32_t ch) {
  currentWifiChannel = ch;
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(currentWifiChannel, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous(false);

  esp_now_del_peer(receiverMacAddress);
  memset(&peerInfo, 0, sizeof(peerInfo));
  memcpy(peerInfo.peer_addr, receiverMacAddress, 6);
  peerInfo.channel = currentWifiChannel;
  peerInfo.encrypt = false;
  esp_now_add_peer(&peerInfo);
  Serial.printf("[ESP-NOW] Sinkronisasi kanal radio ke Channel %ld (SSID: %s)\n",
                (long)currentWifiChannel, WIFI_SSID);
}

void printHex(const char *label, const uint8_t *buf, size_t len) {
  Serial.print(label);
  for (size_t i = 0; i < len; i++) {
    Serial.printf("%02X%s", buf[i], (i + 1 < len) ? " " : "");
  }
  Serial.println();
}

int espHwRng(void *p_rng, unsigned char *output, size_t len) {
  (void)p_rng;
  esp_fill_random(output, len);
  return 0;
}

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 5, 0)
void OnDataSent(const wifi_tx_info_t *tx_info, esp_now_send_status_t status) {
#else
void OnDataSent(const uint8_t *mac_addr, esp_now_send_status_t status) {
#endif
  if (status == ESP_NOW_SEND_SUCCESS) {
    consecutiveFailCount = 0;
  } else {
    consecutiveFailCount++;
    if (consecutiveFailCount >= 3) {
      needChannelResync = true;
    }
  }
  Serial.printf("Status Radio ESP-NOW : %s (Ch %ld)\n",
                status == ESP_NOW_SEND_SUCCESS ? "TERKIRIM" : "GAGAL", (long)currentWifiChannel);
}

uint16_t readAdcAverage(uint8_t pin) {
  uint32_t sum = 0;
  for (uint8_t i = 0; i < ADC_SAMPLES; i++) sum += analogRead(pin);
  return static_cast<uint16_t>(sum / ADC_SAMPLES);
}

bool signPacketEcdsa(SecureEspNowPacket &pkt) {
  uint8_t hash[32];
  mbedtls_sha256(reinterpret_cast<const uint8_t *>(&pkt), SIGNED_LEN, hash, 0);

  mbedtls_mpi r, s;
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  int ret = mbedtls_ecdsa_sign(&ecdsaGrp, &r, &s, &ecdsaPrivD,
                               hash, sizeof(hash), espHwRng, NULL);
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&r, pkt.signature, 32);
    if (ret == 0) ret = mbedtls_mpi_write_binary(&s, pkt.signature + 32, 32);
  }

  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  return (ret == 0);
}

void setup() {
  Serial.begin(115200);
  delay(200);

  if (isKeyAllZero(ASCON_KEY, sizeof(ASCON_KEY)) ||
      isKeyAllZero(ECDSA_PRIV_KEY, sizeof(ECDSA_PRIV_KEY))) {
    Serial.println("\n[PERINGATAN] ASCON_KEY atau ECDSA_PRIV_KEY masih kosong (0x00)!");
    Serial.println("Jalankan sketch Buat_Kunci/Buat_Kunci.ino terlebih dahulu,");
    Serial.println("lalu tempel hasil kuncinya ke ESP32_Transmitter.ino.");
    while (true) delay(1000);
  }

  pinMode(PIN_MQ2_AO, INPUT);
  pinMode(PIN_MQ7_AO, INPUT);
  pinMode(PIN_MQ2_DO, INPUT);
  pinMode(PIN_MQ7_DO, INPUT);
  analogReadResolution(12);
  analogSetPinAttenuation(PIN_MQ2_AO, ADC_11db);
  analogSetPinAttenuation(PIN_MQ7_AO, ADC_11db);

  mbedtls_ecp_group_init(&ecdsaGrp);
  mbedtls_mpi_init(&ecdsaPrivD);
  if (mbedtls_ecp_group_load(&ecdsaGrp, MBEDTLS_ECP_DP_SECP256R1) != 0 ||
      mbedtls_mpi_read_binary(&ecdsaPrivD, ECDSA_PRIV_KEY, sizeof(ECDSA_PRIV_KEY)) != 0) {
    Serial.println("Galat: Gagal memuat Private Key ECDSA!");
    while (true) delay(1000);
  }

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  int32_t detectedCh = findWiFiChannel(WIFI_SSID);
  if (esp_now_init() != ESP_OK) {
    Serial.println("Galat: Gagal inisialisasi ESP-NOW!");
    return;
  }

  esp_now_register_send_cb(OnDataSent);
  syncEspNowChannel(detectedCh);

  Serial.println("\n=== ESP 1 (MODE UJI ENKRIPSI ASCON-128a + ECDSA) ===");
  Serial.println("Ketik 1 huruf lalu Enter: [a] Rusak Tag Ascon | [s] Rusak Ciphertext/MITM | [r] Replay Attack");
}

void loop() {
  if (needChannelResync) {
    needChannelResync = false;
    consecutiveFailCount = 0;
    int32_t newCh = findWiFiChannel(WIFI_SSID);
    syncEspNowChannel(newCh);
  }

  // Baca perintah uji satu huruf dari Serial Monitor (UART0)
  while (Serial.available() > 0) {
    char cmd = static_cast<char>(tolower(Serial.read()));
    if (cmd == '\r' || cmd == '\n' || cmd == ' ') continue;

    if (cmd == 'a' || cmd == 's') {
      pendingAttack = cmd;
      Serial.printf("\n>> Perintah '%c' diterima. Manipulasi aktif pada paket berikutnya...\n", cmd);
    } else if (cmd == 'r') {
      if (hasLastPkt) {
        Serial.printf("\n=== [UJI REPLAY ATTACK] Mengirim ulang paket lama Seq:%lu ===\n",
                      (unsigned long)lastSentPkt.seqNum);
        esp_now_send(receiverMacAddress, reinterpret_cast<uint8_t *>(&lastSentPkt), sizeof(lastSentPkt));
      } else {
        Serial.println("\n>> Belum ada paket valid sebelumnya untuk diulang.");
      }
    }
  }

  unsigned long now = millis();
  if (now - lastSendMillis >= SEND_INTERVAL_MS) {
    lastSendMillis = now;

    SensorPayload plain;
    plain.mq2Analog  = readAdcAverage(PIN_MQ2_AO);
    plain.mq7Analog  = readAdcAverage(PIN_MQ7_AO);
    plain.mq2Digital = static_cast<uint8_t>(digitalRead(PIN_MQ2_DO));
    plain.mq7Digital = static_cast<uint8_t>(digitalRead(PIN_MQ7_DO));

    SecureEspNowPacket pkt;
    pkt.version = 0x01;
    pkt.seqNum  = ++txSeqCounter;
    memcpy(pkt.nonce, &pkt.seqNum, 4);
    esp_fill_random(pkt.nonce + 4, 12);

    // 1. Enkripsi Ascon-128a
    unsigned long t0 = micros();
    ascon128a_encrypt(ASCON_KEY, pkt.nonce,
                      reinterpret_cast<const uint8_t *>(&pkt), AD_LEN,
                      reinterpret_cast<const uint8_t *>(&plain), sizeof(plain),
                      pkt.ciphertext, pkt.tag);
    unsigned long tAscon = micros() - t0;

    // Perintah 'a': rusak 1 bit Tag Ascon SEBELUM tanda tangan ECDSA
    if (pendingAttack == 'a') {
      pkt.tag[0] ^= 0x01;
      Serial.println("\n!!! [UJI ASCON] 1 bit Tag Ascon sengaja diubah (ECDSA tetap valid) !!!");
    }

    // 2. Tanda tangani paket dengan ECDSA P-256
    unsigned long t1 = micros();
    bool signedOk = signPacketEcdsa(pkt);
    unsigned long tEcdsa = micros() - t1;
    if (!signedOk) return;

    // Perintah 's': rusak 1 bit Ciphertext SETELAH tanda tangan ECDSA (simulasi MITM)
    if (pendingAttack == 's') {
      pkt.ciphertext[0] ^= 0x01;
      Serial.println("\n!!! [UJI MITM] 1 bit Ciphertext diubah setelah ditandatangani !!!");
    }

    Serial.printf("\n--- [ESP 1 TX | Seq: %lu] ---\n", (unsigned long)pkt.seqNum);
    Serial.printf("Nilai Sensor         : M2=%u (D:%u) | M7=%u (D:%u)\n",
                  plain.mq2Analog, plain.mq2Digital, plain.mq7Analog, plain.mq7Digital);
    printHex("Plaintext  (6 byte)  : ", reinterpret_cast<const uint8_t *>(&plain), sizeof(plain));
    printHex("Nonce     (16 byte)  : ", pkt.nonce, sizeof(pkt.nonce));
    printHex("Ciphertext (6 byte)  : ", pkt.ciphertext, sizeof(pkt.ciphertext));
    printHex("Ascon Tag (16 byte)  : ", pkt.tag, sizeof(pkt.tag));
    Serial.printf("Waktu                : Ascon=%lu us | ECDSA Sign=%lu us\n", tAscon, tEcdsa);

    if (pendingAttack == '\0') {
      memcpy(&lastSentPkt, &pkt, sizeof(pkt));
      hasLastPkt = true;
    }
    pendingAttack = '\0';

    esp_now_send(receiverMacAddress, reinterpret_cast<uint8_t *>(&pkt), sizeof(pkt));
  }
}
