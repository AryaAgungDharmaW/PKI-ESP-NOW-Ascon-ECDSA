#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_now.h>
#include <esp_idf_version.h>
#include <esp_random.h>
#include <esp_timer.h>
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
// lalu salin MAC Address yang muncul (contoh: AA:BB:CC:DD:EE:FF) ke array ini.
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

constexpr unsigned long SEND_INTERVAL_MS  = 2000;
constexpr uint8_t       ADC_SAMPLES       = 16;
constexpr uint8_t       BENCH_ITERATIONS  = 31;
constexpr unsigned long BENCH_ACK_TIMEOUT = 1500;  // ms

// --- Struktur Plaintext Sensor (6 byte) ---
typedef struct __attribute__((packed)) {
  uint16_t mq2Analog;
  uint16_t mq7Analog;
  uint8_t  mq2Digital;
  uint8_t  mq7Digital;
} SensorPayload;

// --- Struktur Paket Aman Produksi & Benchmark S4 (107 byte) ---
typedef struct __attribute__((packed)) {
  uint8_t  version;   // 0x01 = produksi normal | 0xB4 = benchmark S4
  uint32_t seqNum;
  uint8_t  nonce[16];
  uint8_t  ciphertext[sizeof(SensorPayload)];
  uint8_t  tag[16];
  uint8_t  signature[64];
} SecureEspNowPacket;

// --- Struktur Paket Benchmark S0-S3, Kontrol, & ACK ---
typedef struct __attribute__((packed)) {
  SensorPayload data;
} BenchS0Packet;  // 6 Byte

typedef struct __attribute__((packed)) {
  uint8_t nonce[16];
  uint8_t ciphertext[sizeof(SensorPayload)];
} BenchS1Packet;  // 22 Byte

typedef struct __attribute__((packed)) {
  uint8_t  version;  // 0xB2
  uint32_t seqNum;
  uint8_t  nonce[16];
  uint8_t  plaintext[sizeof(SensorPayload)];
  uint8_t  tag[16];
} BenchS2Packet;  // 43 Byte

typedef struct __attribute__((packed)) {
  uint8_t       version;  // 0xB3
  uint32_t      seqNum;
  SensorPayload data;
  uint8_t       signature[64];
} BenchS3Packet;  // 75 Byte

typedef struct __attribute__((packed)) {
  uint8_t  magic[2];  // 0xB5, 0xCC
  uint8_t  cmd;       // 1 = START/PROGRESS, 2 = END
  uint8_t  mode;      // 0..4
  uint8_t  iter;      // 1..31
  uint8_t  total;     // 1 atau 31
  uint16_t reserved;
} BenchCtrlPacket;  // 8 Byte

typedef struct __attribute__((packed)) {
  uint8_t  magic[2];  // 0xB5, 0xAC
  uint8_t  mode;
  uint8_t  iter;
  uint8_t  valid;
  uint8_t  reserved;
  uint16_t seqEcho;
  uint32_t rxCryptoUs;
  uint32_t rxHoldUs;
  uint32_t rxPeakHeapDrop;
} BenchAckPacket;  // 20 Byte

static_assert(sizeof(SensorPayload)      == 6,   "SensorPayload harus 6 byte");
static_assert(sizeof(BenchS0Packet)      == 6,   "BenchS0Packet harus 6 byte");
static_assert(sizeof(BenchS1Packet)      == 22,  "BenchS1Packet harus 22 byte");
static_assert(sizeof(BenchS2Packet)      == 43,  "BenchS2Packet harus 43 byte");
static_assert(sizeof(BenchS3Packet)      == 75,  "BenchS3Packet harus 75 byte");
static_assert(sizeof(SecureEspNowPacket) == 107, "SecureEspNowPacket harus 107 byte");
static_assert(sizeof(BenchCtrlPacket)    == 8,   "BenchCtrlPacket harus 8 byte");
static_assert(sizeof(BenchAckPacket)     == 20,  "BenchAckPacket harus 20 byte");

struct ModeStats {
  uint16_t pktSize;
  uint16_t okCount;
  double   sumTxUs;
  uint32_t minTxUs;
  uint32_t maxTxUs;
  double   sumRxUs;
  uint32_t minRxUs;
  uint32_t maxRxUs;
  double   sumAirUs;
  double   sumE2eUs;
  uint32_t peakHeapDrop;
};

struct SingleRunResult {
  bool     ok;
  bool     rxValid;
  uint16_t pktSize;
  uint32_t adcUs;
  uint32_t txUs;
  uint32_t rxUs;
  uint32_t airUs;
  uint32_t e2eUs;
  uint32_t peakHeapDrop;
};

constexpr size_t AD_LEN        = 5;
constexpr size_t SIGNED_LEN    = offsetof(SecureEspNowPacket, signature);
constexpr size_t S3_SIGNED_LEN = offsetof(BenchS3Packet, signature);

mbedtls_ecp_group ecdsaGrp;
mbedtls_mpi ecdsaPrivD;

esp_now_peer_info_t peerInfo;
unsigned long lastSendMillis = 0;
uint32_t txSeqCounter = 0;
uint32_t benchSeqCounter = 0;
int32_t currentWifiChannel = 1;
volatile uint8_t consecutiveFailCount = 0;
volatile bool needChannelResync = false;
volatile bool benchActive = false;

// Buffer penerimaan ACK Benchmark dari ESP 2 (Receiver)
BenchAckPacket benchAckBuf;
volatile bool benchAckReceived = false;
volatile uint64_t benchAckRecvUs = 0;
portMUX_TYPE benchMux = portMUX_INITIALIZER_UNLOCKED;

// Sampler peak heap drop berbasis esp_timer (berjalan paralel di task timer)
esp_timer_handle_t heapSamplerTimer = nullptr;
volatile uint32_t heapSampleLowest = 0;

void IRAM_ATTR heapSamplerCb(void *arg) {
  (void)arg;
  uint32_t cur = esp_get_free_heap_size();
  if (cur < heapSampleLowest) {
    heapSampleLowest = cur;
  }
}

uint32_t startHeapMonitor() {
  uint32_t startFree = esp_get_free_heap_size();
  heapSampleLowest = startFree;
  if (heapSamplerTimer != nullptr) {
    esp_timer_start_periodic(heapSamplerTimer, 500);
  }
  return startFree;
}

uint32_t stopHeapMonitor(uint32_t startFree) {
  if (heapSamplerTimer != nullptr) {
    esp_timer_stop(heapSamplerTimer);
  }
  uint32_t endFree = esp_get_free_heap_size();
  uint32_t lowest = heapSampleLowest;
  if (endFree < lowest) lowest = endFree;
  return (startFree > lowest) ? (startFree - lowest) : 0;
}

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

// Helper S1 Confidentiality-only (Ascon-128a keystream tanpa AD & tanpa Tag)
static inline void ascon128a_crypt_only(const uint8_t key[16],
                                        const uint8_t nonce[16],
                                        const uint8_t *in, size_t len,
                                        uint8_t *out) {
  const uint64_t K0 = ascon_load64_be(key);
  const uint64_t K1 = ascon_load64_be(key + 8);
  AsconState s;
  s.x0 = 0x80800C0800000000ULL;
  s.x1 = K0;
  s.x2 = K1;
  s.x3 = ascon_load64_be(nonce);
  s.x4 = ascon_load64_be(nonce + 8);
  ascon_permute(s, 12);
  s.x3 ^= K0;
  s.x4 ^= K1;
  s.x4 ^= 1ULL;

  for (size_t i = 0; i < len && i < 8; i++) {
    uint8_t ks = static_cast<uint8_t>(s.x0 >> (56 - 8 * i));
    out[i] = in[i] ^ ks;
  }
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
  (void)tx_info;
#else
void OnDataSent(const uint8_t *mac_addr, esp_now_send_status_t status) {
  (void)mac_addr;
#endif
  if (status == ESP_NOW_SEND_SUCCESS) {
    consecutiveFailCount = 0;
  } else {
    uint8_t fails = consecutiveFailCount + 1;
    consecutiveFailCount = fails;
    if (fails >= 3 && !benchActive) {
      needChannelResync = true;
    }
  }
  if (!benchActive) {
    Serial.printf("Status Radio ESP-NOW : %s (Ch %ld)\n",
                  status == ESP_NOW_SEND_SUCCESS ? "TERKIRIM" : "GAGAL", (long)currentWifiChannel);
  }
}

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
void OnBenchAckRecv(const esp_now_recv_info_t *recv_info, const uint8_t *incomingData, int len) {
  (void)recv_info;
#else
void OnBenchAckRecv(const uint8_t *mac, const uint8_t *incomingData, int len) {
  (void)mac;
#endif
  if (len != static_cast<int>(sizeof(BenchAckPacket))) return;
  if (incomingData[0] != 0xB5 || incomingData[1] != 0xAC) return;

  uint64_t nowUs = static_cast<uint64_t>(esp_timer_get_time());
  portENTER_CRITICAL_ISR(&benchMux);
  memcpy(&benchAckBuf, incomingData, sizeof(BenchAckPacket));
  benchAckRecvUs = nowUs;
  benchAckReceived = true;
  portEXIT_CRITICAL_ISR(&benchMux);
}

uint16_t readAdcAverage(uint8_t pin) {
  uint32_t sum = 0;
  for (uint8_t i = 0; i < ADC_SAMPLES; i++) sum += analogRead(pin);
  return static_cast<uint16_t>(sum / ADC_SAMPLES);
}

bool signBytesEcdsa(const uint8_t *data, size_t dataLen, uint8_t sigOut[64]) {
  uint8_t hash[32];
  mbedtls_sha256(data, dataLen, hash, 0);

  mbedtls_mpi r, s;
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  int ret = mbedtls_ecdsa_sign(&ecdsaGrp, &r, &s, &ecdsaPrivD,
                               hash, sizeof(hash), espHwRng, NULL);
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&r, sigOut, 32);
    if (ret == 0) ret = mbedtls_mpi_write_binary(&s, sigOut + 32, 32);
  }

  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  return (ret == 0);
}

bool signPacketEcdsa(SecureEspNowPacket &pkt) {
  return signBytesEcdsa(reinterpret_cast<const uint8_t *>(&pkt), SIGNED_LEN, pkt.signature);
}

const char *modeShortName(uint8_t mode) {
  switch (mode) {
    case 0: return "S0: Baseline";
    case 1: return "S1: Ascon (C)";
    case 2: return "S2: Ascon Tag (I)";
    case 3: return "S3: ECDSA (A)";
    case 4: return "S4: Full CIA";
    default: return "Unknown";
  }
}

const char *modeFullTitle(uint8_t mode) {
  switch (mode) {
    case 0: return "Mode S0: Baseline Plaintext (6 Byte)";
    case 1: return "Mode S1: Confidentiality - Ascon-AEAD128 (22 Byte)";
    case 2: return "Mode S2: Integrity - Ascon-AEAD128 Tag 128-bit (43 Byte)";
    case 3: return "Mode S3: Authentication - ECDSA secp256r1 (75 Byte)";
    case 4: return "Mode S4: Gabungan CIA - Ascon-128a + ECDSA P-256 (107 Byte)";
    default: return "Mode Tidak Dikenal";
  }
}

uint16_t modePacketSize(uint8_t mode) {
  switch (mode) {
    case 0: return sizeof(BenchS0Packet);
    case 1: return sizeof(BenchS1Packet);
    case 2: return sizeof(BenchS2Packet);
    case 3: return sizeof(BenchS3Packet);
    case 4: return sizeof(SecureEspNowPacket);
    default: return 0;
  }
}

void sendBenchCtrl(uint8_t cmd, uint8_t mode, uint8_t iter, uint8_t total) {
  BenchCtrlPacket ctrl;
  ctrl.magic[0] = 0xB5;
  ctrl.magic[1] = 0xCC;
  ctrl.cmd      = cmd;
  ctrl.mode     = mode;
  ctrl.iter     = iter;
  ctrl.total    = total;
  ctrl.reserved = 0;
  esp_now_send(receiverMacAddress, reinterpret_cast<const uint8_t *>(&ctrl), sizeof(ctrl));
  delay(20);
}

SingleRunResult runSingleBenchmarkPacket(uint8_t mode, uint8_t iter) {
  SingleRunResult res = {};
  res.pktSize = modePacketSize(mode);

  // 1. Ukur pembacaan ADC (16x oversampling MQ-2 & MQ-7 + DO)
  uint64_t tAdc0 = static_cast<uint64_t>(esp_timer_get_time());
  SensorPayload plain;
  plain.mq2Analog  = readAdcAverage(PIN_MQ2_AO);
  plain.mq7Analog  = readAdcAverage(PIN_MQ7_AO);
  plain.mq2Digital = static_cast<uint8_t>(digitalRead(PIN_MQ2_DO));
  plain.mq7Digital = static_cast<uint8_t>(digitalRead(PIN_MQ7_DO));
  res.adcUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tAdc0);

  uint8_t txBuf[sizeof(SecureEspNowPacket)];
  uint32_t seq = ++benchSeqCounter;

  // 2. Ukur komputasi kriptografi TX & peak RAM heap drop
  uint32_t heapStart = startHeapMonitor();
  uint64_t tTx0 = static_cast<uint64_t>(esp_timer_get_time());

  if (mode == 0) {
    BenchS0Packet pkt;
    pkt.data = plain;
    memcpy(txBuf, &pkt, sizeof(pkt));
  } else if (mode == 1) {
    BenchS1Packet pkt;
    memcpy(pkt.nonce, &seq, 4);
    esp_fill_random(pkt.nonce + 4, 12);
    ascon128a_crypt_only(ASCON_KEY, pkt.nonce,
                         reinterpret_cast<const uint8_t *>(&plain), sizeof(plain),
                         pkt.ciphertext);
    memcpy(txBuf, &pkt, sizeof(pkt));
  } else if (mode == 2) {
    BenchS2Packet pkt;
    pkt.version = 0xB2;
    pkt.seqNum  = seq;
    memcpy(pkt.nonce, &seq, 4);
    esp_fill_random(pkt.nonce + 4, 12);
    memcpy(pkt.plaintext, &plain, sizeof(plain));
    uint8_t dummyCt[sizeof(SensorPayload)];
    ascon128a_encrypt(ASCON_KEY, pkt.nonce,
                      reinterpret_cast<const uint8_t *>(&pkt), AD_LEN,
                      pkt.plaintext, sizeof(plain),
                      dummyCt, pkt.tag);
    memcpy(txBuf, &pkt, sizeof(pkt));
  } else if (mode == 3) {
    BenchS3Packet pkt;
    pkt.version = 0xB3;
    pkt.seqNum  = seq;
    pkt.data    = plain;
    signBytesEcdsa(reinterpret_cast<const uint8_t *>(&pkt), S3_SIGNED_LEN, pkt.signature);
    memcpy(txBuf, &pkt, sizeof(pkt));
  } else {
    SecureEspNowPacket pkt;
    pkt.version = 0xB4;  // Penanda khusus Benchmark S4 (terpisah dari produksi 0x01)
    pkt.seqNum  = seq;
    memcpy(pkt.nonce, &seq, 4);
    esp_fill_random(pkt.nonce + 4, 12);
    ascon128a_encrypt(ASCON_KEY, pkt.nonce,
                      reinterpret_cast<const uint8_t *>(&pkt), AD_LEN,
                      reinterpret_cast<const uint8_t *>(&plain), sizeof(plain),
                      pkt.ciphertext, pkt.tag);
    signPacketEcdsa(pkt);
    memcpy(txBuf, &pkt, sizeof(pkt));
  }

  res.txUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tTx0);
  uint32_t txHeapDrop = stopHeapMonitor(heapStart);

  // 3. Kirim paket via ESP-NOW & tunggu ACK berisi waktu kripto RX + hitung RTT/2
  portENTER_CRITICAL(&benchMux);
  benchAckReceived = false;
  portEXIT_CRITICAL(&benchMux);

  uint64_t tSend0 = static_cast<uint64_t>(esp_timer_get_time());
  esp_err_t err = esp_now_send(receiverMacAddress, txBuf, res.pktSize);
  if (err != ESP_OK) {
    res.ok = false;
    return res;
  }

  unsigned long waitStart = millis();
  while (!benchAckReceived && (millis() - waitStart < BENCH_ACK_TIMEOUT)) {
    delay(1);
    yield();
  }

  if (!benchAckReceived) {
    res.ok = false;
    return res;
  }

  BenchAckPacket ack;
  uint64_t ackArrivalUs = 0;
  portENTER_CRITICAL(&benchMux);
  memcpy(&ack, &benchAckBuf, sizeof(BenchAckPacket));
  ackArrivalUs = benchAckRecvUs;
  benchAckReceived = false;
  portEXIT_CRITICAL(&benchMux);

  if (ack.mode != mode) {
    res.ok = false;
    return res;
  }

  uint64_t rawRttUs = (ackArrivalUs > tSend0) ? (ackArrivalUs - tSend0) : 0;
  uint64_t pureAirRttUs = (rawRttUs > ack.rxHoldUs) ? (rawRttUs - ack.rxHoldUs) : 0;

  res.ok           = true;
  res.rxValid      = (ack.valid == 1);
  res.rxUs         = ack.rxCryptoUs;
  res.airUs        = static_cast<uint32_t>(pureAirRttUs / 2ULL);
  res.e2eUs        = res.adcUs + res.txUs + res.airUs + res.rxUs;
  res.peakHeapDrop = (ack.rxPeakHeapDrop > txHeapDrop) ? ack.rxPeakHeapDrop : txHeapDrop;
  (void)iter;
  return res;
}

void runSingleModePreview(uint8_t mode) {
  benchActive = true;
  sendBenchCtrl(1, mode, 1, 1);

  SingleRunResult r = runSingleBenchmarkPacket(mode, 1);
  if (!r.ok) {
    delay(30);
    r = runSingleBenchmarkPacket(mode, 1);
  }

  sendBenchCtrl(2, mode, 1, 1);
  benchActive = false;
  lastSendMillis = millis();

  uint16_t overheadB = (r.pktSize > sizeof(SensorPayload)) ? (r.pktSize - sizeof(SensorPayload)) : 0;
  double overheadPct = (static_cast<double>(overheadB) / static_cast<double>(sizeof(SensorPayload))) * 100.0;

  Serial.printf("\n>> [UJI SATUAN %s]\n", modeFullTitle(mode));
  Serial.printf("Ukuran Plaintext : %u Byte -> Paket Akhir: %u Byte (+%u B / +%.1f%%)\n",
                (unsigned)sizeof(SensorPayload), (unsigned)r.pktSize, (unsigned)overheadB, overheadPct);
  if (r.ok) {
    Serial.printf("Waktu ADC (16x)  : %lu us (%.3f ms)\n", (unsigned long)r.adcUs, r.adcUs / 1000.0);
    Serial.printf("Waktu TX (Kripto): %lu us (%.3f ms)\n", (unsigned long)r.txUs, r.txUs / 1000.0);
    Serial.printf("Waktu RX (Kripto): %lu us (%.3f ms)\n", (unsigned long)r.rxUs, r.rxUs / 1000.0);
    Serial.printf("Latency ESP-NOW  : %.3f ms (RTT/2)\n", r.airUs / 1000.0);
    Serial.printf("Total End-to-End : %.3f ms | Peak Heap Drop: %lu B | Status RX: %s (ACK OK)\n\n",
                  r.e2eUs / 1000.0, (unsigned long)r.peakHeapDrop, r.rxValid ? "VALID" : "INVALID");
  } else {
    Serial.println("Status           : TIMEOUT (ACK dari ESP 2 tidak diterima, cek koneksi/kanal ESP-NOW)\n");
  }
}

void runFullBenchmarkS0toS4() {
  benchActive = true;
  ModeStats stats[5];

  Serial.printf("\n>> [BENCHMARK] Memulai pengujian performa S0-S4 (%u iterasi/mode = %u paket ESP-NOW)...\n",
                (unsigned)BENCH_ITERATIONS, (unsigned)(BENCH_ITERATIONS * 5));

  for (uint8_t m = 0; m < 5; m++) {
    stats[m] = {};
    stats[m].pktSize = modePacketSize(m);
    stats[m].minTxUs = UINT32_MAX;
    stats[m].minRxUs = UINT32_MAX;

    Serial.printf("\n--- %s ---\n", modeFullTitle(m));
    sendBenchCtrl(1, m, 0, BENCH_ITERATIONS);

    for (uint8_t it = 1; it <= BENCH_ITERATIONS; it++) {
      SingleRunResult r = runSingleBenchmarkPacket(m, it);
      if (!r.ok) {
        delay(25);
        r = runSingleBenchmarkPacket(m, it);
      }

      if (r.ok) {
        stats[m].okCount++;
        stats[m].sumTxUs  += r.txUs;
        stats[m].sumRxUs  += r.rxUs;
        stats[m].sumAirUs += r.airUs;
        stats[m].sumE2eUs += r.e2eUs;
        if (r.txUs < stats[m].minTxUs) stats[m].minTxUs = r.txUs;
        if (r.txUs > stats[m].maxTxUs) stats[m].maxTxUs = r.txUs;
        if (r.rxUs < stats[m].minRxUs) stats[m].minRxUs = r.rxUs;
        if (r.rxUs > stats[m].maxRxUs) stats[m].maxRxUs = r.rxUs;
        if (r.peakHeapDrop > stats[m].peakHeapDrop) stats[m].peakHeapDrop = r.peakHeapDrop;

        Serial.printf("[S%u #%02u/%02u] Pkt:%3uB | ADC:%4lu us | TX:%7lu us | RX:%7lu us | Air(RTT/2):%6.3f ms | E2E:%7.3f ms | HeapDrop:%5lu B | ACK:%s\n",
                      (unsigned)m, (unsigned)it, (unsigned)BENCH_ITERATIONS,
                      (unsigned)r.pktSize, (unsigned long)r.adcUs,
                      (unsigned long)r.txUs, (unsigned long)r.rxUs,
                      r.airUs / 1000.0, r.e2eUs / 1000.0,
                      (unsigned long)r.peakHeapDrop,
                      r.rxValid ? "OK" : "FAIL");
      } else {
        Serial.printf("[S%u #%02u/%02u] Pkt:%3uB | ACK: TIMEOUT\n",
                      (unsigned)m, (unsigned)it, (unsigned)BENCH_ITERATIONS, (unsigned)r.pktSize);
      }
      delay(15);
      yield();
    }
  }

  sendBenchCtrl(2, 4, BENCH_ITERATIONS, BENCH_ITERATIONS);

  // Cetak Tabel Ringkasan 3.1
  Serial.println("\n======================================================================================================");
  Serial.printf("RINGKASAN TABEL 3.1 - WAKTU KOMPUTASI KRIPTOGRAFI (N = %u ITERASI, ESP32 @ %lu MHz)\n",
                (unsigned)BENCH_ITERATIONS, (unsigned long)getCpuFrequencyMhz());
  Serial.println("======================================================================================================");
  Serial.println("Mode              | Iter | TX Mean (us) | TX Min-Maks (us)  | RX Mean (us) | RX Min-Maks (us)  | Total Kripto");
  Serial.println("------------------+------+--------------+-------------------+--------------+-------------------+-------------");
  for (uint8_t m = 0; m < 5; m++) {
    if (stats[m].okCount == 0) {
      Serial.printf("%-17s |   0  |          N/A |               N/A |          N/A |               N/A |          N/A\n",
                    modeShortName(m));
      continue;
    }
    double txMean = stats[m].sumTxUs / stats[m].okCount;
    double rxMean = stats[m].sumRxUs / stats[m].okCount;
    double totUs  = txMean + rxMean;
    char totStr[20];
    if (totUs >= 1000.0) {
      snprintf(totStr, sizeof(totStr), "%7.2f ms", totUs / 1000.0);
    } else {
      snprintf(totStr, sizeof(totStr), "%7.1f us", totUs);
    }
    Serial.printf("%-17s |  %2u  | %12.1f | %7lu - %7lu | %12.1f | %7lu - %7lu | %s\n",
                  modeShortName(m), (unsigned)stats[m].okCount,
                  txMean, (unsigned long)stats[m].minTxUs, (unsigned long)stats[m].maxTxUs,
                  rxMean, (unsigned long)stats[m].minRxUs, (unsigned long)stats[m].maxRxUs,
                  totStr);
  }

  // Cetak Tabel Ringkasan 3.2
  Serial.println("\n======================================================================================================");
  Serial.println("RINGKASAN TABEL 3.2 - LATENCY, OVERHEAD PAKET, & RAM HEAP (Plaintext = 6 Byte)");
  Serial.println("======================================================================================================");
  Serial.println("Mode              | Plain | Pkt Akhir | Overhead          | ESP-NOW (ms) | E2E Total (ms) | Peak RAM (B) | Sukses");
  Serial.println("------------------+-------+-----------+-------------------+--------------+----------------+--------------+-------");
  for (uint8_t m = 0; m < 5; m++) {
    uint16_t ovB = (stats[m].pktSize > sizeof(SensorPayload)) ? (stats[m].pktSize - sizeof(SensorPayload)) : 0;
    double ovPct = (static_cast<double>(ovB) / static_cast<double>(sizeof(SensorPayload))) * 100.0;
    if (stats[m].okCount == 0) {
      Serial.printf("%-17s |   6 B | %5u B   | +%3u B (%6.1f%%) |          N/A |            N/A |          N/A |  0/%u\n",
                    modeShortName(m), (unsigned)stats[m].pktSize, (unsigned)ovB, ovPct, (unsigned)BENCH_ITERATIONS);
      continue;
    }
    double airMs = (stats[m].sumAirUs / stats[m].okCount) / 1000.0;
    double e2eMs = (stats[m].sumE2eUs / stats[m].okCount) / 1000.0;
    Serial.printf("%-17s |   6 B | %5u B   | +%3u B (%6.1f%%) | %9.3f ms | %11.3f ms | %10lu B | %2u/%u\n",
                  modeShortName(m), (unsigned)stats[m].pktSize, (unsigned)ovB, ovPct,
                  airMs, e2eMs, (unsigned long)stats[m].peakHeapDrop,
                  (unsigned)stats[m].okCount, (unsigned)BENCH_ITERATIONS);
  }
  Serial.println("======================================================================================================");
  Serial.println(">> [BENCHMARK SELESAI] Kembali ke mode monitoring normal (S4 + LCD + LED + Blynk)...\n");

  benchActive = false;
  lastSendMillis = millis();
}

void printCommandMenu() {
  Serial.println("\n=== ESP 1 TX (ASCON-128a + ECDSA P-256 + ESP-NOW) ===");
  Serial.println("Perintah Serial Monitor (ketik 1 huruf lalu Enter):");
  Serial.println("  [a] Uji Rusak Tag Ascon   | [s] Uji MITM Ciphertext | [r] Uji Replay Attack");
  Serial.println("  [b] Benchmark Otomatis S0-S4 (31 Iterasi + Tabel Ringkasan)");
  Serial.println("  [0] Uji S0 (Baseline 6B)  | [1] Uji S1 (Ascon C 22B)| [2] Uji S2 (Ascon I 43B)");
  Serial.println("  [3] Uji S3 (ECDSA A 75B)  | [4] Uji S4 (Full CIA 107B) | [h] Bantuan Menu");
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

  esp_timer_create_args_t timerArgs = {};
  timerArgs.callback = &heapSamplerCb;
  timerArgs.name = "tx_heap_mon";
  esp_timer_create(&timerArgs, &heapSamplerTimer);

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
  esp_now_register_recv_cb(OnBenchAckRecv);
  syncEspNowChannel(detectedCh);

  printCommandMenu();
}

void loop() {
  if (needChannelResync) {
    needChannelResync = false;
    consecutiveFailCount = 0;
    int32_t newCh = findWiFiChannel(WIFI_SSID);
    syncEspNowChannel(newCh);
  }

  // Baca perintah uji & benchmark satu huruf dari Serial Monitor (UART0)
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
    } else if (cmd == 'b') {
      runFullBenchmarkS0toS4();
      return;
    } else if (cmd >= '0' && cmd <= '4') {
      runSingleModePreview(static_cast<uint8_t>(cmd - '0'));
      return;
    } else if (cmd == 'h') {
      printCommandMenu();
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
