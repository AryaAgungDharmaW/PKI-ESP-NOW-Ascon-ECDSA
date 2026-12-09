// =========================================================================
// 1. KONFIGURASI BLYNK CLOUD (Siap pakai & terintegrasi ke Web Dashboard)
// Kredensial di bawah ini sudah terhubung ke web dashboard "Encrypted Gas
// Sensor" (V0: FLAMMABLE, V1: SAFE, V2: CO, V3: CAUTION, V4: WARNING).
// Jika ingin memakai dashboard Blynk milik Anda sendiri, silakan ganti
// ketiga nilai #define di bawah ini sesuai Template di akun Blynk Anda.
// =========================================================================
#define BLYNK_TEMPLATE_ID   "TMPL6b5YRQWx_"
#define BLYNK_TEMPLATE_NAME "Encrypted Gas Sensor"
#define BLYNK_AUTH_TOKEN    "pbYnDQeNld_NZLD1Z16JvtnVkaQu2PN7"
#define BLYNK_PRINT         Serial

#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_now.h>
#include <esp_idf_version.h>
#include <esp_timer.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <BlynkSimpleEsp32.h>
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include "ascon_aead.h"

// =========================================================================
// 2. KONFIGURASI WI-FI 2,4 GHz (WAJIB DISESUAIKAN)
// Ganti dengan nama SSID dan Password Wi-Fi 2,4 GHz Anda (ESP32 tidak
// mendukung Wi-Fi 5 GHz). Pastikan WIFI_SSID di sini SAMA PERSIS dengan
// WIFI_SSID pada ESP32_Transmitter.ino agar kanal ESP-NOW otomatis sinkron.
// =========================================================================
constexpr char WIFI_SSID[] = "NAMA_WIFI_ANDA";
constexpr char WIFI_PASS[] = "PASSWORD_WIFI_ANDA";

// --- Pin Perangkat Keras ESP 2 (I2C via GPIO Matrix & 3 LED indikator) ---
constexpr uint8_t PIN_I2C_SDA    = 21;
constexpr uint8_t PIN_I2C_SCL    = 22;
constexpr uint8_t PIN_LED_MERAH  = 25;
constexpr uint8_t PIN_LED_KUNING = 26;
constexpr uint8_t PIN_LED_HIJAU  = 27;

constexpr uint8_t LCD_ADDR = 0x27;  // Ubah ke 0x3F jika alamat I2C LCD Anda 0x3F
LiquidCrystal_I2C lcd(LCD_ADDR, 16, 2);

// =========================================================================
// 3. KUNCI KRIPTOGRAFI ASCON-128a & ECDSA P-256 (WAJIB DIGENERATE SENDIRI!)
// Jalankan sketch Buat_Kunci/Buat_Kunci.ino pada salah satu ESP32, lalu
// salin hasil output Serial Monitor ke sini:
//   - ASCON_KEY     : HARUS SAMA di ESP32_Transmitter.ino & ESP32_Receive.ino
//   - ECDSA_PUB_KEY : Kunci Publik (65 byte, diawali 0x04), HANYA di Receiver
// =========================================================================
const uint8_t ASCON_KEY[16] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

const uint8_t ECDSA_PUB_KEY[65] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00
};

constexpr uint16_t MQ2_WASPADA     = 1200;
constexpr uint16_t MQ2_BAHAYA      = 2200;
constexpr uint16_t MQ7_WASPADA     = 1200;
constexpr uint16_t MQ7_BAHAYA      = 2200;
constexpr unsigned long TIMEOUT_MS       = 6000;
constexpr unsigned long ERROR_HOLD_MS    = 4000;  // Tahan teks error di LCD 4 detik
constexpr unsigned long BENCH_GUARD_MS   = 8000;  // Auto-keluar mode benchmark jika TX berhenti

typedef struct __attribute__((packed)) {
  uint16_t mq2Analog;
  uint16_t mq7Analog;
  uint8_t  mq2Digital;
  uint8_t  mq7Digital;
} SensorPayload;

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
  uint8_t  iter;      // 0..31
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

constexpr size_t AD_LEN        = 5;
constexpr size_t SIGNED_LEN    = offsetof(SecureEspNowPacket, signature);
constexpr size_t S3_SIGNED_LEN = offsetof(BenchS3Packet, signature);

mbedtls_ecp_group ecdsaGrp;
mbedtls_ecp_point ecdsaPubQ;

// Buffer paket produksi normal
SecureEspNowPacket rxBuffer;
volatile bool newPacketAvailable = false;
volatile unsigned long lastValidRecvMillis = 0;
portMUX_TYPE rxMux = portMUX_INITIALIZER_UNLOCKED;

// Buffer paket benchmark S0-S4
uint8_t benchRxBuf[sizeof(SecureEspNowPacket)];
uint8_t benchSrcMac[6] = {0};
volatile uint16_t benchRxLen = 0;
volatile uint64_t benchRxIsrUs = 0;
volatile bool benchPacketReady = false;

BenchCtrlPacket benchCtrlBuf;
volatile bool benchCtrlReady = false;
bool benchModeActive = false;
unsigned long lastBenchActivityMs = 0;
uint8_t benchModeCounter[5] = {0};
uint8_t benchTotalTarget = 31;

// Sampler peak heap drop berbasis esp_timer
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

uint32_t lastValidSeqNum = 0;
bool connectionLostShown = false;
bool errorHoldActive = false;
unsigned long errorStartMillis = 0;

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

void printHex(const char *label, const uint8_t *buf, size_t len) {
  Serial.print(label);
  for (size_t i = 0; i < len; i++) {
    Serial.printf("%02X%s", buf[i], (i + 1 < len) ? " " : "");
  }
  Serial.println();
}

void ensureTxPeerRegistered(const uint8_t mac[6]) {
  if (!esp_now_is_peer_exist(mac)) {
    esp_now_peer_info_t p = {};
    memcpy(p.peer_addr, mac, 6);
    p.channel = 0;  // Ikuti kanal Wi-Fi aktif secara otomatis
    p.encrypt = false;
    esp_now_add_peer(&p);
  }
}

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
void OnDataRecv(const esp_now_recv_info_t *recv_info, const uint8_t *incomingData, int len) {
  const uint8_t *srcAddr = recv_info->src_addr;
#else
void OnDataRecv(const uint8_t *mac, const uint8_t *incomingData, int len) {
  const uint8_t *srcAddr = mac;
#endif
  uint64_t isrNowUs = static_cast<uint64_t>(esp_timer_get_time());

  // 1. Paket kontrol benchmark (8 byte, magic 0xB5 0xCC)
  if (len == static_cast<int>(sizeof(BenchCtrlPacket)) &&
      incomingData[0] == 0xB5 && incomingData[1] == 0xCC) {
    portENTER_CRITICAL_ISR(&rxMux);
    memcpy(&benchCtrlBuf, incomingData, sizeof(BenchCtrlPacket));
    memcpy(benchSrcMac, srcAddr, 6);
    benchCtrlReady = true;
    portEXIT_CRITICAL_ISR(&rxMux);
    return;
  }

  // 2. Paket data benchmark: S0(6B), S1(22B), S2(43B), S3(75B), S4(107B & version==0xB4)
  bool isBenchData = (len == static_cast<int>(sizeof(BenchS0Packet))) ||
                     (len == static_cast<int>(sizeof(BenchS1Packet))) ||
                     (len == static_cast<int>(sizeof(BenchS2Packet)) && incomingData[0] == 0xB2) ||
                     (len == static_cast<int>(sizeof(BenchS3Packet)) && incomingData[0] == 0xB3) ||
                     (len == static_cast<int>(sizeof(SecureEspNowPacket)) && incomingData[0] == 0xB4);
  if (isBenchData) {
    portENTER_CRITICAL_ISR(&rxMux);
    memcpy(benchRxBuf, incomingData, static_cast<size_t>(len));
    memcpy(benchSrcMac, srcAddr, 6);
    benchRxLen = static_cast<uint16_t>(len);
    benchRxIsrUs = isrNowUs;
    benchPacketReady = true;
    portEXIT_CRITICAL_ISR(&rxMux);
    return;
  }

  // 3. Paket produksi normal (107 byte)
  if (len != static_cast<int>(sizeof(SecureEspNowPacket))) return;

  portENTER_CRITICAL_ISR(&rxMux);
  memcpy(&rxBuffer, incomingData, sizeof(SecureEspNowPacket));
  newPacketAvailable = true;
  portEXIT_CRITICAL_ISR(&rxMux);
}

bool verifyBytesEcdsa(const uint8_t *data, size_t dataLen, const uint8_t sig[64]) {
  uint8_t hash[32];
  mbedtls_sha256(data, dataLen, hash, 0);

  mbedtls_mpi r, s;
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  int ret = mbedtls_mpi_read_binary(&r, sig, 32);
  if (ret == 0) ret = mbedtls_mpi_read_binary(&s, sig + 32, 32);
  if (ret == 0) {
    ret = mbedtls_ecdsa_verify(&ecdsaGrp, hash, sizeof(hash), &ecdsaPubQ, &r, &s);
  }

  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  return (ret == 0);
}

bool verifyPacketEcdsa(const SecureEspNowPacket &pkt) {
  return verifyBytesEcdsa(reinterpret_cast<const uint8_t *>(&pkt), SIGNED_LEN, pkt.signature);
}

void setLedStatus(bool merah, bool kuning, bool hijau) {
  digitalWrite(PIN_LED_MERAH,  merah  ? HIGH : LOW);
  digitalWrite(PIN_LED_KUNING, kuning ? HIGH : LOW);
  digitalWrite(PIN_LED_HIJAU,  hijau  ? HIGH : LOW);
}

void pushBlynkData(const SensorPayload &data, bool isBahaya, bool isWaspada) {
  if (!Blynk.connected()) return;
  bool isAman = (!isBahaya && !isWaspada);
  unsigned long tB0 = micros();
  Blynk.virtualWrite(V0, static_cast<double>(data.mq2Analog));  // FLAMMABLE (MQ-2)
  Blynk.virtualWrite(V1, isAman ? 1 : 0);                       // SAFE (Hijau)
  Blynk.virtualWrite(V2, static_cast<double>(data.mq7Analog));  // CO (MQ-7)
  Blynk.virtualWrite(V3, isWaspada ? 1 : 0);                    // CAUTION (Kuning)
  Blynk.virtualWrite(V4, isBahaya ? 1 : 0);                     // WARNING (Merah)
  unsigned long tBlynk = micros() - tB0;
  Serial.printf("[BLYNK] Terkirim V0=%.0f V2=%.0f | SAFE=%d CAUTION=%d WARNING=%d (%lu us)\n",
                static_cast<double>(data.mq2Analog), static_cast<double>(data.mq7Analog),
                isAman ? 1 : 0, isWaspada ? 1 : 0, isBahaya ? 1 : 0, tBlynk);
}

void showSecurityAlertOnLcd(const char *msgLine2) {
  errorHoldActive = true;
  errorStartMillis = millis();
  setLedStatus(true, false, false);  // Nyalakan LED Merah saat ada pelanggaran keamanan
  lcd.setCursor(0, 1);
  lcd.print(msgLine2);
  if (Blynk.connected()) {
    Blynk.virtualWrite(V1, 0);  // SAFE OFF
    Blynk.virtualWrite(V3, 0);  // CAUTION OFF
    Blynk.virtualWrite(V4, 1);  // WARNING ON (Pelanggaran Keamanan)
  }
}

void updateDisplayAndIndicators(const SensorPayload &data) {
  bool doAlarm   = (data.mq2Digital == LOW) || (data.mq7Digital == LOW);
  bool isBahaya  = doAlarm || (data.mq2Analog >= MQ2_BAHAYA) || (data.mq7Analog >= MQ7_BAHAYA);
  bool isWaspada = (!isBahaya) && ((data.mq2Analog >= MQ2_WASPADA) || (data.mq7Analog >= MQ7_WASPADA));

  const char *statusText = "AMAN   ";
  if (isBahaya) {
    setLedStatus(true, false, false);
    statusText = "BAHAYA!";
  } else if (isWaspada) {
    setLedStatus(false, true, false);
    statusText = "WASPADA";
  } else {
    setLedStatus(false, false, true);
    statusText = "AMAN   ";
  }

  Serial.printf("Status Gas           : %s (LED: M=%d K=%d H=%d)\n",
                statusText, isBahaya ? 1 : 0, isWaspada ? 1 : 0, (!isBahaya && !isWaspada) ? 1 : 0);

  char line1[17];
  char line2[17];
  snprintf(line1, sizeof(line1), "M2:%4u M7:%4u ", data.mq2Analog, data.mq7Analog);
  snprintf(line2, sizeof(line2), "STS:%-7s D:%u%u", statusText, data.mq2Digital, data.mq7Digital);

  lcd.setCursor(0, 0);
  lcd.print(line1);
  lcd.setCursor(0, 1);
  lcd.print(line2);

  pushBlynkData(data, isBahaya, isWaspada);
}

void handleBenchmarkControl() {
  BenchCtrlPacket ctrl;
  uint8_t srcMac[6];
  portENTER_CRITICAL(&rxMux);
  memcpy(&ctrl, &benchCtrlBuf, sizeof(BenchCtrlPacket));
  memcpy(srcMac, benchSrcMac, 6);
  benchCtrlReady = false;
  portEXIT_CRITICAL(&rxMux);

  ensureTxPeerRegistered(srcMac);
  lastBenchActivityMs = millis();

  if (ctrl.cmd == 1) {
    benchModeActive = true;
    benchTotalTarget = (ctrl.total > 0) ? ctrl.total : 31;
    if (ctrl.mode < 5) {
      benchModeCounter[ctrl.mode] = 0;
    }
    char line2[17];
    snprintf(line2, sizeof(line2), "Mode S%u (%2u it) ", (unsigned)ctrl.mode, (unsigned)benchTotalTarget);
    lcd.setCursor(0, 0);
    lcd.print("BENCHMARK MODE  ");
    lcd.setCursor(0, 1);
    lcd.print(line2);
    Serial.printf("\n=== [BENCH RX] Mulai Mode S%u (target %u iterasi) ===\n",
                  (unsigned)ctrl.mode, (unsigned)benchTotalTarget);
  } else if (ctrl.cmd == 2) {
    benchModeActive = false;
    lastValidRecvMillis = millis();
    connectionLostShown = false;
    lcd.setCursor(0, 0);
    lcd.print("Benchmark Selesai");
    lcd.setCursor(0, 1);
    lcd.print("Mode Normal S4  ");
    Serial.println("=== [BENCH RX] Benchmark selesai, kembali ke mode monitoring normal ===\n");
  }
}

void handleBenchmarkDataPacket() {
  uint8_t localBuf[sizeof(SecureEspNowPacket)];
  uint8_t srcMac[6];
  uint16_t len = 0;
  uint64_t isrUs = 0;

  portENTER_CRITICAL(&rxMux);
  len = benchRxLen;
  memcpy(localBuf, benchRxBuf, len);
  memcpy(srcMac, benchSrcMac, 6);
  isrUs = benchRxIsrUs;
  benchPacketReady = false;
  portEXIT_CRITICAL(&rxMux);

  benchModeActive = true;
  lastBenchActivityMs = millis();
  ensureTxPeerRegistered(srcMac);

  uint8_t mode = 0;
  uint16_t seqEcho = 0;
  bool valid = false;
  uint32_t rxCryptoUs = 0;
  uint32_t rxEcdsaUs = 0;
  uint32_t rxAsconUs = 0;

  uint32_t heapStart = startHeapMonitor();
  uint64_t tC0 = static_cast<uint64_t>(esp_timer_get_time());

  if (len == sizeof(BenchS0Packet)) {
    mode = 0;
    SensorPayload plain;
    memcpy(&plain, localBuf, sizeof(plain));
    valid = true;
    rxCryptoUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tC0);
  } else if (len == sizeof(BenchS1Packet)) {
    mode = 1;
    BenchS1Packet pkt;
    memcpy(&pkt, localBuf, sizeof(pkt));
    SensorPayload plain;
    ascon128a_crypt_only(ASCON_KEY, pkt.nonce, pkt.ciphertext, sizeof(plain),
                         reinterpret_cast<uint8_t *>(&plain));
    valid = true;
    rxCryptoUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tC0);
    rxAsconUs = rxCryptoUs;
  } else if (len == sizeof(BenchS2Packet)) {
    mode = 2;
    BenchS2Packet pkt;
    memcpy(&pkt, localBuf, sizeof(pkt));
    seqEcho = static_cast<uint16_t>(pkt.seqNum & 0xFFFF);
    uint8_t dummyCt[sizeof(SensorPayload)];
    uint8_t calcTag[16];
    ascon128a_encrypt(ASCON_KEY, pkt.nonce,
                      reinterpret_cast<const uint8_t *>(&pkt), AD_LEN,
                      pkt.plaintext, sizeof(pkt.plaintext),
                      dummyCt, calcTag);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (calcTag[i] ^ pkt.tag[i]);
    valid = (diff == 0);
    rxCryptoUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tC0);
    rxAsconUs = rxCryptoUs;
  } else if (len == sizeof(BenchS3Packet)) {
    mode = 3;
    BenchS3Packet pkt;
    memcpy(&pkt, localBuf, sizeof(pkt));
    seqEcho = static_cast<uint16_t>(pkt.seqNum & 0xFFFF);
    valid = verifyBytesEcdsa(reinterpret_cast<const uint8_t *>(&pkt), S3_SIGNED_LEN, pkt.signature);
    rxCryptoUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tC0);
    rxEcdsaUs = rxCryptoUs;
  } else if (len == sizeof(SecureEspNowPacket)) {
    mode = 4;
    SecureEspNowPacket pkt;
    memcpy(&pkt, localBuf, sizeof(pkt));
    seqEcho = static_cast<uint16_t>(pkt.seqNum & 0xFFFF);

    uint64_t tE0 = static_cast<uint64_t>(esp_timer_get_time());
    bool sigOk = verifyPacketEcdsa(pkt);
    rxEcdsaUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tE0);

    bool aeadOk = false;
    if (sigOk) {
      SensorPayload plain;
      uint64_t tA0 = static_cast<uint64_t>(esp_timer_get_time());
      aeadOk = ascon128a_decrypt(ASCON_KEY, pkt.nonce,
                                 reinterpret_cast<const uint8_t *>(&pkt), AD_LEN,
                                 pkt.ciphertext, sizeof(pkt.ciphertext),
                                 pkt.tag,
                                 reinterpret_cast<uint8_t *>(&plain));
      rxAsconUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tA0);
    }
    valid = sigOk && aeadOk;
    rxCryptoUs = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - tC0);
  }

  uint32_t rxHeapDrop = stopHeapMonitor(heapStart);
  uint8_t iterNum = ++benchModeCounter[mode];

  // Kirim ACK SEBELUM Serial.printf agar waktu cetak Serial tidak mengotori RTT/2
  BenchAckPacket ack;
  ack.magic[0]       = 0xB5;
  ack.magic[1]       = 0xAC;
  ack.mode           = mode;
  ack.iter           = iterNum;
  ack.valid          = valid ? 1 : 0;
  ack.reserved       = 0;
  ack.seqEcho        = seqEcho;
  ack.rxCryptoUs     = rxCryptoUs;
  ack.rxPeakHeapDrop = rxHeapDrop;
  ack.rxHoldUs       = static_cast<uint32_t>(static_cast<uint64_t>(esp_timer_get_time()) - isrUs);

  esp_now_send(srcMac, reinterpret_cast<const uint8_t *>(&ack), sizeof(ack));

  // Cetak log pemantauan di Serial Monitor ESP 2 & perbarui progres LCD
  if (mode == 4) {
    Serial.printf("[BENCH RX | S4 #%02u/%02u] Masuk %3uB | ECDSA=%lu us | Ascon=%lu us | HeapDrop=%lu B | Status=%s | ACK OK\n",
                  (unsigned)iterNum, (unsigned)benchTotalTarget, (unsigned)len,
                  (unsigned long)rxEcdsaUs, (unsigned long)rxAsconUs,
                  (unsigned long)rxHeapDrop, valid ? "VALID" : "INVALID");
  } else {
    Serial.printf("[BENCH RX | S%u #%02u/%02u] Masuk %3uB | RX Kripto=%lu us | HeapDrop=%lu B | Status=%s | ACK OK\n",
                  (unsigned)mode, (unsigned)iterNum, (unsigned)benchTotalTarget, (unsigned)len,
                  (unsigned long)rxCryptoUs, (unsigned long)rxHeapDrop,
                  valid ? "VALID" : "INVALID");
  }

  // Update LCD tiap 5 iterasi atau iterasi terakhir agar I2C LCD tidak melambatkan benchmark
  if (iterNum == 1 || (iterNum % 5 == 0) || iterNum >= benchTotalTarget) {
    char line2[17];
    snprintf(line2, sizeof(line2), "S%u Iter: %02u/%02u  ", (unsigned)mode, (unsigned)iterNum, (unsigned)benchTotalTarget);
    lcd.setCursor(0, 1);
    lcd.print(line2);
  }
}

void setup() {
  Serial.begin(115200);

  pinMode(PIN_LED_MERAH,  OUTPUT);
  pinMode(PIN_LED_KUNING, OUTPUT);
  pinMode(PIN_LED_HIJAU,  OUTPUT);
  setLedStatus(false, false, false);

  esp_timer_create_args_t timerArgs = {};
  timerArgs.callback = &heapSamplerCb;
  timerArgs.name = "rx_heap_mon";
  esp_timer_create(&timerArgs, &heapSamplerTimer);

  delay(300);
  Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL);
  Wire.setClock(50000);
  lcd.init();
  delay(50);
  lcd.backlight();
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("Secure ESP-NOW  ");
  lcd.setCursor(0, 1);
  lcd.print("Konek WiFi/Blynk");

  if (isKeyAllZero(ASCON_KEY, sizeof(ASCON_KEY)) ||
      isKeyAllZero(ECDSA_PUB_KEY, sizeof(ECDSA_PUB_KEY))) {
    Serial.println("\n[PERINGATAN] ASCON_KEY atau ECDSA_PUB_KEY masih kosong (0x00)!");
    Serial.println("Jalankan sketch Buat_Kunci/Buat_Kunci.ino terlebih dahulu,");
    Serial.println("lalu tempel hasil kuncinya ke ESP32_Receive.ino.");
    lcd.setCursor(0, 1);
    lcd.print("ISI KUNCI DULU! ");
    while (true) delay(1000);
  }

  mbedtls_ecp_group_init(&ecdsaGrp);
  mbedtls_ecp_point_init(&ecdsaPubQ);
  if (mbedtls_ecp_group_load(&ecdsaGrp, MBEDTLS_ECP_DP_SECP256R1) != 0 ||
      mbedtls_ecp_point_read_binary(&ecdsaGrp, &ecdsaPubQ, ECDSA_PUB_KEY, sizeof(ECDSA_PUB_KEY)) != 0) {
    Serial.println("Galat: Gagal memuat Public Key ECDSA!");
    while (true) delay(1000);
  }

  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);  // Wajib false agar paket ESP-NOW tidak terlewat saat terhubung ke Wi-Fi
  Serial.printf("\nMenghubungkan ke Wi-Fi '%s'...\n", WIFI_SSID);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  unsigned long wifiStart = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - wifiStart < 12000)) {
    delay(250);
    Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf("Wi-Fi Terhubung! IP=%s | Channel=%d | MAC=%s\n",
                  WiFi.localIP().toString().c_str(), WiFi.channel(), WiFi.macAddress().c_str());
    Blynk.config(BLYNK_AUTH_TOKEN);
    bool blynkOk = Blynk.connect(5000);
    Serial.printf("Status Blynk Cloud   : %s\n", blynkOk ? "TERHUBUNG (ONLINE)" : "GAGAL/TIMEOUT (lanjut lokal)");
  } else {
    Serial.printf("Peringatan: Wi-Fi gagal terhubung (lanjut mode lokal ESP-NOW, Channel=%d, MAC=%s)\n",
                  WiFi.channel(), WiFi.macAddress().c_str());
  }

  if (esp_now_init() != ESP_OK) {
    Serial.println("Galat: Gagal inisialisasi ESP-NOW!");
    return;
  }

  esp_now_register_recv_cb(OnDataRecv);
  lcd.setCursor(0, 1);
  lcd.print("Menunggu Data...");
  Serial.println("\n=== ESP 2 RX (VERIFIKASI & DEKRIPSI + BLYNK + BENCHMARK S0-S4) SIAP ===");
}

void loop() {
  // Prioritaskan paket kontrol & data benchmark agar latency RTT/2 akurat
  if (benchCtrlReady) {
    handleBenchmarkControl();
  }
  if (benchPacketReady) {
    handleBenchmarkDataPacket();
    return;
  }

  // Pengaman: keluar otomatis dari mode benchmark bila TX tidak mengirim paket > 8 detik
  if (benchModeActive && (millis() - lastBenchActivityMs > BENCH_GUARD_MS)) {
    benchModeActive = false;
    lastValidRecvMillis = millis();
  }

  if (!benchModeActive && WiFi.status() == WL_CONNECTED) {
    Blynk.run();
  }

  // Lepas penahan tampilan error LCD setelah 4 detik secara non-blocking
  if (errorHoldActive && (millis() - errorStartMillis >= ERROR_HOLD_MS)) {
    errorHoldActive = false;
  }

  if (newPacketAvailable) {
    SecureEspNowPacket pkt;
    portENTER_CRITICAL(&rxMux);
    memcpy(&pkt, &rxBuffer, sizeof(SecureEspNowPacket));
    newPacketAvailable = false;
    portEXIT_CRITICAL(&rxMux);

    Serial.printf("\n--- [ESP 2 RX | Seq: %lu] ---\n", (unsigned long)pkt.seqNum);
    printHex("Masuk Ciphertext     : ", pkt.ciphertext, sizeof(pkt.ciphertext));
    printHex("Masuk Ascon Tag      : ", pkt.tag, sizeof(pkt.tag));

    // 1. Cek anti-replay
    if (pkt.version != 0x01 || pkt.seqNum <= lastValidSeqNum) {
      Serial.printf("[DITOLAK] Replay Attack / Seq tidak valid (Seq=%lu <= %lu)\n",
                    (unsigned long)pkt.seqNum, (unsigned long)lastValidSeqNum);
      showSecurityAlertOnLcd("REPLAY BLOCKED! ");
      return;
    }

    // 2. Verifikasi ECDSA P-256
    unsigned long t0 = micros();
    bool sigValid = verifyPacketEcdsa(pkt);
    unsigned long tEcdsa = micros() - t0;

    if (!sigValid) {
      Serial.printf("[DITOLAK] Tanda tangan ECDSA GAGAL! (%lu us)\n", tEcdsa);
      showSecurityAlertOnLcd("SIG INVALID!    ");
      return;
    }

    // 3. Dekripsi & verifikasi Tag Ascon-128a
    SensorPayload plain;
    unsigned long t1 = micros();
    bool aeadValid = ascon128a_decrypt(ASCON_KEY, pkt.nonce,
                                       reinterpret_cast<const uint8_t *>(&pkt), AD_LEN,
                                       pkt.ciphertext, sizeof(pkt.ciphertext),
                                       pkt.tag,
                                       reinterpret_cast<uint8_t *>(&plain));
    unsigned long tAscon = micros() - t1;

    if (!aeadValid) {
      Serial.printf("[DITOLAK] ECDSA lolos, tetapi Tag Ascon-128a GAGAL! (%lu us)\n", tAscon);
      printHex("Plaintext Dihapus    : ", reinterpret_cast<const uint8_t *>(&plain), sizeof(plain));
      showSecurityAlertOnLcd("TAG INVALID!    ");
      return;
    }

    // Semua verifikasi lulus
    lastValidSeqNum = pkt.seqNum;
    lastValidRecvMillis = millis();
    connectionLostShown = false;

    Serial.printf("[VALID] ECDSA=%lu us | Ascon Decrypt=%lu us\n", tEcdsa, tAscon);
    printHex("Hasil Dekripsi (Hex) : ", reinterpret_cast<const uint8_t *>(&plain), sizeof(plain));
    Serial.printf("Nilai Sensor         : M2=%u (D:%u) | M7=%u (D:%u)\n",
                  plain.mq2Analog, plain.mq2Digital, plain.mq7Analog, plain.mq7Digital);

    if (!errorHoldActive) {
      updateDisplayAndIndicators(plain);
    }
  }

  if (!benchModeActive && lastValidRecvMillis > 0 && (millis() - lastValidRecvMillis > TIMEOUT_MS) && !connectionLostShown) {
    connectionLostShown = true;
    errorHoldActive = false;
    setLedStatus(false, true, false);
    lcd.setCursor(0, 0);
    lcd.print("Koneksi Terputus");
    lcd.setCursor(0, 1);
    lcd.print("Cek ESP 1 (TX)  ");
  }
}
