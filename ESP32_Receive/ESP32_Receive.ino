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
constexpr unsigned long TIMEOUT_MS    = 6000;
constexpr unsigned long ERROR_HOLD_MS = 4000;  // Tahan teks error di LCD 4 detik

typedef struct __attribute__((packed)) {
  uint16_t mq2Analog;
  uint16_t mq7Analog;
  uint8_t  mq2Digital;
  uint8_t  mq7Digital;
} SensorPayload;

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
mbedtls_ecp_point ecdsaPubQ;

SecureEspNowPacket rxBuffer;
volatile bool newPacketAvailable = false;
volatile unsigned long lastValidRecvMillis = 0;
portMUX_TYPE rxMux = portMUX_INITIALIZER_UNLOCKED;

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

void printHex(const char *label, const uint8_t *buf, size_t len) {
  Serial.print(label);
  for (size_t i = 0; i < len; i++) {
    Serial.printf("%02X%s", buf[i], (i + 1 < len) ? " " : "");
  }
  Serial.println();
}

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
void OnDataRecv(const esp_now_recv_info_t *recv_info, const uint8_t *incomingData, int len) {
#else
void OnDataRecv(const uint8_t *mac, const uint8_t *incomingData, int len) {
#endif
  if (len != sizeof(SecureEspNowPacket)) return;

  portENTER_CRITICAL_ISR(&rxMux);
  memcpy(&rxBuffer, incomingData, sizeof(SecureEspNowPacket));
  newPacketAvailable = true;
  portEXIT_CRITICAL_ISR(&rxMux);
}

bool verifyPacketEcdsa(const SecureEspNowPacket &pkt) {
  uint8_t hash[32];
  mbedtls_sha256(reinterpret_cast<const uint8_t *>(&pkt), SIGNED_LEN, hash, 0);

  mbedtls_mpi r, s;
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  int ret = mbedtls_mpi_read_binary(&r, pkt.signature, 32);
  if (ret == 0) ret = mbedtls_mpi_read_binary(&s, pkt.signature + 32, 32);
  if (ret == 0) {
    ret = mbedtls_ecdsa_verify(&ecdsaGrp, hash, sizeof(hash), &ecdsaPubQ, &r, &s);
  }

  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  return (ret == 0);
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

void setup() {
  Serial.begin(115200);

  pinMode(PIN_LED_MERAH,  OUTPUT);
  pinMode(PIN_LED_KUNING, OUTPUT);
  pinMode(PIN_LED_HIJAU,  OUTPUT);
  setLedStatus(false, false, false);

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
  Serial.println("\n=== ESP 2 (MODE UJI VERIFIKASI & DEKRIPSI + BLYNK) SIAP ===");
}

void loop() {
  if (WiFi.status() == WL_CONNECTED) {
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

  if (lastValidRecvMillis > 0 && (millis() - lastValidRecvMillis > TIMEOUT_MS) && !connectionLostShown) {
    connectionLostShown = true;
    errorHoldActive = false;
    setLedStatus(false, true, false);
    lcd.setCursor(0, 0);
    lcd.print("Koneksi Terputus");
    lcd.setCursor(0, 1);
    lcd.print("Cek ESP 1 (TX)  ");
  }
}
