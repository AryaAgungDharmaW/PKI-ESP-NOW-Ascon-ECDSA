# Sistem Monitoring Sensor Gas Terenkripsi Berbasis ESP-NOW (Ascon-AEAD128 & ECDSA secp256r1)

Proyek mata kuliah **Pengantar Keamanan Informasi (PKI)** berupa sistem pemantauan kadar gas mudah terbakar (**MQ-2**) dan gas karbon monoksida (**MQ-7**) secara nirkabel menggunakan dua mikrokontroler **ESP32 DevKit V1** melalui protokol **ESP-NOW** dengan proteksi keamanan penuh (**CIA Triad**: *Confidentiality*, *Integrity*, *Authentication*) serta pemantauan *real-time* di **LCD 16×2 I2C**, **3 LED indikator**, dan **Blynk Cloud**.

---

## Fitur Utama & Arsitektur Keamanan

| Aspek Keamanan | Mekanisme yang Digunakan | Keterangan Implementasi |
| :--- | :--- | :--- |
| **Confidentiality** | **Ascon-128a (Ascon-AEAD128)** | Mengenkripsi payload sensor 6 byte menggunakan kunci simetris 128-bit & *nonce* acak 16 byte per paket. |
| **Integrity** | **Ascon-128a Tag (128-bit)** + *Associated Data* | Memverifikasi integritas *ciphertext* dan *header* (5 byte) secara *constant-time*; plaintext langsung dihapus (*zeroized*) jika tag tidak valid. |
| **Authentication** | **ECDSA Kurva Eliptik `secp256r1` (P-256)** | Paket ditandatangani dengan *Private Key* di Transmitter (SHA-256 + `mbedtls_ecdsa_sign`) dan diverifikasi dengan *Public Key* di Receiver (`mbedtls_ecdsa_verify`). |
| **Anti-Replay** | **Monotonic Sequence Number (`seqNum`)** | Setiap paket membawa `version` (1 byte) + `seqNum` (4 byte) yang terikat sebagai *Associated Data* dan ikut ditandatangani ECDSA. Paket lama (`seqNum <= lastValidSeqNum`) otomatis ditolak. |
| **Transmisi & Cloud** | **ESP-NOW (2,4 GHz) + Blynk Cloud** | Komunikasi *peer-to-peer* 107 byte antar ESP32 dengan sinkronisasi kanal Wi-Fi otomatis, plus pengiriman status & grafik sensor ke Blynk (`V0–V4`). |

---

## Struktur Repository

```text
PKI-ESP-NOW-Ascon-ECDSA/
├── Buat_Kunci/
│   └── Buat_Kunci.ino          # Sketch generator kunci acak TRNG ESP32 (ASCON_KEY, ECDSA_PRIV_KEY, ECDSA_PUB_KEY)
├── ESP32_Transmitter/
│   ├── ESP32_Transmitter.ino   # Firmware ESP32 1 (Sensor MQ-2 & MQ-7 -> Ascon-128a -> ECDSA Sign -> ESP-NOW)
│   └── ascon_aead.h            # Implementasi header-only Ascon-128a AEAD
├── ESP32_Receive/
│   ├── ESP32_Receive.ino       # Firmware ESP32 2 (ESP-NOW -> Anti-Replay -> ECDSA -> Ascon -> LCD, LED, Blynk)
│   └── ascon_aead.h            # Implementasi header-only Ascon-128a AEAD
├── docs/
│   ├── Diagram_Alur_ESP_NOW.png
│   ├── Diagram_Alur_Keseluruhan_Sistem.png
│   ├── wiring_transmitter.png
│   └── wiring_receiver.png
└── README.md
```

---

## Diagram Alur Sistem & Protokol ESP-NOW

### 1. Diagram Alur Komunikasi ESP-NOW
![Diagram Alur Komunikasi ESP-NOW](docs/Diagram_Alur_ESP_NOW.png)

### 2. Diagram Alur Keseluruhan Sistem (*End-to-End*)
![Diagram Alur Keseluruhan Sistem](docs/Diagram_Alur_Keseluruhan_Sistem.png)

### Struktur Paket Aman `SecureEspNowPacket` (Total: 107 Byte)

| Field | Ukuran | Fungsi |
| :--- | :---: | :--- |
| `version` | 1 Byte | Versi protokol (`0x01`) — termasuk *Associated Data* (AD) |
| `seqNum` | 4 Byte | Nomor urut paket menaik (anti-*replay*) — termasuk AD |
| `nonce[16]` | 16 Byte | 4 byte `seqNum` + 12 byte acak TRNG (`esp_fill_random`) |
| `ciphertext[6]` | 6 Byte | Hasil enkripsi Ascon-128a dari `mq2Analog`, `mq7Analog`, `mq2Digital`, `mq7Digital` |
| `tag[16]` | 16 Byte | *Authentication Tag* 128-bit Ascon-128a |
| `signature[64]` | 64 Byte | Tanda tangan digital ECDSA P-256 (`r` 32 byte + `s` 32 byte) atas SHA-256 dari 43 byte pertama |

> Total ukuran **107 Byte** masih jauh di bawah batas maksimum payload ESP-NOW (**250 Byte**).

---

## Daftar Komponen Hardware

### Node 1 — ESP32 Transmitter (Pengirim)
- 1× **ESP32 DevKit V1** (30/38 pin)
- 1× **Sensor Gas MQ-2** (LPG, gas mudah terbakar, asap)
- 1× **Sensor Gas MQ-7** (Karbon Monoksida / CO)
- 1× **Step-Up Module MT3608** (menstabilkan suplai 5V untuk *heater* sensor MQ)
- 1× Breadboard + kabel jumper Male-to-Male / Male-to-Female

### Node 2 — ESP32 Receiver (Penerima & Aktuator)
- 1× **ESP32 DevKit V1** (30/38 pin)
- 1× **LCD 16×2 + Modul I2C** (alamat default `0x27`)
- 3× **LED 5mm** (Merah, Kuning, Hijau)
- 3× **Resistor 1 kΩ** (pembatas arus LED)
- 1× Breadboard + kabel jumper

---

## Skema Wiring & Pemetaan Pin

### A. Wiring Node Transmitter (ESP32 1)
![Wiring Node Transmitter](docs/wiring_transmitter.png)

| Komponen | Pin Modul | Pin ESP32 1 | Keterangan |
| :--- | :---: | :---: | :--- |
| **Step-Up MT3608** | `IN+` / `IN-` | `3V3` (atau `VIN`) / `GND` | Atur trimpot agar `OUT+` = **5,0 V** sebelum menyambung sensor |
| **Sensor MQ-2** | `VCC` / `GND` | `OUT+ (5V MT3608)` / `GND` | Pastikan `GND` sensor, MT3608, & ESP32 terhubung bersama (*common ground*) |
| **Sensor MQ-2** | `AO` (Analog) | **GPIO 34** (`ADC1_CH6`) | Pembacaan ADC 12-bit (`0–4095`) — aman dipakai saat Wi-Fi/ESP-NOW aktif |
| **Sensor MQ-2** | `DO` (Digital) | **GPIO 25** | Output komparator digital (`LOW` = alarm gas terdeteksi) |
| **Sensor MQ-7** | `VCC` / `GND` | `OUT+ (5V MT3608)` / `GND` | Catu daya *heater* 5V stabil |
| **Sensor MQ-7** | `AO` (Analog) | **GPIO 35** (`ADC1_CH7`) | Pembacaan ADC 12-bit (`0–4095`) |
| **Sensor MQ-7** | `DO` (Digital) | **GPIO 26** | Output komparator digital (`LOW` = alarm CO terdeteksi) |

> **Catatan Penting:** Sensor MQ-2 dan MQ-7 wajib disambungkan ke pin **ADC1** (`GPIO 34` & `GPIO 35`). Jangan memindahkannya ke pin ADC2 karena ADC2 bentrok dengan radio Wi-Fi/ESP-NOW pada ESP32.

### B. Wiring Node Receiver (ESP32 2)
![Wiring Node Receiver](docs/wiring_receiver.png)

| Komponen | Pin Modul | Pin ESP32 2 | Keterangan |
| :--- | :---: | :---: | :--- |
| **LCD 16×2 I2C** | `VCC` / `GND` | `VIN` (5V) / `GND` | Catu daya LCD & *backlight* |
| **LCD 16×2 I2C** | `SDA` | **GPIO 21** | Jalur data I2C |
| **LCD 16×2 I2C** | `SCL` | **GPIO 22** | Jalur clock I2C |
| **LED Merah** (+ R 1kΩ) | Anoda (+) | **GPIO 25** | Indikator status **BAHAYA!** / pelanggaran keamanan |
| **LED Kuning** (+ R 1kΩ) | Anoda (+) | **GPIO 26** | Indikator status **WASPADA** / koneksi terputus |
| **LED Hijau** (+ R 1kΩ) | Anoda (+) | **GPIO 27** | Indikator status **AMAN** |
| **Katoda 3 LED (-)** | Katoda (-) | `GND` | Terhubung ke jalur Ground bersama |

---

## Tutorial Pemasangan Lengkap (Dari Awal Sampai Selesai)

### Persiapan Software (Arduino IDE)

1. **Unduh / Clone Repository ini:**
   ```bash
   git clone https://github.com/AryaAgungDharmaW/PKI-ESP-NOW-Ascon-ECDSA.git
   ```
   Atau klik **Code → Download ZIP**, lalu ekstrak ke folder kerja Anda (misalnya `C:\ArduinoIDE\`).

2. **Install Board ESP32 di Arduino IDE:**
   - Buka **Arduino IDE 2.x**.
   - Masuk ke **File → Preferences**, lalu tambahkan URL berikut di *Additional Boards Manager URLs*:
     ```text
     https://espressif.github.io/arduino-esp32/package_esp32_index.json
     ```
   - Buka **Tools → Board → Boards Manager**, cari **`esp32`** (*by Espressif Systems*), lalu klik **Install**.
   - Pilih board: **Tools → Board → esp32 → `ESP32 Dev Module`**.

3. **Install Library yang Dibutuhkan:**
   Buka **Sketch → Include Library → Manage Libraries...**, lalu install dua library berikut:
   - **`LiquidCrystal I2C`** *(by Frank de Brabander)*
   - **`Blynk`** *(by Volodymyr Shymanskyy)*

   > **Info:** Library `WiFi`, `esp_now`, `mbedTLS` (ECDSA & SHA-256), dan `ascon_aead.h` sudah bawaan core ESP32 / tersedia langsung di dalam folder sketch sehingga **tidak perlu install library kripto tambahan**.

---

### Langkah 1 — Generate Kunci Kriptografi Sendiri (`Buat_Kunci`)

Setiap pengguna **wajib membuat pasangan kunci unik sendiri** menggunakan Hardware TRNG ESP32 agar komunikasi aman dan tidak memakai kunci publik yang sama dengan orang lain.

1. Hubungkan **salah satu ESP32** ke laptop melalui kabel USB data.
2. Buka file **`Buat_Kunci/Buat_Kunci.ino`** di Arduino IDE.
3. Pilih Port COM yang sesuai (**Tools → Port**) lalu klik **Upload**.
4. Buka **Serial Monitor** (**Tools → Serial Monitor**) dan atur baud rate ke **`115200`**.
5. Tekan tombol **`EN` / `RST`** pada board ESP32. Anda akan melihat output seperti berikut:

   ```cpp
   === SALIN KUNCI DI BAWAH INI ===

   const uint8_t ASCON_KEY[16] = {
     0x.., 0x.., ...
   };

   const uint8_t ECDSA_PRIV_KEY[32] = {
     0x.., 0x.., ...
   };

   const uint8_t ECDSA_PUB_KEY[65] = {
     0x04, 0x.., ...
   };
   ```

6. **Simpan dan ikuti aturan penempatan kunci berikut dengan teliti:**

   | Kunci | Ukuran | Dipasang di Mana? |
   | :--- | :---: | :--- |
   | `ASCON_KEY[16]` | 16 Byte | **KEDUANYA** (`ESP32_Transmitter.ino` **dan** `ESP32_Receive.ino` — nilainya wajib sama persis!) |
   | `ECDSA_PRIV_KEY[32]` | 32 Byte | **HANYA di `ESP32_Transmitter.ino`** *(bersifat RAHASIA, jangan dibagikan!)* |
   | `ECDSA_PUB_KEY[65]` | 65 Byte | **HANYA di `ESP32_Receive.ino`** *(diawali byte `0x04`)* |

---

### Langkah 2 — Konfigurasi & Upload Node Receiver (`ESP32_Receive`)

Kerjakan **Receiver lebih dulu** agar Anda mendapatkan **MAC Address ESP32 2** yang dibutuhkan oleh Transmitter.

1. Buka file **`ESP32_Receive/ESP32_Receive.ino`** di Arduino IDE *(pastikan file `ascon_aead.h` berada satu folder di sampingnya)*.
2. **Sesuaikan Wi-Fi Anda (wajib 2,4 GHz, bukan 5 GHz):**
   ```cpp
   constexpr char WIFI_SSID[] = "NAMA_WIFI_ANDA";
   constexpr char WIFI_PASS[] = "PASSWORD_WIFI_ANDA";
   ```
3. **Konfigurasi Blynk Cloud:**
   - Secara *default*, kode ini **sudah terintegrasi** dengan dashboard web Blynk proyek (**`Encrypted Gas Sensor`**), sehingga Anda bisa langsung mencoba tanpa membuat template baru.
   - Jika ingin memakai dashboard akun Blynk Anda sendiri, ganti `#define BLYNK_TEMPLATE_ID`, `BLYNK_TEMPLATE_NAME`, dan `BLYNK_AUTH_TOKEN`, lalu buat Datastream Virtual Pin berikut:

     | Virtual Pin | Nama Datastream | Tipe Data | Fungsi |
     | :---: | :--- | :---: | :--- |
     | `V0` | `FLAMMABLE` | Double | Nilai ADC Sensor MQ-2 (`0–4095`) |
     | `V1` | `SAFE` | Integer (`0/1`) | LED Virtual Hijau (Status AMAN) |
     | `V2` | `CO` | Double | Nilai ADC Sensor MQ-7 (`0–4095`) |
     | `V3` | `CAUTION` | Integer (`0/1`) | LED Virtual Kuning (Status WASPADA) |
     | `V4` | `WARNING` | Integer (`0/1`) | LED Virtual Merah (Status BAHAYA / Alert Keamanan) |

4. **Tempel kunci hasil Langkah 1:** ganti array placeholder `ASCON_KEY[16]` dan `ECDSA_PUB_KEY[65]` yang masih `0x00` dengan kunci hasil `Buat_Kunci.ino`.
5. Hubungkan **ESP32 2 (Receiver)** ke USB, pilih Port COM-nya, lalu klik **Upload**.
6. Buka **Serial Monitor (`115200 baud`)** dan **catat MAC Address & Channel Wi-Fi** yang muncul:
   ```text
   Wi-Fi Terhubung! IP=192.168.x.x | Channel=1 | MAC=8C:94:DF:47:EF:B4
   Status Blynk Cloud   : TERHUBUNG (ONLINE)
   === ESP 2 (MODE UJI VERIFIKASI & DEKRIPSI + BLYNK) SIAP ===
   ```
   > Layar LCD 16×2 akan menampilkan `Secure ESP-NOW` / `Menunggu Data...`.

---

### Langkah 3 — Konfigurasi & Upload Node Transmitter (`ESP32_Transmitter`)

1. Buka file **`ESP32_Transmitter/ESP32_Transmitter.ino`** di Arduino IDE *(pastikan `ascon_aead.h` ada satu folder di sampingnya)*.
2. **Sesuaikan `WIFI_SSID` agar SAMA PERSIS dengan Receiver:**
   ```cpp
   constexpr char WIFI_SSID[] = "NAMA_WIFI_ANDA";
   ```
   *(Transmitter tidak membutuhkan password Wi-Fi; SSID hanya dipakai untuk mendeteksi nomor kanal radio router agar ESP-NOW otomatis sinkron dengan Receiver.)*
3. **Masukkan MAC Address ESP32 2 dari Langkah 2:**
   Misalnya MAC yang muncul adalah `8C:94:DF:47:EF:B4`, ubah baris `receiverMacAddress` menjadi:
   ```cpp
   uint8_t receiverMacAddress[] = {0x8C, 0x94, 0xDF, 0x47, 0xEF, 0xB4};
   ```
4. **Tempel kunci hasil Langkah 1:** ganti array placeholder `ASCON_KEY[16]` *(harus sama dengan Receiver)* dan `ECDSA_PRIV_KEY[32]` dengan kunci hasil `Buat_Kunci.ino`.
5. Hubungkan **ESP32 1 (Transmitter)** ke USB, pilih Port COM-nya, lalu klik **Upload**.
6. Buka **Serial Monitor (`115200 baud`)**. Setiap 2 detik, Transmitter akan mengirim paket aman 107 byte dan mencetak:
   ```text
   --- [ESP 1 TX | Seq: 1] ---
   Nilai Sensor         : M2=107 (D:1) | M7=339 (D:1)
   Waktu                : Ascon=40 us | ECDSA Sign=156168 us
   Status Radio ESP-NOW : TERKIRIM (Ch 1)
   ```

---

### Langkah 4 — Verifikasi Status Gas & Pengujian Langsung

Saat kedua ESP32 menyala bersamaan, Receiver akan mendekripsi data sensor, memperbarui LCD 16×2, menyalakan LED, dan mengirim data ke Blynk Cloud secara *real-time*:

| Kondisi Sensor (ADC 12-bit / DO) | Status LCD | LED Fisik Aktif | Virtual Pin Blynk |
| :--- | :---: | :---: | :--- |
| `MQ-2 < 1200` **dan** `MQ-7 < 1200` (`DO = HIGH`) | `AMAN` | **Hijau** (GPIO 27) | `V1 = 1, V3 = 0, V4 = 0` |
| `1200 ≤ MQ-2 < 2200` **atau** `1200 ≤ MQ-7 < 2200` | `WASPADA` | **Kuning** (GPIO 26) | `V1 = 0, V3 = 1, V4 = 0` |
| `MQ-2 ≥ 2200` **atau** `MQ-7 ≥ 2200` **atau** `DO = LOW` | `BAHAYA!` | **Merah** (GPIO 25) | `V1 = 0, V3 = 0, V4 = 1` |
| Tidak ada paket valid > 6 detik | `Koneksi Terputus` | **Kuning** (GPIO 26) | — |

**Tips Pengujian Sensor Gas:**
- Biarkan sensor MQ-2 & MQ-7 melakukan pemanasan (*pre-heating*) sekitar **1–3 menit** terlebih dahulu agar nilai baseline ADC stabil di bawah 1200 (`AMAN`).
- Dekatkan gas korek api (**cukup tekan katup gas tanpa menyalakan api**) ke sensor MQ-2 untuk melihat transisi lengkap **`AMAN → WASPADA → BAHAYA! → PEMULIHAN`** secara langsung pada LCD, LED, dan dashboard Blynk.

---

### Langkah 5 — Uji Ketahanan Keamanan CIA Interaktif (Simulasi Serangan)

Firmware `ESP32_Transmitter.ino` sudah dilengkapi fitur simulasi serangan interaktif langsung lewat **Serial Monitor ESP32 1 (`115200 baud`)**. Ketik 1 huruf lalu tekan **Enter**:

| Perintah di Serial TX | Jenis Serangan yang Disimulasikan | Respons Diharapkan di Receiver (ESP32 2) |
| :---: | :--- | :--- |
| **`a`** | **Ascon Tag Tampering** (1 bit Tag dirusak *sebelum* tanda tangan ECDSA — lolos ECDSA, diuji oleh Ascon) | `[DITOLAK] Tag Ascon-128a GAGAL!`, plaintext dihapus (`00 00 00 00 00 00`), LCD: `TAG INVALID!`, LED Merah & `V4=1` |
| **`s`** | **MITM / Ciphertext Tampering** (1 bit Ciphertext diubah *setelah* tanda tangan ECDSA) | `[DITOLAK] Tanda tangan ECDSA GAGAL!`, LCD: `SIG INVALID!`, LED Merah & `V4=1` |
| **`r`** | **Replay Attack** (mengirim ulang paket valid terakhir dengan `seqNum` lama) | `[DITOLAK] Replay Attack / Seq tidak valid`, LCD: `REPLAY BLOCKED!`, LED Merah & `V4=1` |

> Peringatan keamanan ditahan pada baris ke-2 LCD selama **4 detik** (`ERROR_HOLD_MS = 4000`), lalu otomatis kembali normal saat paket valid berikutnya diterima.

---

## Ringkasan Performa Sistem (Pengukuran Aktual 2× ESP32 @ 240 MHz)

| Metrik (Mode Penuh CIA: Ascon-128a + ECDSA P-256) | Hasil Pengukuran |
| :--- | :--- |
| Waktu Enkripsi Ascon-128a (Transmitter) | ~40,5 µs |
| Waktu Tanda Tangan ECDSA P-256 (Transmitter) | ~156,17 ms |
| Waktu Verifikasi ECDSA P-256 (Receiver) | ~310,64 ms |
| Waktu Dekripsi & Cek Tag Ascon-128a (Receiver) | ~32,9 µs |
| Latency Radio ESP-NOW (107 Byte) | ~1,88 ms |
| Total Latency *End-to-End* (TX → RX) | **~470,06 ms** (< 0,5 detik) |
| Pemakaian RAM Dinamis Puncak (Kriptografi) | **4.434 Byte** (1,34% dari total heap ESP32) |

---

## Troubleshooting Umum

1. **Serial Monitor menampilkan `[PERINGATAN] ASCON_KEY atau ECDSA_... masih kosong (0x00)!`**
   - Anda belum mengganti kunci placeholder `0x00`. Jalankan `Buat_Kunci/Buat_Kunci.ino` (Langkah 1) lalu tempel hasilnya ke Transmitter & Receiver.
2. **Status Radio ESP-NOW di Transmitter selalu `GAGAL`:**
   - Pastikan `receiverMacAddress[]` di `ESP32_Transmitter.ino` **persis sama** dengan MAC Address yang tampil di Serial Monitor `ESP32_Receive.ino`.
   - Pastikan `WIFI_SSID` pada Transmitter **sama persis** (huruf besar/kecil) dengan Wi-Fi 2,4 GHz yang terhubung ke Receiver agar nomor `Channel` radio cocok.
3. **LCD 16×2 menyala tapi tidak ada teks:**
   - Putar potensiometer kontras (warna biru) di belakang modul I2C LCD.
   - Jika tetap kosong, coba ubah `constexpr uint8_t LCD_ADDR = 0x27;` di `ESP32_Receive.ino` menjadi `0x3F`.
4. **Gagal Upload ke ESP32 (`Connecting...` terus-menerus):**
   - Tahan tombol **`BOOT`** pada board ESP32 saat tulisan `Connecting...` muncul di Arduino IDE, lalu lepaskan setelah proses *writing* dimulai.
5. **Blynk Cloud gagal terhubung (`GAGAL/TIMEOUT`):**
   - ESP32 hanya mendukung jaringan **Wi-Fi 2,4 GHz** (tidak bisa 5 GHz). Sistem tetap berjalan normal dalam mode lokal (ESP-NOW + LCD + LED) meski tanpa koneksi internet.

---

## Kontributor

**Kelompok 1 — Pengantar Keamanan Informasi (PKI)**  
Program Studi Teknik Komputer — Fakultas Ilmu Komputer, Universitas Brawijaya
