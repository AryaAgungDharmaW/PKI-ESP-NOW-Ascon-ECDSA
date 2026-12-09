# Sistem Monitoring Sensor Gas Terenkripsi Berbasis ESP-NOW (Ascon-AEAD128 & ECDSA secp256r1)

Proyek mata kuliah **Pengantar Keamanan Informasi (PKI)** berupa sistem pemantauan kadar gas mudah terbakar (**MQ-2**) dan gas karbon monoksida (**MQ-7**) secara nirkabel menggunakan dua mikrokontroler **ESP32 DevKitC / DevKit V1** melalui protokol **ESP-NOW** dengan proteksi keamanan penuh (**CIA Triad**: *Confidentiality*, *Integrity*, *Authentication*), pemantauan *real-time* di **LCD 16×2 I2C**, **3 LED indikator**, **Blynk Cloud**, serta **fitur benchmark interaktif `S0–S4` langsung melalui Serial Monitor**.

---

## Fitur Utama & Arsitektur Keamanan

| Aspek Keamanan | Mekanisme yang Digunakan | Keterangan Implementasi |
| :--- | :--- | :--- |
| **Confidentiality** | **Ascon-128a (Ascon-AEAD128)** | Mengenkripsi payload sensor 6 byte menggunakan kunci simetris 128-bit & *nonce* acak 16 byte per paket. |
| **Integrity** | **Ascon-128a Tag (128-bit)** + *Associated Data* | Memverifikasi integritas *ciphertext* dan *header* (5 byte) secara *constant-time*; plaintext langsung dihapus (*zeroized*) jika tag tidak valid. |
| **Authentication** | **ECDSA Kurva Eliptik `secp256r1` (P-256)** | Paket ditandatangani dengan *Private Key* di Transmitter (SHA-256 + `mbedtls_ecdsa_sign`) dan diverifikasi dengan *Public Key* di Receiver (`mbedtls_ecdsa_verify`). |
| **Anti-Replay** | **Monotonic Sequence Number (`seqNum`)** | Setiap paket membawa `version` (1 byte) + `seqNum` (4 byte) yang terikat sebagai *Associated Data* dan ikut ditandatangani ECDSA. Paket lama (`seqNum <= lastValidSeqNum`) otomatis ditolak. |
| **Transmisi & Cloud** | **ESP-NOW (2,4 GHz) + Blynk Cloud** | Komunikasi *peer-to-peer* 107 byte antar ESP32 dengan sinkronisasi kanal Wi-Fi otomatis, plus pengiriman status & grafik sensor ke Blynk (`V0–V4`). |
| **Benchmark Live `S0–S4`** | **Serial Monitor Interaktif (`b`, `0`–`4`)** | Menjalankan 31 iterasi pengujian `S0–S4` langsung di hardware (ACK balik `RTT/2`, waktu TX/RX, overhead, E2E, & *peak heap drop*) lalu mencetak tabel ringkasan otomatis. |

---

## Struktur Repository

```text
PKI-ESP-NOW-Ascon-ECDSA/
├── Buat_Kunci/
│   └── Buat_Kunci.ino          # Sketch generator kunci acak TRNG ESP32 (ASCON_KEY, ECDSA_PRIV_KEY, ECDSA_PUB_KEY)
├── ESP32_Transmitter/
│   ├── ESP32_Transmitter.ino   # Firmware ESP32 1 (MQ-2 & MQ-7 -> Ascon-128a -> ECDSA -> ESP-NOW + uji a/s/r & benchmark b/0-4)
│   └── ascon_aead.h            # Implementasi header-only Ascon-128a AEAD
├── ESP32_Receive/
│   ├── ESP32_Receive.ino       # Firmware ESP32 2 (ESP-NOW -> Anti-Replay -> ECDSA -> Ascon -> LCD, LED, Blynk + ACK benchmark S0-S4)
│   └── ascon_aead.h            # Implementasi header-only Ascon-128a AEAD
├── docs/
│   ├── Diagram_Alur_ESP_NOW.png
│   ├── Diagram_Alur_Keseluruhan_Sistem.png
│   ├── esp32-transmitter.png   # Desain rangkaian ESP32_Transmitter (Cirkit Designer)
│   ├── esp32-receive.png       # Desain rangkaian ESP32_Receive (Cirkit Designer)
│   └── esp32-now.png           # Desain gabungan & simulasi ESP32_NOW (Cirkit Designer)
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
| `version` | 1 Byte | Versi protokol (`0x01` produksi normal; `0xB4` benchmark `S4`) — termasuk *Associated Data* (AD) |
| `seqNum` | 4 Byte | Nomor urut paket menaik (anti-*replay*) — termasuk AD |
| `nonce[16]` | 16 Byte | 4 byte `seqNum` + 12 byte acak TRNG (`esp_fill_random`) |
| `ciphertext[6]` | 6 Byte | Hasil enkripsi Ascon-128a dari `mq2Analog`, `mq7Analog`, `mq2Digital`, `mq7Digital` |
| `tag[16]` | 16 Byte | *Authentication Tag* 128-bit Ascon-128a |
| `signature[64]` | 64 Byte | Tanda tangan digital ECDSA P-256 (`r` 32 byte + `s` 32 byte) atas SHA-256 dari 43 byte pertama |

> Total ukuran **107 Byte** masih jauh di bawah batas maksimum payload ESP-NOW (**250 Byte**).

---

## Daftar Komponen Hardware

### Node 1 — ESP32 Transmitter (Pengirim)
[docs/esp32-transmitter.png](https://github.com/AryaAgungDharmaW/PKI-ESP-NOW-Ascon-ECDSA/blob/main/docs/esp32-transmitter.png)
- 1× **ESP32 DevKitC / DevKit V1** (30/38 pin)
- 1× **Sensor Gas MQ-2** (LPG, gas mudah terbakar, asap)
- 1× **Sensor Gas MQ-7** (Karbon Monoksida / CO)
- 1× **Step-Up Module MT3608** (menstabilkan suplai `5,1 V` untuk *heater* sensor MQ)
- 1× *Half Breadboard* + kabel jumper

### Node 2 — ESP32 Receiver (Penerima & Aktuator)
- 1× **ESP32 DevKitC / DevKit V1** (30/38 pin)
- 1× **LCD 16×2 + Modul I2C** (alamat default `0x27`)
- 3× **LED 5mm** (Merah, Kuning, Hijau)
- 3× **Resistor 1 kΩ** (pembatas arus LED, toleransi 5%)
- 1× *Half Breadboard* + kabel jumper

---

## Skema Rangkaian (Cirkit Designer) & Pemetaan Pin

Seluruh desain rangkaian tersedia secara publik dan dapat dibuka/disimulasikan langsung melalui **Cirkit Designer**:

| Proyek Cirkit Designer | Link Proyek Publik | Keterangan |
| :--- | :--- | :--- |
| **`ESP32_Transmitter`** | [Buka di Cirkit Designer](https://app.cirkitdesigner.com/project/477631de-fcd5-43fa-8145-b80b95613275) | Desain + kode simulasi node pengirim (ESP32 + MT3608 + MQ-2 + MQ-7) |
| **`ESP32_Receive`** | [Buka di Cirkit Designer](https://app.cirkitdesigner.com/project/e5575035-d77e-4492-b4a2-f9bfce59a47b) | Desain + kode simulasi node penerima (ESP32 + LCD 16×2 I2C + 3× LED + 3× R 1 kΩ) |
| **`ESP32_NOW`** | [Buka di Cirkit Designer](https://app.cirkitdesigner.com/project/7b805550-8c44-42a3-a7df-57fd878522bc) | Gabungan Receiver + Transmitter dengan simulasi *live* full-duplex & benchmark `S0–S4` |

### A. Rangkaian Node Transmitter (`ESP32_Transmitter`)
![Rangkaian Node Transmitter - Cirkit Designer](docs/esp32-transmitter.png)

| Komponen | Pin Modul | Pin ESP32 1 / Breadboard | Keterangan |
| :--- | :---: | :---: | :--- |
| **Step-Up MT3608** | `VIN+` / `VIN-` | `5V` (`VIN`) / `GND` (`-` rail) | Atur trimpot agar `VOUT+` = **5,0–5,1 V** sebelum menyambung sensor |
| **Step-Up MT3608** | `VOUT+` / `VOUT-` | `+` rail / `-` rail Breadboard | Suplai stabil 5 V untuk *heater* MQ-2 & MQ-7 (*common ground* dengan ESP32 `GND`) |
| **Sensor MQ-2** | `VCC` / `GND` | `+` rail (`5V`) / `-` rail (`GND`) | Catu daya *heater* 5 V stabil |
| **Sensor MQ-2** | `AO` (Analog) | **GPIO 34** (`ADC1_CH6`) | Pembacaan ADC 12-bit (`0–4095`) — aman dipakai saat Wi-Fi/ESP-NOW aktif |
| **Sensor MQ-2** | `DO` (Digital) | **GPIO 25** | Output komparator digital (*active LOW* = alarm gas terdeteksi) |
| **Sensor MQ-7** | `VCC` / `GND` | `+` rail (`5V`) / `-` rail (`GND`) | Catu daya *heater* 5 V stabil |
| **Sensor MQ-7** | `AO` (Analog) | **GPIO 35** (`ADC1_CH7`) | Pembacaan ADC 12-bit (`0–4095`) |
| **Sensor MQ-7** | `DO` (Digital) | **GPIO 26** | Output komparator digital (*active LOW* = alarm CO terdeteksi) |

> **Catatan Penting:** Sensor MQ-2 dan MQ-7 wajib disambungkan ke pin **ADC1** (`GPIO 34` & `GPIO 35`). Jangan memindahkannya ke pin ADC2 karena ADC2 bentrok dengan radio Wi-Fi/ESP-NOW pada ESP32.

### B. Rangkaian Node Receiver (`ESP32_Receive`)
![Rangkaian Node Receiver - Cirkit Designer](docs/esp32-receive.png)

| Komponen | Pin Modul | Pin ESP32 2 / Breadboard | Keterangan |
| :--- | :---: | :---: | :--- |
| **LCD 16×2 I2C** | `VCC` / `GND` | `5V` (`VIN` / `+` rail) / `GND` (`-` rail) | Catu daya LCD & *backlight* |
| **LCD 16×2 I2C** | `SDA` | **GPIO 21** | Jalur data I2C |
| **LCD 16×2 I2C** | `SCL` | **GPIO 22** | Jalur clock I2C |
| **LED Merah** (+ R 1 kΩ) | Anoda (+) | **GPIO 25** | Indikator status **BAHAYA!** / pelanggaran keamanan |
| **LED Kuning** (+ R 1 kΩ) | Anoda (+) | **GPIO 26** | Indikator status **WASPADA** / koneksi terputus |
| **LED Hijau** (+ R 1 kΩ) | Anoda (+) | **GPIO 27** | Indikator status **AMAN** |
| **Katoda 3 LED (-)** | Katoda (-) | `GND` (`-` rail) | Terhubung ke jalur Ground bersama |

### C. Rangkaian Gabungan & Simulasi Interaktif (`ESP32_NOW`)
![Rangkaian Gabungan ESP32_NOW - Cirkit Designer](docs/esp32-now.png)

> [!IMPORTANT]
> **Pada Perakitan Alat Fisik Asli, TIDAK Perlu Menghubungkan Kabel Antar Kedua ESP32 Secara Langsung!**
>
> Pada gambar gabungan `ESP32_NOW` di atas, terdapat 3 kabel penghubung antar kedua board ESP32 (**Oranye:** `TX IO17 → RX IO16`, **Biru:** `RX IO17 → TX IO16`, dan **Lavender:** `GND ↔ GND`). Ketiga kabel tersebut **HANYA digunakan khusus untuk simulasi protokol ESP-NOW di Cirkit Designer**, karena simulator web Cirkit Designer belum meneruskan sinyal radio nirkabel ESP-NOW antar dua ESP32 virtual.
>
> Untuk perakitan **alat fisik nyata**, **jangan hubungkan kedua ESP32 dengan kabel secara langsung** — cukup rakit **Node Transmitter (Bagian A)** dan **Node Receiver (Bagian B)** secara terpisah. Komunikasi antar keduanya berjalan **100% nirkabel (*wireless*)** melalui protokol **ESP-NOW 2,4 GHz**.

Proyek **`ESP32_NOW`** menggabungkan **Node Receiver** (sisi kiri) dan **Node Transmitter** (sisi kanan) dalam satu kanvas Cirkit Designer agar keseluruhan sistem dapat langsung diuji coba di browser:
- Buka [ESP32_NOW di Cirkit Designer](https://app.cirkitdesigner.com/project/7b805550-8c44-42a3-a7df-57fd878522bc), masuk ke tab **Simulate → Play**, lalu geser slider gas pada **MQ-2** dan **MQ-7** untuk memantau perubahan *real-time* nilai `M2`/`M7` pada **LCD 16×2** serta 3 status LED (**Hijau = AMAN**, **Kuning = WASPADA**, **Merah = BAHAYA!**).
- Buka **Simulation Console**, pilih board **`ESP32 DevKitC (2)`** (Transmitter), lalu ketik **`a`/`s`/`r`** untuk uji serangan CIA atau ketik **`b`** / **`0`–`4`** untuk melihat benchmark *live* `S0–S4` langsung di simulator (menggunakan kunci demo khusus simulasi publik).

> [!NOTE]
> **Catatan Perilaku Pin `DO` Sensor `MQ-2` Virtual di Simulator Cirkit Designer (`M2 = 0` tapi LCD tampil `BAHAYA!`):**
> - Pada **modul hardware fisik MQ-2 & MQ-7 asli** (komparator LM393), pin digital `DO` bersifat **Active-LOW** (`HIGH / 1` = udara bersih, `LOW / 0` = alarm gas aktif), sehingga kode Receiver memicu **`BAHAYA!`** apabila `mq2Digital == LOW` atau `mq7Digital == LOW`.
> - Di **simulator Cirkit Designer**, komponen virtual **`MQ-7`** sudah mengikuti hardware asli (**Active-LOW**, sehingga saat bersih `M7 ≈ 735`, `D7 = 1`), **tetapi komponen virtual `MQ-2` di Cirkit Designer memakai logika terbalik (Active-HIGH)**: pada nilai awal udara bersih (`0 ppm`, `M2 = 0`, di bawah *Threshold* bawaan `300 ppm`), Cirkit mengeluarkan `DO = 0 (LOW)` dan baru berubah `HIGH (1)` saat gas melebihi `300 ppm`.
> - Oleh karena itu, saat simulasi `ESP32_NOW` baru dijalankan (`M2 = 0 (D:0) | M7 = 735 (D:1)`), Receiver sempat membaca `D2 = 0` dan menampilkan **`STS:BAHAYA! D:01`** meskipun udara bersih. Untuk melihat status **`STS:AMAN D:11`** (LED Hijau) di simulator Cirkit, cukup geser slider **Gas Concentration** pada `MQ-2` sedikit di atas *Threshold* `300 ppm` (misalnya `~500 ppm` → `M2 ≈ 180`, `D2 = 1`), atau turunkan slider *Threshold* `MQ-2` ke `0 ppm`. **Pada hardware fisik asli, fenomena ini tidak terjadi** karena modul MQ-2 fisik bersifat Active-LOW.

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

   > **Info:** Library `WiFi`, `esp_now`, `esp_timer`, `mbedTLS` (ECDSA & SHA-256), dan `ascon_aead.h` sudah bawaan core ESP32 / tersedia langsung di dalam folder sketch sehingga **tidak perlu install library kripto tambahan**.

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
   Wi-Fi Terhubung! IP=192.168.x.x | Channel=1 | MAC=AA:BB:CC:DD:EE:FF
   Status Blynk Cloud   : TERHUBUNG (ONLINE)
   === ESP 2 RX (VERIFIKASI & DEKRIPSI + BLYNK + BENCHMARK S0-S4) SIAP ===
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
   Misalnya MAC yang muncul adalah `AA:BB:CC:DD:EE:FF`, ubah baris `receiverMacAddress` menjadi:
   ```cpp
   uint8_t receiverMacAddress[] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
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

Firmware `ESP32_Transmitter.ino` dilengkapi fitur simulasi serangan interaktif langsung lewat **Serial Monitor ESP32 1 (`115200 baud`)**. Ketik 1 huruf lalu tekan **Enter**:

| Perintah di Serial TX | Jenis Serangan yang Disimulasikan | Respons Diharapkan di Receiver (ESP32 2) |
| :---: | :--- | :--- |
| **`a`** | **Ascon Tag Tampering** (1 bit Tag dirusak *sebelum* tanda tangan ECDSA — lolos ECDSA, diuji oleh Ascon) | `[DITOLAK] Tag Ascon-128a GAGAL!`, plaintext dihapus (`00 00 00 00 00 00`), LCD: `TAG INVALID!`, LED Merah & `V4=1` |
| **`s`** | **MITM / Ciphertext Tampering** (1 bit Ciphertext diubah *setelah* tanda tangan ECDSA) | `[DITOLAK] Tanda tangan ECDSA GAGAL!`, LCD: `SIG INVALID!`, LED Merah & `V4=1` |
| **`r`** | **Replay Attack** (mengirim ulang paket valid terakhir dengan `seqNum` lama) | `[DITOLAK] Replay Attack / Seq tidak valid`, LCD: `REPLAY BLOCKED!`, LED Merah & `V4=1` |

> Peringatan keamanan ditahan pada baris ke-2 LCD selama **4 detik** (`ERROR_HOLD_MS = 4000`), lalu otomatis kembali normal saat paket valid berikutnya diterima.

---

### Langkah 6 — Monitoring & Benchmark Performa `S0–S4` Live di Serial Monitor

Untuk memantau langsung pengambilan data performa **Tabel 3.1 & Tabel 3.2** (misalnya saat demo/review alat), cukup buka **Serial Monitor ESP32 1 (`115200 baud`)** lalu ketik salah satu perintah berikut dan tekan **Enter**:

| Perintah di Serial TX | Fungsi | Keterangan Output |
| :---: | :--- | :--- |
| **`b`** | **Benchmark Otomatis `S0–S4` (31 Iterasi × 5 Mode = 155 paket)** | Mengirim 31 paket nyata tiap skenario (`S0` 6 B, `S1` 22 B, `S2` 43 B, `S3` 75 B, `S4` 107 B), menerima ACK balik dari ESP 2 berisi waktu kripto RX & *peak heap drop*, menghitung latency radio ESP-NOW (`RTT/2`) & Total End-to-End, lalu mencetak **Tabel Ringkasan 3.1 & 3.2** otomatis dan kembali ke mode normal. |
| **`0`** – **`4`** | **Uji Satuan Cepat (`S0`, `S1`, `S2`, `S3`, atau `S4`)** | Menjalankan 1 transaksi untuk mode yang dipilih dan langsung mencetak ukuran paket, overhead %, waktu ADC, TX, RX, latency `RTT/2`, Total E2E, dan status validasi ACK. |
| **`h`** | **Tampilkan Menu Perintah** | Mencetak ulang daftar seluruh perintah Serial Monitor (`a`, `s`, `r`, `b`, `0`–`4`, `h`). |

**Contoh Ringkasan Output saat Mengetik `b` di Serial Monitor ESP 1:**
```text
RINGKASAN TABEL 3.1 - WAKTU KOMPUTASI KRIPTOGRAFI (N = 31 ITERASI, ESP32 @ 240 MHz)
Mode              | Iter | TX Mean (us) | TX Min-Maks (us)  | RX Mean (us) | RX Min-Maks (us)  | Total Kripto
S0: Baseline      |  31  |         1.8  |          1 -    4 |         1.0  |          1 -    2 |      2.8 us
S1: Ascon (C)     |  31  |        19.7  |         17 -   52 |        15.3  |         14 -   43 |     35.0 us
S2: Ascon Tag (I) |  31  |        40.5  |         38 -   61 |        32.9  |         32 -   45 |     73.4 us
S3: ECDSA (A)     |  31  |    156157.1  |     155934-156565 |    310603.0  |     310405-310871 |  466.76 ms
S4: Full CIA      |  31  |    156167.9  |     155902-156489 |    310641.5  |     310444-310902 |  466.81 ms
```
*(Secara bersamaan, Serial Monitor ESP 2 menampilkan `[BENCH RX | Sx #xx/31] ... ACK OK` dan LCD 16×2 menampilkan progres `BENCHMARK MODE / Sx Iter: xx/31`.)*

---

## Ringkasan Performa Sistem (Pengukuran Aktual 2× ESP32 @ 240 MHz)

| Metrik (Mode Penuh CIA: Ascon-128a + ECDSA P-256) | Hasil Pengukuran |
| :--- | :--- |
| Waktu Enkripsi Ascon-128a (Transmitter) | ~40,5 µs |
| Waktu Tanda Tangan ECDSA P-256 (Transmitter) | ~156,17 ms |
| Waktu Verifikasi ECDSA P-256 (Receiver) | ~310,64 ms |
| Waktu Dekripsi & Cek Tag Ascon-128a (Receiver) | ~32,9 µs |
| Latency Radio ESP-NOW (107 Byte, `RTT/2`) | ~1,88 ms |
| Total Latency *End-to-End* (TX → RX) | **~470,06 ms** (< 0,5 detik) |
| Pemakaian RAM Dinamis Puncak (Kriptografi) | **4.434 Byte** (1,34% dari total heap ESP32) |

---

## Troubleshooting Umum

1. **Serial Monitor menampilkan `[PERINGATAN] ASCON_KEY atau ECDSA_... masih kosong (0x00)!`**
   - Anda belum mengganti kunci placeholder `0x00`. Jalankan `Buat_Kunci/Buat_Kunci.ino` (Langkah 1) lalu tempel hasilnya ke Transmitter & Receiver.
2. **Status Radio ESP-NOW di Transmitter selalu `GAGAL` atau Benchmark `ACK: TIMEOUT`:**
   - Pastikan `receiverMacAddress[]` di `ESP32_Transmitter.ino` **persis sama** dengan MAC Address yang tampil di Serial Monitor `ESP32_Receive.ino`.
   - Pastikan `WIFI_SSID` pada Transmitter **sama persis** (huruf besar/kecil) dengan Wi-Fi 2,4 GHz yang terhubung ke Receiver agar nomor `Channel` radio cocok.
   - Pastikan **kedua** ESP32 sudah menggunakan versi terbaru `ESP32_Transmitter.ino` dan `ESP32_Receive.ino` agar Receiver mendukung pengiriman ACK benchmark.
3. **LCD 16×2 menyala tapi tidak ada teks:**
   - Putar potensiometer kontras (warna biru) di belakang modul I2C LCD.
   - Jika tetap kosong, coba ubah `constexpr uint8_t LCD_ADDR = 0x27;` di `ESP32_Receive.ino` menjadi `0x3F`.
4. **Gagal Upload ke ESP32 (`Connecting...` terus-menerus):**
   - Tahan tombol **`BOOT`** pada board ESP32 saat tulisan `Connecting...` muncul di Arduino IDE, lalu lepaskan setelah proses *writing* dimulai.
5. **Blynk Cloud gagal terhubung (`GAGAL/TIMEOUT`):**
   - ESP32 hanya mendukung jaringan **Wi-Fi 2,4 GHz** (tidak bisa 5 GHz). Sistem tetap berjalan normal dalam mode lokal (ESP-NOW + LCD + LED + Benchmark `S0–S4`) meski tanpa koneksi internet.

---

## Kontributor
Proyek Tugas Mata Kuliah **Pengantar Keamanan Informasi (PKI)** — Sistem Monitoring Sensor Gas MQ-2 & MQ-7 Terenkripsi Berbasis ESP-NOW.
