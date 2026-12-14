/*
 * ESP32-C5 Dual-Band WiFi Scanner — board XH-C5E (ESP32-C5-N16R8)
 *
 * - Quét async 2.4 + 5 GHz, tự lặp, dedupe theo BSSID (giữ RSSI mạnh nhất)
 * - BLE scan mặc định TẮT lúc boot để WiFi AP lên an toàn; bật/tắt qua serial
 *   console (help, status, nets, ble on/off/scan...) hoặc Web UI (tab BLE).
 * - AP+STA với captive portal DNS, Web UI dark nhúng PROGMEM (không cần internet)
 * - WS2812 @ GPIO27 báo trạng thái
 *
 * Ràng buộc board (theo spec đã chốt):
 * - RISC-V 1 core @ 240 MHz → code không tạo task, không pin core nào
 * - PSRAM 8 MB octal: nếu boot log báo 0 byte → đổi menu PSRAM QSPI ⇄ OPI
 * - Không có 6 GHz: C5 chỉ dual-band 2.4/5
 *
 * Nguồn chính của project là file .ino này (Arduino IDE / arduino-cli).
 * Scope: scan + survey UI. Project không chứa module injection/deauth.
 */

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <NimBLEDevice.h>  // NimBLE-Arduino ^2.5.1 — 1.4.x không build được ESP32-C5
#include <vector>
#include <algorithm>
#include <string.h>

extern "C" {
#include "esp_wifi.h"
#include "esp_idf_version.h"
}

#include "web_page.h"

// ---------------- cấu hình ----------------
#define LED_PIN          27           // WS2812 trên XH-C5E
#define AP_SSID          "C5-Scanner"
#define AP_PASS          "12345678"   // tối thiểu 8 ký tự
#define AP_CHANNEL       6            // 2.4 GHz; nếu AP_BAND_5G=1 thì đặt kênh 5 GHz (36/149...)
#define AP_BAND_5G       0            // 1 = phát AP ở băng 5 GHz (cần band API, IDF >= 5.5)
#define STA_SSID         ""           // để trống nếu chỉ dùng AP
#define STA_PASS         ""
#define SCAN_INTERVAL_MS 10000UL
#define MAX_NETWORKS     60
#define MAX_BLE          60
#define BLE_STALE_MS     60000UL    // thiết bị > 60s không quét lại bị bỏ xuống
#define BLE_WINDOW_S     5          // mỗi cửa sổ BLE scan 5s, gặp riêng dễ dùng coex than
#define BLE_REPEAT_MS    10000UL    // khi BLE on: quét lại mỗi 10s

// Kill-switch: nếu build báo esp_wifi_set_band_mode / WIFI_BAND_MODE_* chưa tồn tại
// thì đặt USE_BAND_API về 0 — scanner vẫn quét đủ 2 băng vì mặc định là AUTO.
#define USE_BAND_API 1
#if USE_BAND_API
#if ESP_IDF_VERSION_MAJOR > 5 || (ESP_IDF_VERSION_MAJOR == 5 && ESP_IDF_VERSION_MINOR >= 5)
#define HAVE_BAND_API 1
#endif
#endif

struct NetInfo {
  String  ssid;
  String  bssid;
  int16_t rssi;
  uint8_t ch;
  uint8_t auth;
  bool    hidden;
};

static std::vector<NetInfo> g_nets;
static bool     g_scanning     = false;
static uint32_t g_lastScanMs   = 0;
static bool     g_staConnected = false;

// ---- BLE ----
struct BleInfo {
  String  addr;
  String  name;
  int16_t rssi;
  uint32_t lastMs;
};
static std::vector<BleInfo> g_bles;
static NimBLEScan* g_scan        = nullptr;
static bool        g_bleReady    = false;
static bool        g_bleOn       = false;   // mặc định TẮT cho WiFi lên đúng lúc đầu
static bool        g_bleScanning = false;
static uint32_t    g_lastBlePrune = 0;
static uint32_t    g_lastBleCycle = 0;
static String      g_consoleBuf;

static WebServer server(80);
static DNSServer dns;

// ---------------- LED ----------------
static void setLed(uint8_t r, uint8_t g, uint8_t b) {
  neopixelWrite(LED_PIN, r, g, b);
}

static void ledIdle() {
  if (g_staConnected) setLed(0, 60, 0);   // xanh lá: STA đã nối
  else                setLed(0, 0, 80);   // xanh dương: chỉ AP
}

// ---------------- helpers ----------------
static const char* authName(uint8_t a) {
  switch ((wifi_auth_mode_t)a) {
    case WIFI_AUTH_OPEN:            return "OPEN";
    case WIFI_AUTH_WEP:             return "WEP";
    case WIFI_AUTH_WPA_PSK:         return "WPA";
    case WIFI_AUTH_WPA2_PSK:        return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA/WPA2";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2-ENT";
    case WIFI_AUTH_WPA3_PSK:        return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK:   return "WPA2/3";
    default:                        return "OTHER";
  }
}

static bool isBand5(uint8_t ch) { return ch > 14; }

static String jsonEsc(const String& s) {
  String o;
  o.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); ++i) {
    char c = s[i];
    switch (c) {
      case '"':  o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\n': o += "\\n";  break;
      case '\r': break;
      case '\t': o += "\\t";  break;
      default:
        if ((unsigned char)c < 0x20) {
          char buf[8];
          snprintf(buf, sizeof(buf), "\\u%04X", (unsigned char)c);
          o += buf;
        } else {
          o += c;
        }
    }
  }
  return o;
}

static void collectResults(int n) {
  g_nets.clear();
  for (int i = 0; i < n; ++i) {
    NetInfo ni;
    ni.ssid   = WiFi.SSID(i);
    ni.bssid  = WiFi.BSSIDstr(i);
    ni.rssi   = WiFi.RSSI(i);
    ni.ch     = WiFi.channel(i);
    ni.auth   = (uint8_t)WiFi.encryptionType(i);
    ni.hidden = ni.ssid.length() == 0;

    bool dup = false;
    for (auto& e : g_nets) {
      if (e.bssid == ni.bssid) {   // trùng BSSID: giữ bản RSSI mạnh hơn
        if (ni.rssi > e.rssi) e = ni;
        dup = true;
        break;
      }
    }
    if (!dup) g_nets.push_back(ni);
  }
  std::sort(g_nets.begin(), g_nets.end(),
            [](const NetInfo& a, const NetInfo& b) { return a.rssi > b.rssi; });
  if (g_nets.size() > MAX_NETWORKS) g_nets.resize(MAX_NETWORKS);
}

static void startScan() {
  WiFi.scanNetworks(true, true, false, 200);
  if (WiFi.scanComplete() == WIFI_SCAN_RUNNING) {
    g_scanning = true;
    setLed(60, 0, 60);            // tím dim: đang quét
  } else {
    g_lastScanMs = millis();      // thất bại → thử lại sau chu kỳ
  }
}

// ---------------- BLE scan ----------------
class BleCb : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice* dev) override {   // NimBLE 2.x: const pointer
    String a = String(dev->getAddress().toString().c_str());
    a.toUpperCase();
    String n = String(dev->getName().c_str());
    int16_t r = (int16_t)dev->getRSSI();
    uint32_t nowMs = millis();

    int idx = -1;
    for (size_t i = 0; i < g_bles.size(); ++i)
      if (g_bles[i].addr == a) { idx = (int)i; break; }

    if (idx < 0) {
      if (g_bles.size() >= MAX_BLE) {          // đầy: thay entry yếu + cũ nhất
        size_t w = 0;
        for (size_t k = 1; k < g_bles.size(); ++k)
          if (g_bles[k].rssi < g_bles[w].rssi ||
              (g_bles[k].rssi == g_bles[w].rssi && g_bles[k].lastMs < g_bles[w].lastMs)) w = k;
        idx = (int)w;
        g_bles[idx].addr = a;
      } else {
        g_bles.push_back(BleInfo{a, "", (int16_t)-128, 0});
        idx = (int)(g_bles.size() - 1);
      }
    }
    g_bles[idx].lastMs = nowMs;
    if (n.length()) g_bles[idx].name = n;
    if (r > g_bles[idx].rssi) g_bles[idx].rssi = r;   // giữ RSSI mạnh nhất
    g_bleScanning = true;
  }
};
static BleCb g_bleCb;

// một cửa sổ scan ngắn (BLE_WINDOW_S) — an toàn coex hơn scan vô hạn
static void bleWindowScan() {
  if (!g_bleReady || g_scan == nullptr) return;
  if (g_scan->isScanning()) return;
  g_scan->setScanCallbacks(&g_bleCb);   // 2.x: không còn tham số wantDuplicates
  g_scan->setActiveScan(true);
  g_scan->setInterval(97);   // cơ bản 97ms, cửa sổ 87ms — khớp chuẩn 37/38/39
  g_scan->setWindow(87);
  if (g_scan->start(BLE_WINDOW_S, true))
    g_bleScanning = true;
  else
    Serial.println("[!] BLE scan start that bai");
}

static void bleStop() {
  g_bleOn = false;
  if (g_scan && g_scan->isScanning()) g_scan->stop();
  g_bleScanning = false;
}

// khởi tạo NimBLE nhưng KHÔNG scan — AP WiFi lên đầy đủ trước khi BLE chạy
static void bleInit() {
  if (!BLEDevice::init("")) {
    Serial.println("[!] BLE init that bai");
    return;
  }
  g_scan = BLEDevice::getScan();
  g_bleReady = true;
  Serial.println("[BLE] san sang — 'ble on' / 'ble scan' tren console hoac tab BLE tren web");
}

static void sendBleJson() {
  String j;
  j.reserve(2048);
  j = "{\"on\":";
  j += g_bleOn ? "true" : "false";
  j += ",\"scanning\":";
  j += g_bleScanning ? "true" : "false";
  j += ",\"count\":";
  j += String(g_bles.size());
  j += ",\"devices\":[";
  for (size_t i = 0; i < g_bles.size(); ++i) {
    if (i) j += ',';
    const BleInfo& b = g_bles[i];
    j += "{\"name\":\"";  j += jsonEsc(b.name);
    j += "\",\"addr\":\""; j += b.addr;
    j += "\",\"rssi\":";   j += String(b.rssi);
    j += ",\"age_ms\":";   j += String((uint32_t)(millis() - b.lastMs));
    j += "}";
  }
  j += "]}";
  server.send(200, "application/json", j);
}

// ---------------- HTTP ----------------
static void sendScanJson() {
  String j;
  j.reserve(4096);
  j = "{\"scanning\":";
  j += g_scanning ? "true" : "false";
  j += ",\"age_ms\":";
  j += g_lastScanMs ? String((uint32_t)(millis() - g_lastScanMs)) : String("-1");
  j += ",\"count\":";
  j += String(g_nets.size());
  j += ",\"networks\":[";
  for (size_t i = 0; i < g_nets.size(); ++i) {
    if (i) j += ',';
    const NetInfo& n = g_nets[i];
    j += "{\"ssid\":\"";    j += jsonEsc(n.ssid);
    j += "\",\"bssid\":\""; j += n.bssid;
    j += "\",\"rssi\":";    j += String(n.rssi);
    j += ",\"ch\":";        j += String(n.ch);
    j += ",\"band\":\"";    j += isBand5(n.ch) ? "5G" : "2.4G";
    j += "\",\"auth\":\"";  j += authName(n.auth);
    j += "\",\"hidden\":";  j += n.hidden ? "true" : "false";
    j += "}";
  }
  j += "]}";
  server.send(200, "application/json", j);
}

static void sendStatusJson() {
  String j;
  j.reserve(512);
  j = "{\"chip\":\"";        j += ESP.getChipModel();
  j += "\",\"cores\":";      j += String(ESP.getChipCores());
  j += ",\"freq_mhz\":";     j += String(getCpuFrequencyMhz());
  j += ",\"flash_mb\":";     j += String(ESP.getFlashChipSize() >> 20);
  j += ",\"psram_bytes\":";  j += String(ESP.getPsramSize());
  j += ",\"free_heap\":";    j += String(ESP.getFreeHeap());
  j += ",\"uptime_s\":";     j += String(millis() / 1000UL);
  j += ",\"scanning\":";     j += g_scanning ? "true" : "false";
  j += ",\"last_age_ms\":";  j += g_lastScanMs ? String((uint32_t)(millis() - g_lastScanMs)) : String("-1");
  j += ",\"sta\":{\"connected\":"; j += g_staConnected ? "true" : "false";
  j += ",\"ip\":\"";           j += WiFi.localIP().toString();
  j += "\",\"ssid\":\"";       j += jsonEsc(WiFi.SSID());
  j += "},\"ap\":{\"ip\":\"";  j += WiFi.softAPIP().toString();
  j += "\",\"ssid\":\"";       j += AP_SSID;
  j += "\"}}";
  server.send(200, "application/json", j);
}

static bool isProbeUri(const String& u) {
  return u.indexOf("generate_204") >= 0 || u.indexOf("hotspot-detect") >= 0 ||
         u.indexOf("connecttest")  >= 0 || u.indexOf("fwlink")        >= 0 ||
         u.indexOf("redirect")     >= 0 || u.indexOf("ncsi")          >= 0;
}

// ---------------- Serial console ----------------
static String fmtRssiBar(int16_t r) {  // thanh ASCII đơn giản
  int k = (r + 100) / 20;              // -100..-20 -> 0..4
  if (k < 0) k = 0; if (k > 4) k = 4;
  return String(k, DEC) + "/4";
}

static void consoleNets() {
  if (g_nets.empty()) { Serial.println("(rong — chờ quét: 'scan')"); return; }
  Serial.printf("%-24s %4s %-5s %-6s %s\n", "SSID", "RSSI", "Ken", "Bang", "Auth");
  for (auto& n : g_nets)
    Serial.printf("%-24s %4d %-5d %-6s %s\n",
                  n.hidden ? "(an)" : n.ssid.c_str(), n.rssi, n.ch,
                  isBand5(n.ch) ? "5G" : "2.4G", authName(n.auth));
  Serial.printf("= %u mang\n", (unsigned)g_nets.size());
}

static void consoleBles() {
  if (g_bles.empty()) { Serial.println("(rong — chờ quét: 'ble scan')"); return; }
  Serial.printf("%-24s %-18s %4s %-6s\n", "Ten", "MAC", "RSSI", "tuoi");
  for (auto& b : g_bles)
    Serial.printf("%-24s %-18s %4d %lus\n",
                  b.name.length() ? b.name.c_str() : "(khong ten)",
                  b.addr.c_str(), b.rssi, (unsigned long)((millis() - b.lastMs) / 1000));
  Serial.printf("= %u thiet bi, trang thai: %s\n", (unsigned)g_bles.size(),
                g_bleScanning ? "dang quet" : (g_bleOn ? "on" : "off"));
}

static void consoleHelp() {
  Serial.println("Lenh: help | status | scan | nets | ble | ble scan | ble on | ble off | reboot");
  Serial.println("  scan     : bat dau 1 windowsUU quét WiFi (tự lặp mỗi 10s)");
  Serial.println("  nets     : danh sach mang WiFi doi moi quét");
  Serial.println("  ble scan : quét BLE 1 cửa sổ 5s (khong lap)");
  Serial.println("  ble on   : BLE quét lặp lại mỗi 10s cho đến 'ble off'");
  Serial.println("  ble off  : ngung BLE");
  Serial.println("  ble      : danh sach thiet bi BLE doi moi quét");
  Serial.println("Web UI: http://" + WiFi.softAPIP().toString() + "/ (2 tab WiFi & BLE)");
}

static void consoleHandle(String cmd) {
  cmd.trim();
  if (!cmd.length()) return;
  String l = cmd; l.toLowerCase();

  if (l == "help" || l == "?" || l == "h") consoleHelp();
  else if (l == "status") {
    Serial.printf("Chip %s rev%d %uMhz, heap %uKB, PSRAM %uKB, uptime %lus\n",
                  ESP.getChipModel(), ESP.getChipRevision(), (unsigned)getCpuFrequencyMhz(),
                  (unsigned)(ESP.getFreeHeap() / 1024), (unsigned)(ESP.getPsramSize() / 1024),
                  (unsigned long)(millis() / 1000));
    Serial.printf("AP  %s IP %s kenh %d client %d\n", AP_SSID,
                  WiFi.softAPIP().toString().c_str(), AP_CHANNEL, WiFi.softAPgetStationNum());
    Serial.printf("WiFi scan: %s | BLE: %s (%u dev)\n",
                  g_scanning ? "dang quet" : "rảnh",
                  g_bleScanning ? "dang quet" : (g_bleOn ? "on" : "off"),
                  (unsigned)g_bles.size());
  }
  else if (l == "scan" || l == "wifi") { Serial.println("[WiFi] bat dau quet..."); startScan(); }
  else if (l == "nets" || l == "wifi list") consoleNets();
  else if (l == "ble scan") { Serial.println("[BLE] quet 1 cua so 5s..."); g_lastBleCycle = millis(); bleWindowScan(); }
  else if (l == "ble on")  { g_bleOn = true; g_lastBleCycle = millis(); Serial.println("[BLE] on (quet lap moi 10s, 'ble off' de ngung)"); bleWindowScan(); }
  else if (l == "ble off") { bleStop(); Serial.println("[BLE] off"); }
  else if (l == "ble" || l == "ble list") consoleBles();
  else if (l == "reboot" || l == "restart") { Serial.println("rebooting..."); delay(100); ESP.restart(); }
  else Serial.printf("? '%s' — 'help' de xem lenh\n", cmd.c_str());
}

static void consoleServe() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r') continue;
    if (c == '\n') { consoleHandle(g_consoleBuf); g_consoleBuf = ""; return; }  // 1 lệnh /ms
    if (g_consoleBuf.length() < 120) g_consoleBuf += c;
  }
}

// ---------------- setup / loop ----------------
void setup() {
  Serial.begin(115200);
  delay(300);
  setLed(0, 0, 60);

  Serial.println();
  Serial.println("=== ESP32-C5 WiFi Scanner — XH-C5E ===");
  Serial.printf("Chip: %s rev%d, %u core, %u MHz\n",
                ESP.getChipModel(), ESP.getChipRevision(),
                (unsigned)ESP.getChipCores(), (unsigned)getCpuFrequencyMhz());  Serial.printf("Flash: %u MB, PSRAM: %u bytes\n",
                (unsigned)(ESP.getFlashChipSize() >> 20),
                (unsigned)ESP.getPsramSize());
  if (ESP.getPsramSize() == 0)
    Serial.println("[!] Khong thay PSRAM — doi menu PSRAM QSPI <-> OPI roi build lai.");

  WiFi.mode(WIFI_AP_STA);

#ifdef HAVE_BAND_API
  esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);  // cả STA + AP quét/developed đủ 2 băng
#endif

  if (strlen(STA_SSID)) {
    Serial.printf("Dang noi STA \"%s\" ...", STA_SSID);
    WiFi.begin(STA_SSID, STA_PASS);
    uint32_t t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 15000) delay(250);
    g_staConnected = (WiFi.status() == WL_CONNECTED);
    if (g_staConnected) Serial.println(" OK, IP: " + WiFi.localIP().toString());
    else                Serial.println(" that bai (AP van chay).");
  }

  if (!WiFi.softAP(AP_SSID, AP_PASS, AP_CHANNEL)) {
    Serial.println("[!] softAP that bai");
    setLed(80, 0, 0);
  }
  Serial.printf("AP \"%s\" kenh %d — mo http://%s/\n",
                AP_SSID, AP_CHANNEL, WiFi.softAPIP().toString().c_str());

  dns.start(53, "*", WiFi.softAPIP());

  bleInit();          // NimBLE init + quét liên tục — WiFi scan vẫn chạy song song

  server.on("/", HTTP_GET, []() { server.send_P(200, "text/html", INDEX_HTML); });
  server.on("/scan", HTTP_GET, []() {
    if (!g_scanning) startScan();
    sendScanJson();
  });
  server.on("/ble", HTTP_GET, []() {
    if (server.hasArg("on")) {   // ?on=1 / ?on=0 — bật, tắt BLE scan
      bool want = server.arg("on") == "1";
      if (want && !g_bleOn) { g_bleOn = true; g_lastBleCycle = millis(); bleWindowScan(); }
      else if (!want && g_bleOn) bleStop();
    }
    sendBleJson();
  });
  server.on("/status", HTTP_GET, sendStatusJson);
  server.onNotFound([]() {
    if (isProbeUri(server.uri())) {   // captive portal: đưa phone về đúng UI
      server.sendHeader("Location", "http://" + WiFi.softAPIP().toString() + "/", true);
      server.send(302, "text/plain", "");
    } else {
      server.send(404, "text/plain", "404");
    }
  });
  server.begin();

  ledIdle();
  startScan();
}

void loop() {
  dns.processNextRequest();
  server.handleClient();
  consoleServe();  // đọc + thực thi lệnh serial (gensg 115200 baud)

  if (g_scanning) {
    int n = WiFi.scanComplete();
    if (n >= 0) {
      collectResults(n);
      WiFi.scanDelete();
      g_scanning   = false;
      g_lastScanMs = millis();
      ledIdle();
    } else if (n == WIFI_SCAN_FAILED) {
      g_scanning   = false;
      g_lastScanMs = millis();
    }
  } else if (millis() - g_lastScanMs > SCAN_INTERVAL_MS) {
    startScan();
  }

  // dọn thiết bị BLE hết hạn (> BLE_STALE_MS) mỗi 5s
  if (millis() - g_lastBlePrune > 5000) {
    g_lastBlePrune = millis();
    if (!g_bles.empty()) {
      uint32_t nowMs = millis();
      g_bles.erase(std::remove_if(g_bles.begin(), g_bles.end(),
                                  [nowMs](const BleInfo& b) {
                                    return nowMs - b.lastMs > BLE_STALE_MS;
                                  }),
                   g_bles.end());
    }
  }

  // BLE chu kỳ: nếu bật, lặp cửa sổ scan mỗi càng 10s; nốileaders scanning state
  if (g_bleReady) {
    bool s = g_scan && g_scan->isScanning();
    g_bleScanning = s;
    if (g_bleOn && !s && millis() - g_lastBleCycle > BLE_REPEAT_MS) {
      g_lastBleCycle = millis();
      bleWindowScan();
    }
  }

  delay(2);  // nạp IDLE task trên core đơn để watchdog yên tâm
}
