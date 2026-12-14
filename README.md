# ESP32-C5 WiFi + BLE Scanner — XH-C5E (N16R8)

- Quét WiFi 2.4 + 5 GHz tự lặp, dedupe theo BSSID
- **BLE scan liên tục** (mới, dùng thư viện BLE của core — NimBLE host built-in cho C5): endpoint `/ble`, bật/tắt `/ble?on=1|0`
- AP+STA, captive portal, Web UI 2 tab WiFi/BLE: `http://192.168.4.1/`
- WS2812 @ GPIO27 báo trạng thái

## Build
Repo này có sẵn GitHub Actions (`.github/workflows/build.yml`): mỗi lần `push`
(hoặc chạy workflow thủ công) là Actions build ra `esp32c5-scanner-ble.bin` trong
tab **Actions → artifacts**. Flash bin đó lên offset 0x10000 như trước.
Build máy có PC: `pio run -e esp32c5`.

Build bằng Arduino IDE: dùng `esp32c5-scanner.ino`, không cần cài thêm lib BLE (core 3.x có sẵn).
Lưu ý: **không** dùng lib NimBLE-Arduino ngoài — bản 1.4.x không hỗ trợ ESP32-C5.

## Serial console (115200 baud, USB)
```
help status scan nets ble ble scan ble on ble off reboot
```
BLE mặc định TẮT lúc boot (AP WiFi lên ngay). Bật BLE qua `ble on` hoặc tab BLE trên web.

## Lưu ý ESP32-C5
- `platformio.ini` dùng pioarduino (`espressif32` chính thức chưa có C5).
- Nếu boot log báo PSRAM 0 byte → đổi menu PSRAM QSPI ⇄ OPI rồi build lại.
- Nếu thấy WiFi scan chậm đi thì tắt BLE ở UI (checkbox BLE trong tab BLE).
