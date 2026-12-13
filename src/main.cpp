#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

// --- Hardware Config ---
#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 64
#define OLED_ADDR 0x3C
#define SDA_PIN 21
#define SCL_PIN 22
#define BOOT_BTN 0

Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, -1);

// --- Sniffer State ---
volatile uint32_t pktCount = 0;
volatile uint32_t deauthCount = 0;

const int MAX_CH = 13;
int currentCh = 1;
bool autoHop = true;
bool spectrumMode = false; // false = Sparkline, true = 13-Ch Bar Graph

// Sparkline history (1 pixel per sample across 128px width)
const int GRAPH_W = 128;
const int GRAPH_Y_TOP = 14;
const int GRAPH_H = 50;
uint16_t history[GRAPH_W] = {0};
uint16_t peakPps = 10;

// Channel congestion bars
uint16_t chTraffic[MAX_CH + 1] = {0};

// Timing
unsigned long lastSample = 0;
unsigned long lastHop = 0;
const unsigned long SAMPLE_MS = 250; // 4 updates/sec

// Button state
unsigned long btnPressStart = 0;
bool btnHeld = false;
bool longPressHandled = false;

// --- Promiscuous Packet Callback ---
void snifferCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  pktCount++;
  if (type == WIFI_PKT_MGMT) {
    const wifi_promiscuous_pkt_t* ppkt = (wifi_promiscuous_pkt_t*)buf;
    uint8_t frameType = ppkt->payload[0];
    // 0xC0 = Deauthentication, 0xA0 = Disassociation
    if (frameType == 0xC0 || frameType == 0xA0) {
      deauthCount++;
    }
  }
}

void setChannel(int ch) {
  currentCh = ch;
  esp_wifi_set_channel(currentCh, WIFI_SECOND_CHAN_NONE);
}

void drawSparkline(uint16_t currentPps, uint32_t deauths) {
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  // Top HUD
  display.setCursor(0, 0);
  display.printf("CH:%02d%s", currentCh, autoHop ? "*" : " ");
  display.setCursor(42, 0);
  display.printf("PPS:%u", currentPps);

  if (deauths > 0) {
    display.fillRect(92, 0, 36, 9, SSD1306_WHITE);
    display.setTextColor(SSD1306_BLACK);
    display.setCursor(94, 1);
    display.print("DEAUTH");
    display.setTextColor(SSD1306_WHITE);
  } else {
    display.setCursor(92, 0);
    display.printf("PK:%u", peakPps);
  }

  display.drawFastHLine(0, 11, SCREEN_WIDTH, SSD1306_WHITE);

  // Auto-scale Y axis based on visible window
  uint16_t maxVal = 20;
  for (int i = 0; i < GRAPH_W; i++) {
    if (history[i] > maxVal) maxVal = history[i];
  }

  // Draw filled cyberpunk waveform
  for (int x = 0; x < GRAPH_W; x++) {
    int barH = (history[x] * (GRAPH_H - 2)) / maxVal;
    if (barH > 0) {
      display.drawFastVLine(x, SCREEN_HEIGHT - barH, barH, SSD1306_WHITE);
    }
  }

  display.display();
}

void drawSpectrum() {
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  display.setCursor(0, 0);
  display.printf("2.4GHz SPECTRUM CH:%02d", currentCh);
  display.drawFastHLine(0, 11, SCREEN_WIDTH, SSD1306_WHITE);

  uint16_t maxCh = 20;
  for (int c = 1; c <= MAX_CH; c++) {
    if (chTraffic[c] > maxCh) maxCh = chTraffic[c];
  }

  const int barW = 7;
  const int gap = 2;
  const int startX = 6;
  const int maxBarH = 40;
  const int baseY = 54;

  for (int c = 1; c <= MAX_CH; c++) {
    int x = startX + (c - 1) * (barW + gap);
    int h = (chTraffic[c] * maxBarH) / maxCh;
    if (h < 1 && chTraffic[c] > 0) h = 1;

    if (c == currentCh) {
      // Highlight currently scanned channel
      display.fillRect(x, baseY - h, barW, h, SSD1306_WHITE);
      display.drawFastHLine(x, baseY + 2, barW, SSD1306_WHITE);
    } else {
      display.drawRect(x, baseY - h, barW, h, SSD1306_WHITE);
    }
  }

  // Channel axis labels
  display.setCursor(6, 57);  display.print("1");
  display.setCursor(51, 57); display.print("6");
  display.setCursor(96, 57); display.print("11");
  display.setCursor(114, 57); display.print("13");

  display.display();
}

void handleButton() {
  bool pressed = (digitalRead(BOOT_BTN) == LOW);
  if (pressed && !btnHeld) {
    btnHeld = true;
    btnPressStart = millis();
    longPressHandled = false;
  } else if (pressed && btnHeld && !longPressHandled) {
    if (millis() - btnPressStart > 600) {
      // Long press: toggle channel lock in Sparkline mode
      autoHop = !autoHop;
      longPressHandled = true;
    }
  } else if (!pressed && btnHeld) {
    if (!longPressHandled && (millis() - btnPressStart > 40)) {
      // Short press: switch between Sparkline and Spectrum mode
      spectrumMode = !spectrumMode;
    }
    btnHeld = false;
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(BOOT_BTN, INPUT_PULLUP);

  Wire.begin(SDA_PIN, SCL_PIN);
  Wire.setClock(400000);

  if (!display.begin(SSD1306_SWITCHCAPVCC, OLED_ADDR)) {
    Serial.println("SSD1306 init failed!");
    while (true) delay(100);
  }

  // Splash
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(10, 18); display.println("WIFI PACKET SNIFFER");
  display.setCursor(16, 34); display.println("BOOT: Switch Mode");
  display.setCursor(16, 46); display.println("HOLD: Lock Channel");
  display.display();
  delay(1500);

  // Init Wi-Fi in promiscuous mode
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);

  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&snifferCallback);
  setChannel(1);
}

void loop() {
  handleButton();

  unsigned long now = millis();
  if (now - lastSample >= SAMPLE_MS) {
    lastSample = now;

    // Grab and reset counters atomically
    uint32_t pkts = pktCount;
    uint32_t deauths = deauthCount;
    pktCount = 0;
    deauthCount = 0;

    // Convert 250ms sample to packets-per-second
    uint16_t pps = pkts * (1000 / SAMPLE_MS);
    if (pps > peakPps) peakPps = pps;

    // Shift sparkline left
    memmove(history, history + 1, (GRAPH_W - 1) * sizeof(uint16_t));
    history[GRAPH_W - 1] = pps;

    // Update current channel's bar
    chTraffic[currentCh] = pps;

    if (spectrumMode) {
      drawSpectrum();
      // Hop every sample in spectrum mode for fast scanning
      setChannel((currentCh % MAX_CH) + 1);
    } else {
      drawSparkline(pps, deauths);
      if (autoHop && (now - lastHop >= 1500)) {
        lastHop = now;
        setChannel((currentCh % MAX_CH) + 1);
      }
    }
  }
}