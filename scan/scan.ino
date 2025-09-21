#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <esp_wifi.h>
#include <vector>

// --- WiFi ---
const char* ssid     = "paco";
const char* password = "987654321";

// --- Cola y cache ---
std::vector<String> queryQueue;
struct CacheEntry { String mac; String vendor; };
std::vector<CacheEntry> cacheDB;

String macToString(const uint8_t *mac) {
  char buf[18];
  sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
          mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(buf);
}

bool inCache(const String &mac, String &vendor) {
  for (auto &e : cacheDB) if (e.mac == mac) { vendor = e.vendor; return true; }
  return false;
}

String urlEncode(const String &str) {
  String out = "";
  char buf[4];
  for (size_t i = 0; i < str.length(); i++) {
    char c = str[i];
    if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') out += c;
    else { sprintf(buf, "%%%02X", (uint8_t)c); out += buf; }
  }
  return out;
}

String queryAPI(const String &mac) {
  String vendor;
  if (inCache(mac, vendor)) return vendor;

  WiFiClientSecure client; client.setInsecure();
  HTTPClient https;
  https.begin(client, "https://api.macvendors.com/" + urlEncode(mac));
  int code = https.GET();
  if (code == 200) vendor = https.getString();
  else if (code == 404) vendor = "MAC ALEATORIA";
  else vendor = "Error";
  https.end();

  cacheDB.push_back({mac, vendor});
  return vendor;
}

void wifi_sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  auto *pkt = (wifi_promiscuous_pkt_t*)buf;
  const uint8_t *payload = pkt->payload;
  if (pkt->rx_ctrl.sig_len < 24) return;
  if ((payload[0] & 0xF0) != 0x40) return; // solo probe request
  String mac = macToString(payload + 10);
  String dummy;
  if (!inCache(mac, dummy)) queryQueue.push_back(mac);
}

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) delay(200);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&wifi_sniffer_cb);
}

unsigned long lastQuery = 0;
void loop() {
  if (!queryQueue.empty() && millis() - lastQuery > 1200) {
    String mac = queryQueue.front(); queryQueue.erase(queryQueue.begin());
    String vendor = queryAPI(mac);
    Serial.println(mac + " -> " + vendor);
    lastQuery = millis();
  }
}
