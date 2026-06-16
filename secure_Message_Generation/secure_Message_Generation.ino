#include <WiFi.h>                    // Import WiFi library for connecting ESP32 to wireless network
#include <PubSubClient.h>            // Import MQTT library for publish/subscribe communication
#include <DHT.h>                     // Import DHT sensor library for temperature and humidity readings
#include "mbedtls/md.h"              // Import mbedTLS library for HMAC-SHA256 generation

// ===== SENSOR PINS =====
#define PIR_PIN 18
#define DHTPIN 4
#define DHTTYPE DHT22

// ===== WIFI CONFIGURATION =====
const char* ssid = "   ";
const char* password = "   ";

// ===== MQTT CONFIGURATION =====
const char* mqtt_server = "broker.hivemq.com";
const char* topic = "ehab/security/system";
const char* secretKey = "Ehab_IoT_Security_2026";

WiFiClient espClient;
PubSubClient client(espClient);
DHT dht(DHTPIN, DHTTYPE);

bool lastState = LOW;

/* ================= HMAC FUNCTION ================= */
String generateHMAC(String data) {

  byte hmacResult[32];

  mbedtls_md_context_t ctx;
  mbedtls_md_type_t md_type = MBEDTLS_MD_SHA256;
  const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(md_type);

  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, md_info, 1);
  mbedtls_md_hmac_starts(&ctx, (const unsigned char*)secretKey, strlen(secretKey));
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)data.c_str(), data.length());
  mbedtls_md_hmac_finish(&ctx, hmacResult);
  mbedtls_md_free(&ctx);

  String hmacString = "";
  for (int i = 0; i < 32; i++) {
    if (hmacResult[i] < 16) hmacString += "0";
    hmacString += String(hmacResult[i], HEX);
  }

  return hmacString;
}
/* ================================================== */

void setup_wifi() {
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
  }
}

void reconnect() {
  while (!client.connected()) {
    if (client.connect("ESP32_Ehab_System")) {
    } else {
      delay(2000);
    }
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(PIR_PIN, INPUT);
  dht.begin();
  randomSeed(esp_random());   // مهم للـ nonce

  setup_wifi();
  client.setServer(mqtt_server, 1883);
}

void loop() {

  if (!client.connected()) {
    reconnect();
  }
  client.loop();

  bool currentState = digitalRead(PIR_PIN);

  if (currentState != lastState) {

    float temperature = dht.readTemperature();
    float humidity = dht.readHumidity();

    if (!isnan(temperature) && !isnan(humidity)) {

      unsigned long timestamp = millis();
      long nonce = random(100000, 999999);

      String eventType = currentState == HIGH ? "motion" : "clear";

      /* ===== DATA JSON (اللي هيتحسب عليه HMAC) ===== */
      String dataPayload = "{";
      dataPayload += "\"device\":\"ESP32_01\",";
      dataPayload += "\"event\":\"" + eventType + "\",";
      dataPayload += "\"temp\":" + String(temperature) + ",";
      dataPayload += "\"hum\":" + String(humidity) + ",";
      dataPayload += "\"time\":" + String(timestamp) + ",";
      dataPayload += "\"nonce\":" + String(nonce);
      dataPayload += "}";

      /* ===== حساب التوقيع ===== */          // Generate HMAC signature for message authentication and integrity
      String signature = generateHMAC(dataPayload);

      /* ===== الرسالة النهائية ===== */         // Create final MQTT message containing data and HMAC
      String finalPayload = "{";
      finalPayload += "\"data\":" + dataPayload + ",";
      finalPayload += "\"hmac\":\"" + signature + "\"";
      finalPayload += "}";

      client.publish(topic, finalPayload.c_str());
      Serial.println("\n======= SENT MESSAGE =======");         // ===== SERIAL OUTPUT =====

      Serial.println("Device  : ESP32_01");
      Serial.print("Event   : ");
      Serial.println(eventType);
      Serial.print("Temp    : ");
      Serial.println(temperature);
      Serial.print("Humidity: ");
      Serial.println(humidity);
      Serial.print("Time    : ");
      Serial.println(timestamp);
      Serial.print("Nonce   : ");
      Serial.println(nonce);
      Serial.print("HMAC    : ");
      Serial.println(signature);
      
      Serial.println("============================\n");
    }

    lastState = currentState;
  }
}
