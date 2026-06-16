import paho.mqtt.client as mqtt                  # Import MQTT library for communication between IoT devices and the broker
import json                                      # Import JSON library to parse messages received from the broker
import time                                      # Import MQTT library for communication between IoT devices and the broker

BROKER = "broker.hivemq.com"                     # Define the MQTT broker address
TOPIC = "ehab/security/system"                   # Define the MQTT topic used for communication

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)               # Create MQTT client instance using Callback API version 2
client.connect(BROKER, 1883, 60)                                   # Connect to the MQTT broker at the specified address and port

# Create a fake spoofed MQTT message using unauthorized device ID for attack simulation
spoof_message = {
    "data": {
        "device": "ESP32_FAKE",
        "event": "motion",
        "temp": 21.3,
        "hum": 54.6,
        "time": int(time.time()),
        "nonce": int(time.time() * 1000) % 1000000
    },
    "hmac": "72d2bfd7ecc59dcf3ab3fbd4c8af2a703cba8dc94d930e764b257b2da3ca54a2"
}

payload = json.dumps(spoof_message, separators=(',', ':'))              # Convert Python dictionary into JSON payload format

client.publish(TOPIC, payload)                                    # Publish the spoofed message to the MQTT topic

print("Spoofed message sent!")                                 

time.sleep(1)                                                     # Wait for one second before disconnecting
client.disconnect()                                    # Disconnect from the MQTT broker
