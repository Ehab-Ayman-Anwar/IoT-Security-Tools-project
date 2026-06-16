import paho.mqtt.client as mqtt                 # Import MQTT library for communication between IoT devices and the broker
import json                                     # Import JSON library to format messages before sending
import time                                     # Import time library to generate timestamps and nonce values

BROKER = "broker.hivemq.com"                    # Define the MQTT broker address
TOPIC = "ehab/security/system"                  # Define the MQTT topic used for communication

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)        # Create MQTT client instance using Callback API version 2  
client.connect(BROKER,1883,60)                             # Connect to the MQTT broker at the specified address and port

# Create a fake tampered MQTT message for attack simulation
tampered_message = {
    "data": {
        "device": "ESP32_01",
        "event": "motion",
        "temp": 99.99,                    # Modified temperature value to simulate tampering
        "hum": 53.7,
        "time": int(time.time()),
        "nonce": int(time.time() * 1000) % 1000000
    },
    "hmac": "72d2bfd7ecc59dcf3ab3fbd4c8af2a703cba8dc94d930e764b257b2da3ca54a2"
}

payload = json.dumps(tampered_message,separators=(',',':'))          # Convert Python dictionary into JSON payload format

client.publish(TOPIC,payload)                                     # Publish the tampered message to the MQTT topic

print("Tamper attack sent!")

time.sleep(1)                                                 # Wait for one second before disconnecting

client.disconnect()                                       # Disconnect from the MQTT broker 
