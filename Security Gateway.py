import paho.mqtt.client as mqtt                 # Import MQTT library for communication between IoT devices and the broker
import json                                     # Import JSON library to parse messages received from the broker
import hmac                                     # Import HMAC library for message authentication
import hashlib                                  # Import Hashlib library for hashing functions
import time                                     # Import time library to generate timestamps and nonce values
import datetime                                 # Import datetime library for logging timestamps

# ===== Clear Logs at Start =====
open("security_logs.txt", "w").close()

BROKER = "broker.hivemq.com"
TOPIC = "ehab/security/system"
SECRET_KEY = b"Ehab_IoT_Security_2026"

ALLOWED_DEVICES = ["ESP32_01"]
used_nonces = set()

valid_count = 0
tamper_count = 0
spoof_count = 0
replay_count = 0
dos_count = 0

message_times = []
device_message_count = {}

DOS_THRESHOLD = 5
TIME_WINDOW = 1


# ===== Logging System =====
def log_event(status, attack_type, device, data):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    formatted_data = json.dumps(data, separators=(',', ':'), ensure_ascii=False)

    log_line = f"[{timestamp}] | {status} | {attack_type} | Device: {device} | Data: {formatted_data}"

    with open("security_logs.txt", "a") as file:
        file.write(log_line + "\n" + "\n" + "-" * 80 + "\n" +"\n")


# ===== Alert System (Improved) =====
def security_alert(attack_type, device):
    print("\n" + "=" * 50)
    print("⚠️ SECURITY ALERT ⚠️")
    print(f"Attack Type : {attack_type}")
    print(f"Device      : {device}")
    print("=" * 50)


# ===== Print Statistics =====
def print_statistics():
    print("\n===== SECURITY STATISTICS =====")
    print("Valid Messages :", valid_count)
    print("Tampering Attacks :", tamper_count)
    print("Spoofing Attacks :", spoof_count)
    print("Replay Attacks :", replay_count)
    print("DoS Attacks :", dos_count)
    print("=" * 40)


# ===== Main Verification =====
def verify_message(raw_payload):

    global valid_count, tamper_count, spoof_count, replay_count, dos_count

    current_time = time.time()

    try:
        message = json.loads(raw_payload)
        data = message.get("data")
        device = data.get("device") if data else "Unknown"
    except:
        device = "Unknown"
        data = {}

    # ===== Track messages per device =====
    if device not in device_message_count:
        device_message_count[device] = []

    device_message_count[device].append(current_time)

    device_message_count[device] = [
        t for t in device_message_count[device]
        if current_time - t <= TIME_WINDOW
    ]

    # ===== DoS Detection =====
    if len(device_message_count[device]) > DOS_THRESHOLD:
        dos_count += 1

        print("🚨 ATTACK DETECTED : DOS")
        security_alert("DOS", f"{device} (Attacker)")

        log_event("ATTACK", "DOS", device, data)

        print_statistics()
        print("-" * 50)
        return

    print("\n📩 New Message Received")
    print("Raw Payload:")
    print(raw_payload)

    try:
        message = json.loads(raw_payload)
    except:
        print("❌ Invalid JSON Format")
        return

    data = message.get("data")
    received_hmac = message.get("hmac")

    if not data:
        print("❌ Missing Data Field")
        return

    device = data.get("device")
    nonce = data.get("nonce")

    # ===== Spoofing Detection =====
    if device not in ALLOWED_DEVICES:
        spoof_count += 1

        print("🚨 ATTACK DETECTED : SPOOFING")
        security_alert("SPOOFING", device)

        log_event("ATTACK", "SPOOFING", device, data)

        print("\n🔵 Parsed Data:")
        print(json.dumps(data, indent=4))

        print_statistics()
        print("-" * 50)
        return

    # ===== Extract data string for HMAC =====
    try:
        start = raw_payload.index('"data":') + 7
        end = raw_payload.rindex(',"hmac"')
        data_string = raw_payload[start:end]
    except:
        print("❌ Error extracting data")
        return

    # ===== Calculate HMAC =====
    calculated_hmac = hmac.new(
        SECRET_KEY,
        data_string.encode(),
        hashlib.sha256
    ).hexdigest()

    print("\nReceived HMAC :", received_hmac)
    print("Calculated HMAC:", calculated_hmac)

    # ===== Tampering Detection =====
    if received_hmac != calculated_hmac:
        tamper_count += 1

        print("🚨 ATTACK DETECTED : TAMPERING")
        security_alert("TAMPERING", device)

        log_event("ATTACK", "TAMPERING", device, data)

        print("\n🔵 Parsed Data:")
        print(json.dumps(data, indent=4))

        print_statistics()
        print("-" * 50)
        return

    # ===== Replay Detection =====
    if nonce in used_nonces:
        replay_count += 1

        print("🚨 ATTACK DETECTED : REPLAY")
        security_alert("REPLAY", device)

        log_event("ATTACK", "REPLAY", device, data)

        print("\n🔵 Parsed Data:")
        print(json.dumps(data, indent=4))

        print_statistics()
        print("-" * 50)
        return

    used_nonces.add(nonce)

    # ===== Payload Validation =====
    temp = data.get("temp")
    hum = data.get("hum")

    if temp < -10 or temp > 60 or hum < 0 or hum > 100:
        tamper_count += 1

        print("🚨 ATTACK DETECTED : TAMPERING (INVALID DATA)")
        security_alert("TAMPERING", device)

        log_event("ATTACK", "TAMPERING", device, data)

        print("\n🔵 Parsed Data:")
        print(json.dumps(data, indent=4))

        print_statistics()
        print("-" * 50)
        return

    # ===== Valid Message =====
    valid_count += 1

    print("✅ MESSAGE VALID")

    log_event("VALID", "NONE", device, data)

    print("\n🔵 Parsed Data:")
    print(json.dumps(data, indent=4))

    print_statistics()
    print("-" * 50)


# ===== MQTT Callbacks =====
def on_connect(client, userdata, flags, reason_code, properties):
    print("Security Gateway is running...")
    print("Connected to MQTT Broker!\n")
    client.subscribe(TOPIC)


def on_message(client, userdata, msg):

    # ===== Topic Validation =====
    if msg.topic != TOPIC:
        print("🚨 ATTACK DETECTED : INVALID TOPIC")

        security_alert("INVALID TOPIC", "Unknown")

        log_event("ATTACK", "INVALID_TOPIC", "Unknown", {})

        return

    raw_payload = msg.payload.decode()
    verify_message(raw_payload)


# ===== Main =====
client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)

client.on_connect = on_connect
client.on_message = on_message

client.connect(BROKER, 1883, 60)

client.loop_forever()