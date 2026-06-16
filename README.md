# **IoT Security Tools**



#### **Overview**



This project presents a lightweight IoT Security Monitoring System designed to secure MQTT-based communication in IoT environments. The system uses an ESP32 device, MQTT protocol, and a Security Gateway to monitor traffic, verify message integrity, and detect cyberattacks in real time.



The project focuses on protecting IoT communication against common attacks such as:



* Replay Attacks
* Spoofing Attacks
* Tampering Attacks
* Denial of Service (DoS) Attacks



A Streamlit dashboard is also integrated to provide real-time monitoring, visualization, and attack statistics.





#### **Features**



* Real-time IoT Monitoring
* MQTT Communication
* HMAC-SHA256 Integrity Verification
* Replay Attack Detection
* Spoofing Attack Detection
* Tampering Attack Detection
* DoS Attack Detection
* Attack Statistics Visualization
* Secure MQTT communication using HMAC-SHA256
* Real-time attack detection
* Real-time security logs
* Interactive Streamlit dashboard
* Lightweight design suitable for ESP32 environments





#### **System Architecture**



The system consists of the following components:



1. ESP32 IoT Device
* Collects sensor data from DHT22 and PIR sensors
* Generates secure MQTT messages
* Creates HMAC-SHA256 signatures

2\.  MQTT Broker (HiveMQ)

* Handles publish/subscribe communication
* Transfers messages between ESP32 and Security Gateway

3\.  Security Gateway

* Validates incoming MQTT messages
* Detects replay, spoofing, tampering, and DoS attacks
* Logs security events and generates alerts

4\.  Streamlit Dashboard

* Displays attack statistics and visualizations
* Shows real-time logs and threat levels
* Provides live monitoring of the IoT environment





#### **Technologies and Tools**



###### **Hardware**

* ESP32
* DHT22 Temperature \& Humidity Sensor
* PIR Motion Sensor



###### **Software**

* Python
* Arduino IDE
* Streamlit
* HiveMQ MQTT Broker
* VS Code
* Plotly
* JSON



###### **Libraries**

* paho-mqtt
* PubSubClient
* mbedTLS
* DHT Library



###### **Security Tools**

* HMAC-SHA256
* MQTT Protocol
* Security Gateway





#### **Security Mechanisms**



###### **HMAC-SHA256 Verification**



Used to ensure message integrity and authentication.



###### **Device Authentication**



Only authorized devices are allowed to communicate with the system.



###### **Replay Protection**



Nonce validation is used to prevent replay attacks.



###### **DoS Detection**



Traffic monitoring is used to detect abnormal message rates.



###### **Simulated Attacks**



The following attacks were simulated and successfully detected:



**Attack Type**	                         **Description**

Replay Attack	                 Resending old valid MQTT packets

Spoofing Attack	                 Using fake device IDs

Tampering Attack	         Modifying message data

DoS Attack	                 Flooding the broker with many messages





#### **Dashboard Features**

* Live monitoring
* Threat level indicator
* Attack statistics \& Distribution Charts
* Attack timeline visualization
* Real-time logs viewer
* Auto-refresh functionality
* Login authentication





#### **How to Run the Project**



###### **ESP32 Setup**

1. Open Arduino IDE
2. Install required libraries
3. Upload ESP32 code
4. Connect ESP32 to WiFi



###### **Python Security Gateway**

1. Install required Python libraries:

&#x09;		pip install paho-mqtt streamlit plotly pandas

2\.  Run the Security Gateway:

&#x20;                       python gateway.py

3\.  Run Dashboard

&#x20;                       streamlit run dashboard.py





#### **Project Output**



The system successfully:



* Secured MQTT communication
* Detected multiple cyberattacks
* Generated real-time alerts
* Visualized security events through the dashboard





#### **Future Improvements**



* TLS encryption support
* Machine learning anomaly detection
* Cloud integration
* Mobile notifications
* Multi-device support





#### **Ethical Considerations**



This project was developed for educational and defensive cybersecurity purposes only. All attacks were tested in a controlled environment using authorized devices.





#### **Author**



Ehab Ayman Anwar Fawzy



#### **License**



This project is intended for educational and research purposes only.

