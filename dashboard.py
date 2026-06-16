import streamlit as st                                              # Import Streamlit library for building the web dashboard
import plotly.express as px                                         # Import Plotly Express for creating interactive charts
import pandas as pd                                                # Import Pandas for data manipulation and analysis
import time              
import os                                                                                             

# Store authorized usernames and passwords for dashboard login
USERS = {
    "Ehab": "1234",
}

LOG_FILE = "security_logs.txt"

# Configure Streamlit dashboard page title and layout
st.set_page_config(page_title="IoT Security Dashboard", layout="wide")

# Create session variable to track user login state
if "logged_in" not in st.session_state:
    st.session_state.logged_in = False

# Function responsible for user authentication
def login():
    st.markdown("<h1 style='text-align:center;color:#00f2ff;'>🔐 IoT Security Login</h1>", unsafe_allow_html=True)

    username = st.text_input("👤 Username")
    password = st.text_input("🔑 Password", type="password")

    if st.button("Login"):
        if username in USERS and USERS[username] == password:
            st.session_state.logged_in = True
            st.success("✅ Login Successful")
            time.sleep(0.5)
            st.rerun()
        else:
            st.error("❌ Wrong Username or Password")

# Function responsible for logging out the user
def logout():
    st.session_state.logged_in = False
    st.success("🚪 Logged Out")

# Function used to remove all stored security logs
def clear_logs():
    open(LOG_FILE, "w").close()

# Main dashboard function responsible for monitoring and visualization
def dashboard():

    # ===== Sidebar =====
    st.sidebar.title("⚙️ Settings")
    refresh_rate = st.sidebar.slider("Refresh (seconds)", 1, 10, 2)

    st.sidebar.button("🧹 Clear Logs", on_click=clear_logs)
    st.sidebar.button("🚪 Logout", on_click=logout)

    # ===== CSS =====
    st.markdown("""
    <style>
    .big-title {
        text-align: center;
        font-size: 42px;
        font-weight: bold;
        color: #00f2ff;
        margin-bottom: 20px;
    }

    .alert {
        background: linear-gradient(90deg, red, orange);
        padding:15px;
        border-radius:10px;
        text-align:center;
        color:white;
        font-weight:bold;
        animation: blink 1s infinite;
    }

    .live {
        color: #00ff9f;
        font-weight: bold;
    }
    </style>
    """, unsafe_allow_html=True)

    # ===== Title =====
    st.markdown('<div class="big-title">🛡️ IoT Security Monitoring Dashboard</div>', unsafe_allow_html=True)

    st.markdown("<div class='live'>● LIVE Monitoring Active</div>", unsafe_allow_html=True)

    # ===== Read Logs =====
    data_counts = {"VALID": 0, "REPLAY": 0, "SPOOFING": 0, "TAMPERING": 0, "DOS": 0}
    timestamps, types = [], []

    try:
        with open(LOG_FILE, "r") as file:
            logs = file.readlines()

            for line in logs:
                if "| VALID |" in line:
                    data_counts["VALID"] += 1
                elif "| REPLAY |" in line:
                    data_counts["REPLAY"] += 1
                    timestamps.append(line.split("]")[0].replace("[", ""))
                    types.append("REPLAY")
                elif "| SPOOFING |" in line:
                    data_counts["SPOOFING"] += 1
                    timestamps.append(line.split("]")[0].replace("[", ""))
                    types.append("SPOOFING")
                elif "| TAMPERING |" in line:
                    data_counts["TAMPERING"] += 1
                    timestamps.append(line.split("]")[0].replace("[", ""))
                    types.append("TAMPERING")
                elif "| DOS |" in line:
                    data_counts["DOS"] += 1
                    timestamps.append(line.split("]")[0].replace("[", ""))
                    types.append("DOS")
    except:
        st.error("❌ Log file not found")

    # Calculate total number of detected attacks
    total_attacks = data_counts["REPLAY"] + data_counts["SPOOFING"] + data_counts["TAMPERING"] + data_counts["DOS"]

    if data_counts["DOS"] > 20:                                   # Determine system threat level based on attack activity
        threat = "🔴 CRITICAL"
        desc = "System under active DoS attack"
    elif total_attacks > 2:
        threat = "🟠 HIGH"
        desc = "Multiple attacks detected"
    elif total_attacks > 0:
        threat = "🟡 MEDIUM"
        desc = "Suspicious activity detected"
    else:
        threat = "🟢 LOW"
        desc = "System operating normally"

    st.markdown(f"<h2 style='text-align:center;color:red;'>Threat Level: {threat}</h2>", unsafe_allow_html=True)
    st.markdown(f"<p style='text-align:center;color:white;'>{desc}</p>", unsafe_allow_html=True)

    # Display attack alert banner if attacks are detected
    if total_attacks > 0:
        st.markdown('<div class="alert">🚨 NEW ATTACK DETECTED 🚨</div>', unsafe_allow_html=True)

    # Create dashboard metrics for attacks and valid messages
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("✅ VALID", data_counts["VALID"])
    col2.metric("🔁 REPLAY", data_counts["REPLAY"])
    col3.metric("🎭 SPOOFING", data_counts["SPOOFING"])
    col4.metric("🛠️ TAMPERING", data_counts["TAMPERING"])
    col5.metric("💥 DOS", data_counts["DOS"])

    st.divider()

    # ===== Most Frequent Attack + % =====                             # Calculate total messages and most frequent attack
    total = sum(data_counts.values())
    top_attack = max(data_counts, key=data_counts.get)
    percentage = (data_counts[top_attack] / total * 100) if total > 0 else 0

    st.markdown(f"""
    <h3 style='text-align:center;color:orange;'>
    🔥 Most Frequent Attack: {top_attack} ({percentage:.1f}%)
    </h3>
    """, unsafe_allow_html=True)

    # ===== Charts =====
    labels = list(data_counts.keys())                              # Prepare chart labels and values
    values = list(data_counts.values())

    st.subheader("📊 Live Attack Distribution")
    fig = px.bar(x=labels, y=values, color=labels, text=values)
    fig.update_layout(paper_bgcolor="#0e1117", plot_bgcolor="#0e1117", font=dict(color="white"))
    st.plotly_chart(fig, use_container_width=True)

    st.subheader("🥧 Attack Ratio")
    fig2 = px.pie(names=labels, values=values, hole=0.6)
    fig2.update_traces(textinfo='percent+label')
    fig2.update_layout(paper_bgcolor="#0e1117", font=dict(color="white"))
    st.plotly_chart(fig2, use_container_width=True)

    # ===== Timeline =====
    st.subheader("📈 Attack Timeline")
    if timestamps:
        df = pd.DataFrame({"time": timestamps, "attack": types})
        fig3 = px.histogram(df, x="time", color="attack")
        fig3.update_layout(paper_bgcolor="#0e1117", font=dict(color="white"))
        st.plotly_chart(fig3, use_container_width=True)

    # ===== Logs (Colored) =====
    st.subheader("📜 Latest Logs")                 # Display latest security logs

    try:
        with open(LOG_FILE, "r") as file:
            last_lines = file.readlines()[-10:]

            for line in reversed(last_lines):
                if "DOS" in line:
                    st.markdown(f"<span style='color:red'>{line}</span>", unsafe_allow_html=True)
                elif "TAMPERING" in line:
                    st.markdown(f"<span style='color:orange'>{line}</span>", unsafe_allow_html=True)
                elif "SPOOFING" in line:
                    st.markdown(f"<span style='color:purple'>{line}</span>", unsafe_allow_html=True)
                elif "REPLAY" in line:
                    st.markdown(f"<span style='color:blue'>{line}</span>", unsafe_allow_html=True)
                else:
                    st.markdown(f"<span style='color:lightgreen'>{line}</span>", unsafe_allow_html=True)

    except:
        pass

    # ===== Auto Refresh =====         # Automatically refresh dashboard data
    time.sleep(refresh_rate)
    st.rerun()

# ===== MAIN =====
if not st.session_state.logged_in:
    login()
else:
    dashboard()

