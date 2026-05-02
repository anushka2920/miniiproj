from flask import Flask, render_template, request, jsonify, render_template_string
import csv
import os
from datetime import datetime
import uuid
import psutil
import time
import threading
import hashlib
from plyer import notification
import subprocess

FORENSICS_FILE = "forensics.log"


# ===============================
# APP + SECRET
# ===============================
app = Flask(__name__)
SECRET_KEY = "MY_SUPER_SECRET_KEY_123"

# ===============================
# APP CLASSIFICATION
# ===============================
SAFE_APPS = [
    "chrome.exe",
    "msedge.exe",
    "explorer.exe",
    "code.exe",
    "python.exe",
    
]

SUSPICIOUS_APPS = [
    "keygen.exe",
    "crack.exe",
    "unknown.exe",
    "temp.exe",
    "cmd.exe"
    
    
]
HIGH_RISK_APPS = [
    "trojan.exe",
    "malware.exe",
    "ransomware.exe",
    "applicationframehost.exe",
    "calculatorapp.exe",
    "windowscamera.exe"
]


    


# ===============================
# GLOBAL STATE
# ===============================
active_monitors = {}
LOG_FILE = "logs.csv"
# ===============================
# FATIGUE ENGINE
# ===============================
fatigue_score = 0
alert_start_times = {}
last_alert_time = None
LOW_PRIORITY_DELAY = False

# ===============================
# INCIDENT TRACKING
# ===============================
DETECTED_RISKY_APPS = set()

INCIDENT_THRESHOLD = 3
INCIDENT_FILE = "incident_timeline.txt"
incident_memory = []
incident_declared = False

# ===============================
# CSV SETUP
# ===============================
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, mode="w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["Time", "Alert ID", "Message", "Priority", "Action"])

# ===============================
# SIGNATURE GENERATOR
# ===============================
def generate_signature(message, confidence):
    raw = f"{message}|{confidence}|{SECRET_KEY}"
    return hashlib.sha256(raw.encode()).hexdigest()

def forensic_log(app_name, event, confidence=None):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    line = f"[{timestamp}] {app_name} {event}"
    if confidence:
        line += f" | Confidence: {confidence}%"

    with open(FORENSICS_FILE, "a") as f:
        f.write(line + "\n")

# ===============================
# TIMELINE SYSTEM
# ===============================
def add_to_timeline(app_name, event):
    timestamp = datetime.now().strftime("%H:%M:%S")
    line = f"{timestamp} → {app_name} → {event}"

    # Save in file
    with open(INCIDENT_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")

    # Save in memory (for dashboard)
    incident_memory.append(line)


# ===============================
# HOME (OPTIONAL)
# ===============================
@app.route("/")
def index():
    return render_template("index.html")

#checks if backend is working,flask is alive and monitors thread and server responsiveness
@app.route("/health")
def health():
    return "Backend Security Engine Running"
@app.route("/dashboard")
def dashboard():
    return render_template(
        "index.html",
        timeline=incident_memory,
        fatigue_score=round(fatigue_score, 2)
    )


@app.route("/respond/<app_name>/<action>")
def respond(app_name, action):
    global fatigue_score

    if app_name in alert_start_times:
        response_time = time.time() - alert_start_times[app_name]
    else:
        response_time = 0

    # FATIGUE CALCULATION
    if action == "ignore":
        fatigue_score += 3
    elif action == "ack":
        if response_time < 3:
            fatigue_score += 2  # rapid dismiss
        else:
            fatigue_score -= 1  # good response

    if fatigue_score < 0:
        fatigue_score = 0

    return jsonify({"fatigue_score": fatigue_score})




# ===============================
#  MONITOR SINGLE APP (REPEATED ALERTS)
# ===============================
def monitor_app(app_name, confidence):
    while True:
        time.sleep(5)

        running = False
        for proc in psutil.process_iter(['name']):
            try:
                if proc.info['name'] and proc.info['name'].lower() == app_name:
                    running = True
                    break
            except:
                pass

        # APP CLOSED
        if not running:
            forensic_log(app_name, "CLOSED", confidence)
            add_to_timeline(app_name, "PROCESS CLOSED")
            print(f"[CLOSED] {app_name}")
            active_monitors.pop(app_name, None)
            break

        # STILL RUNNING
        forensic_log(app_name, "STILL RUNNING", confidence)

        signature = generate_signature(
            f"{app_name} execution detected",
            confidence
        )

        notification.notify(
            title="⚠️ REAL SYSTEM ALERT [SECURE_SYS_V1]",
            message=(
                f"App: {app_name}\n"
                f"Status: STILL RUNNING\n"
                f"Confidence: {confidence}%\n"
                f"Signature: {signature[:10]}...\n"
                f"Source: Security Engine"
            ),
            app_name="Security Alert System",
            timeout=5
        )

def kill_process(app_name):
    # Do NOT kill safe apps
    if app_name in SAFE_APPS:
        print(f"[SAFE] {app_name} not terminated")
        return

    for proc in psutil.process_iter(['name', 'pid']):
        try:
            if proc.info['name'] and proc.info['name'].lower() == app_name:
                proc.kill()
                forensic_log(app_name, "AUTO TERMINATED")
                print(f"[AUTO-KILLED] {app_name}")
        except:
            pass



def trigger_incident():
    global incident_declared
    global DETECTED_RISKY_APPS

    if incident_declared:
        return

    incident_declared = True

    notification.notify(
        title="🚨 SECURITY INCIDENT DETECTED",
        message="3+ DIFFERENT Risky Apps Detected!\nOpening Timeline...",
        app_name="Security Alert System",
        timeout=8
    )

    subprocess.Popen(["notepad.exe", INCIDENT_FILE])

    # reset after showing
    DETECTED_RISKY_APPS.clear()
    incident_memory.clear()
incident_declared = False



# ===============================
# live system monitor
# ===============================
# ===============================
# live system monitor
# ===============================
def monitor_running_apps():
    global incident_declared
    global LOW_PRIORITY_DELAY
    global fatigue_score

    while True:

        # ===============================
        # ADAPTIVE SUPPRESSION CHECK
        # ===============================
        if fatigue_score >= 10:
            LOW_PRIORITY_DELAY = True
        else:
            LOW_PRIORITY_DELAY = False

        for proc in psutil.process_iter(['name']):
            try:
                app_name = proc.info['name']
                if not app_name:
                    continue

                app_name = app_name.lower()

                # SAFE APPS
                if app_name in SAFE_APPS:
                    if app_name in active_monitors:
                        active_monitors.pop(app_name, None)
                    continue

                # ===============================
                # HIGH RISK APPS (NEVER SUPPRESS)
                # ===============================
                if app_name in HIGH_RISK_APPS:
                    confidence = 95

                    forensic_log(app_name, "HIGH RISK DETECTED", confidence)
                    add_to_timeline(app_name, "HIGH RISK DETECTED")

                    DETECTED_RISKY_APPS.add(app_name)

                    if len(DETECTED_RISKY_APPS) >= INCIDENT_THRESHOLD:
                        trigger_incident()

                    # TRACK RESPONSE START TIME
                    alert_start_times[app_name] = time.time()

                    notification.notify(
                        title="🚨 CRITICAL SECURITY ALERT",
                        message=(
                            f"App: {app_name}\n"
                            f"Risk Level: HIGH\n"
                            f"Confidence: {confidence}%\n"
                            f"ACTION: PROCESS TERMINATED\n"
                            f"Source: Security Engine"
                        ),
                        app_name="Security Alert System",
                        timeout=6
                    )

                    kill_process(app_name)
                    continue

                # ===============================
                # SUSPICIOUS APPS (CAN SUPPRESS)
                # ===============================
                if app_name in SUSPICIOUS_APPS:

                    # SUPPRESSION LOGIC
                    if LOW_PRIORITY_DELAY:
                        print("[SUPPRESSED] Suspicious alert suppressed due to high fatigue")
                        continue

                    confidence = 75

                    forensic_log(app_name, "SUSPICIOUS DETECTED", confidence)
                    add_to_timeline(app_name, "SUSPICIOUS STARTED")

                    DETECTED_RISKY_APPS.add(app_name)

                    if len(DETECTED_RISKY_APPS) >= INCIDENT_THRESHOLD:
                        trigger_incident()

                    # TRACK RESPONSE START TIME
                    alert_start_times[app_name] = time.time()

                else:
                    continue

                # Avoid duplicate monitors
                if app_name in active_monitors:
                    continue

                forensic_log(app_name, "STARTED", confidence)

                t = threading.Thread(
                    target=monitor_app,
                    args=(app_name, confidence),
                    daemon=True
                )
                active_monitors[app_name] = t
                t.start()

            except Exception as e:
                print("Error:", e)

        # ===============================
        # FATIGUE RECOVERY (VERY IMPORTANT)
        # ===============================
        if fatigue_score > 0:
            fatigue_score -= 0.05
            if fatigue_score < 0:
                fatigue_score = 0

        time.sleep(1)

# ===============================
# runs the server
# ===============================
# Clear old timeline on start
open(INCIDENT_FILE, "w").close()

if __name__ == "__main__":
    t = threading.Thread(target=monitor_running_apps, daemon=True)
    t.start()
    app.run(debug=True)
