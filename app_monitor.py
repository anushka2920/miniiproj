import psutil
import time
import requests

FLASK_URL = "http://127.0.0.1:5000/system_alert"
seen_apps = set()

while True:
    for proc in psutil.process_iter(['name']):
        app = proc.info['name']

        if app and app not in seen_apps:
            seen_apps.add(app)

            print(f"Detected: {app}")

            # Send alert to Flask
            payload = {
                "message": f"{app} opened",
                "priority": "medium",
                "reason": "New application execution detected"
            }

            try:
                requests.post(FLASK_URL, json=payload)
            except:
                pass

    time.sleep(3)
