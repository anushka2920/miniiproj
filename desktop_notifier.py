from plyer import notification

def show_real_alert(title, message):
    notification.notify(
        title=title,
        message=message,
        app_name="Security Alert System",
        timeout=5
    )

# TEST
if __name__ == "__main__":
    show_real_alert(
        "REAL SYSTEM ALERT",
        "Suspicious activity detected. This alert is verified."
    )
