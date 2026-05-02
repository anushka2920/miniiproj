from plyer import notification

def show_real_alert(title, message):
    notification.notify(
        title=title,        # Pass user-defined title to notification
        message=message,    # Displays actual alert content
        app_name="Security Alert System",
        timeout=5       # Controls how long notification stays
    )

# TEST
if __name__ == "__main__":
    show_real_alert(
        "REAL SYSTEM ALERT",        # Argument for title
        "Suspicious activity detected. This alert is verified." # Argument for message
    )
