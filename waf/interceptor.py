from flask import request, g
from urllib.parse import unquote

def intercept_request():
    g.client_ip = request.remote_addr
    g.endpoint = request.path
    g.method = request.method

    payload_parts = []

    # GET parameters
    for value in request.args.values():
        if value is not None:
            payload_parts.append(str(value))

    # POST form data
    for value in request.form.values():
        if value is not None:
            payload_parts.append(str(value))

    # JSON body
    if request.is_json:
        json_data = request.get_json(silent=True)
        if isinstance(json_data, dict):
            for value in json_data.values():
                if value is not None:
                    payload_parts.append(str(value))

    # Join safely
    # payload = " ".join(payload_parts)

    # # URL decode
    # payload = unquote(payload)

    # # Always ensure payload is a string
    # g.payload = payload.strip() if payload else ""

    payload = " ".join(payload_parts)

# ALSO CAPTURE RAW QUERY STRING
    if request.query_string:
        payload += " " + request.query_string.decode("utf-8", errors="ignore")

# ALSO CAPTURE RAW BODY (important for edge cases)
    try:
        raw_data = request.get_data(as_text=True)
        if raw_data:
            payload += " " + raw_data
    except:
        pass

# URL decode
    payload = unquote(payload)

    g.payload = payload.strip() if payload else ""

    print("DEBUG PAYLOAD:", g.payload)

        # ===============================
    # PAYMENT SECURITY EXTENSION
    # ===============================

    # Identify payment endpoints
    payment_paths = [
    "/payment",
    "/create_order",
    "/process_payment",
    "/verify_payment"
]

    g.is_payment_request = any(path in request.path for path in payment_paths)


    # Initialize payment flags
    g.payment_sqli_detected = False
    g.amount_tampering_detected = False
    g.header_tampering_detected = False

    if g.is_payment_request:
        print("PAYMENT REQUEST DETECTED:", request.path)


        # -----------------------------
        # 1️⃣ Extra SQLi Keyword Check (Payment-Specific)
        # -----------------------------
        payment_patterns = [
            "union select",
            "or 1=1",
            "' or '1'='1",
            "sleep(",
            "benchmark(",
            "drop table",
            "insert into",
            "update ",
            "delete from",
            "--",
            ";",
            "@@version",
            "information_schema"
        ]

        lower_payload = g.payload.lower()

        for pattern in payment_patterns:
            if pattern in lower_payload:
                g.payment_sqli_detected = True
                break

        # -----------------------------
        # 2️⃣ Header Tampering Detection
        # -----------------------------
        suspicious_headers = [
            "X-Original-URL",
            "X-Rewrite-URL"
        ]

        for header in suspicious_headers:
            if header in request.headers:
                g.header_tampering_detected = True
                break

        # -----------------------------
        # 3️⃣ Amount Tampering Detection (Only for CARD & UPI)
        # -----------------------------
        if request.method == "POST":
            client_amount = request.form.get("amount")
        
            if client_amount:
                try:
                    amount_value = float(client_amount)

                    # Block negative or zero payments
                    if amount_value <= 0:
                        g.amount_tampering_detected = True

                    # Block unrealistic small payments (like 1 for big cart)
                    if amount_value < 10:
                        g.amount_tampering_detected = True

                except ValueError:
                    # Non-numeric amount → suspicious
                    g.amount_tampering_detected = True

