import time

# In-memory IP tracking (sufficient for demo / FYP)
ip_tracker = {}

MAX_ATTEMPTS = 5        # attempts allowed
BLOCK_DURATION = 300   # seconds (5 minutes)

def is_ip_blocked(ip):
    now = time.time()

    if ip in ip_tracker:
        attempts, block_until = ip_tracker[ip]

        if block_until and now < block_until:
            return True

        if block_until and now >= block_until:
            # unblock IP after duration
            ip_tracker[ip] = (0, None)

    return False


def record_failed_attempt(ip):
    now = time.time()

    attempts, block_until = ip_tracker.get(ip, (0, None))
    attempts += 1

    if attempts >= MAX_ATTEMPTS:
        block_until = now + BLOCK_DURATION

    ip_tracker[ip] = (attempts, block_until)
