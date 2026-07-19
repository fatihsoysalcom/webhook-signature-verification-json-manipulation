import hmac
import hashlib
import json
import time
import re

# --- Configuration ---
WEBHOOK_SECRET = "super_secret_key_123"
SIGNATURE_TOLERANCE_SECONDS = 300 # 5 minutes

# --- Helper Functions ---

def generate_webhook_signature(payload_dict: dict, secret: str) -> tuple[int, str]:
    """
    Generates a webhook signature for a given JSON payload.
    The payload is first serialized to a canonical JSON string.
    The signature includes a timestamp to prevent replay attacks.
    """
    timestamp = int(time.time())
    # Canonical JSON serialization: sorted keys, no whitespace, specific separators.
    # This is crucial for consistent signature generation across different systems
    # and prevents issues if a proxy or server re-serializes the JSON differently.
    canonical_payload_string = json.dumps(payload_dict, separators=(',', ':'), sort_keys=True)
    
    # The message signed is a concatenation of timestamp and the canonical payload string.
    # This ensures both freshness and integrity of the payload.
    message = f"{timestamp}.{canonical_payload_string}".encode('utf-8')
    
    signature = hmac.new(secret.encode('utf-8'), message, hashlib.sha256).hexdigest()
    return timestamp, signature


def verify_webhook_signature(
    raw_received_body_string: str,
    received_signature_header: str,
    secret: str,
    tolerance_seconds: int = SIGNATURE_TOLERANCE_SECONDS
) -> bool:
    """
    Verifies a webhook signature against a raw received body string.
    This function simulates verification happening *before* any proxy or framework
    might parse and potentially alter the JSON body, which could invalidate the signature.
    """
    # 1. Parse the signature header (e.g., "t=1678886400,v1=abcdef123...")
    signature_parts = dict(re.findall(r'(t|v1)=([^,]+)', received_signature_header))
    
    timestamp_str = signature_parts.get('t')
    signature_str = signature_parts.get('v1')

    if not timestamp_str or not signature_str:
        print("  [VERIFICATION FAILED] Missing timestamp or signature in header.")
        return False

    try:
        timestamp = int(timestamp_str)
    except ValueError:
        print("  [VERIFICATION FAILED] Invalid timestamp format.")
        return False

    # 2. Check for replay attacks (timestamp freshness)
    current_time = int(time.time())
    if abs(current_time - timestamp) > tolerance_seconds:
        print(f"  [VERIFICATION FAILED] Timestamp out of tolerance. Current: {current_time}, Received: {timestamp}")
        return False

    # 3. Re-generate the expected signature using the received raw body and timestamp.
    # This step is critical: the raw_received_body_string is used directly, mimicking
    # verification before any JSON parsing/re-serialization by a proxy or application framework.
    message = f"{timestamp}.{raw_received_body_string}".encode('utf-8')
    expected_signature = hmac.new(secret.encode('utf-8'), message, hashlib.sha256).hexdigest()

    # 4. Compare the expected signature with the received signature in a constant-time manner
    if hmac.compare_digest(expected_signature, signature_str):
        print("  [VERIFICATION SUCCESS] Signature is valid.")
        return True
    else:
        print(f"  [VERIFICATION FAILED] Signature mismatch. Expected: {expected_signature}, Received: {signature_str}")
        return False


# --- Main Demonstration ---
if __name__ == "__main__":
    print("--- Webhook Signature Verification Demonstration ---")
    print(f"Using secret: '{WEBHOOK_SECRET}'\n")

    # 1. Simulate a legitimate webhook event sender
    original_event_data = {
        "id": "evt_12345",
        "type": "order.created",
        "data": {
            "amount": 1000,
            "currency": "USD",
            "status": "pending",
            "customer_email": "test@example.com"
        }
    }
    
    # The sender serializes the payload to a canonical JSON string before signing.
    # This is the exact string that would be sent in the HTTP request body.
    original_payload_json_string = json.dumps(original_event_data, separators=(',', ':'), sort_keys=True)
    
    # Sender generates the signature
    timestamp, signature = generate_webhook_signature(original_event_data, WEBHOOK_SECRET)
    webhook_signature_header = f"t={timestamp},v1={signature}"

    print("--- Scenario 1: Legitimate Webhook (Unmodified Payload) ---")
    print(f"  Sender's Payload (raw JSON): {original_payload_json_string}")
    print(f"  Sender's Signature Header: {webhook_signature_header}")
    
    print("  Receiver attempts to verify...")
    is_valid = verify_webhook_signature(original_payload_json_string, webhook_signature_header, WEBHOOK_SECRET)
    print(f"  Verification Result: {'PASSED' if is_valid else 'FAILED'}\n")

    # 2. Simulate a malicious actor or a proxy tampering with the payload
    tampered_event_data = original_event_data.copy()
    tampered_event_data['data']['status'] = 'completed' # Malicious change
    tampered_event_data['data']['amount'] = 1 # Malicious change
    
    # The tampered payload (as it would be received by the server)
    tampered_payload_json_string = json.dumps(tampered_event_data, separators=(',', ':'), sort_keys=True)

    print("--- Scenario 2: Tampered Webhook (Modified Payload, Original Signature) ---")
    print(f"  Attacker's Payload (raw JSON): {tampered_payload_json_string}")
    print(f"  Attacker uses Original Signature Header: {webhook_signature_header}")

    print("  Receiver attempts to verify...")
    is_valid = verify_webhook_signature(tampered_payload_json_string, webhook_signature_header, WEBHOOK_SECRET)
    print(f"  Verification Result: {'PASSED' if is_valid else 'FAILED'}\n")

    # 3. Demonstrate a legitimate webhook with a slightly different (but valid) payload
    # This shows that even minor changes would require a new signature
    another_event_data = original_event_data.copy()
    another_event_data['type'] = 'order.updated'
    another_event_data['data']['status'] = 'shipped'
    another_payload_json_string = json.dumps(another_event_data, separators=(',', ':'), sort_keys=True)

    new_timestamp, new_signature = generate_webhook_signature(another_event_data, WEBHOOK_SECRET)
    new_webhook_signature_header = f"t={new_timestamp},v1={new_signature}"

    print("--- Scenario 3: Legitimate Webhook (Different Payload, New Signature) ---")
    print(f"  Sender's New Payload (raw JSON): {another_payload_json_string}")
    print(f"  Sender's New Signature Header: {new_webhook_signature_header}")

    print("  Receiver attempts to verify...")
    is_valid = verify_webhook_signature(another_payload_json_string, new_webhook_signature_header, WEBHOOK_SECRET)
    print(f"  Verification Result: {'PASSED' if is_valid else 'FAILED'}\n")

    # 4. Simulate a replay attack (using an old timestamp with a valid payload)
    # An attacker might capture a valid webhook and try to resend it later.
    # The timestamp check prevents this.
    
    # First, generate a valid signature for the original payload
    _, valid_signature_for_replay = generate_webhook_signature(original_event_data, WEBHOOK_SECRET)
    
    # Now, craft a header with an old timestamp and this valid signature.
    # This simulates an attacker trying to re-use a valid payload with an expired signature.
    old_timestamp = int(time.time()) - (SIGNATURE_TOLERANCE_SECONDS + 60) # 60 seconds past tolerance
    replay_webhook_signature_header = f"t={old_timestamp},v1={valid_signature_for_replay}"

    print("--- Scenario 4: Replay Attack (Old Timestamp) ---")
    print(f"  Attacker's Payload (raw JSON): {original_payload_json_string}")
    print(f"  Attacker's Signature Header (with old timestamp): {replay_webhook_signature_header}")

    print("  Receiver attempts to verify...")
    is_valid = verify_webhook_signature(original_payload_json_string, replay_webhook_signature_header, WEBHOOK_SECRET)
    print(f"  Verification Result: {'PASSED' if is_valid else 'FAILED'}\n")
