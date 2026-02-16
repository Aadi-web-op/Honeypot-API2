import requests
import time
import uuid
import sys

BASE_URL = "http://127.0.0.1:8000"
API_KEY = "honeypot_secure_2026"

def audit_api():
    print("🚀 Starting API Requirements Audit with Key=" + API_KEY)
    session_id = str(uuid.uuid4())
    history = []
    
    # 1. Test Valid Request & 200 OK
    print("\n--- 1. Testing Valid Request & 200 OK ---")
    payload = {
        "sessionId": session_id,
        "message": {
            "sender": "scammer",
            "text": "Hello, I am calling from SBI Bank. KYC required.",
            "timestamp": int(time.time())
        },
        "conversationHistory": [],
        "metadata": {"channel": "auditor"}
    }
    headers = {"x-api-key": API_KEY}
    
    start_time = time.time()
    try:
        resp = requests.post(f"{BASE_URL}/analyze", json=payload, headers=headers)
        duration = time.time() - start_time
        
        if resp.status_code == 200:
            print("  ✅ Status 200 OK")
        else:
            print(f"  ❌ Failed: Status {resp.status_code} | {resp.text}")
            return
            
        data = resp.json()
        
        # 2. Check Response Field ('reply')
        if "reply" in data and isinstance(data["reply"], str):
             print(f"  ✅ Response contains 'reply' field: '{data['reply'][:30]}...'")
        else:
             print(f"  ❌ Missing 'reply' field: {data.keys()}")
             
        # 3. Check Response Time (< 30s)
        print(f"  ⏱️ Response Time: {duration:.2f}s")
        if duration < 30:
            print("  ✅ Response under 30s")
        else:
            print("  ❌ Response too slow (>30s)")
            
    except Exception as e:
        print(f"  ❌ Request Failed: {e}")
        return

    # 4. Test 10 Sequential Requests & Logic
    print("\n--- 2. Testing 10 Sequential Requests (Logic Consistency) ---")
    
    # We already did 1 request. Let's do 9 more.
    history.append(payload["message"]) # Add scammer msg
    history.append({"sender": "agent", "text": data["reply"], "timestamp": int(time.time())}) # Add agent reply
    
    for i in range(2, 11):
        print(f"  🔄 Turn {i}...")
        scam_msg = {
            "sender": "scammer",
            "text": f"Turn {i}: Give me your OTP number please.",
            "timestamp": int(time.time())
        }
        
        payload = {
            "sessionId": session_id,
            "message": scam_msg,
            "conversationHistory": history,
            "metadata": {"channel": "auditor"}
        }
        
        start_t = time.time()
        resp = requests.post(f"{BASE_URL}/analyze", json=payload, headers=headers)
        dur = time.time() - start_t
        
        if resp.status_code != 200:
            print(f"    ❌ Turn {i} Failed: {resp.status_code}")
            break
            
        rep = resp.json().get("reply")
        print(f"    ✅ Turn {i} OK ({dur:.2f}s) -> Agent: {rep[:40]}...")
        
        # Update History
        history.append(scam_msg)
        history.append({"sender": "agent", "text": rep, "timestamp": int(time.time())})
        
        # Small sleep
        time.sleep(0.5)

    print("\n✅ Sequential Testing Complete.")
    print("👉 Check your server logs/console. You should see a 'Callback sent' log for this session.")

if __name__ == "__main__":
    audit_api()
