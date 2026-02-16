import unittest
from unittest.mock import MagicMock, patch
import main
import asyncio
from datetime import datetime

# Mock the HTTPX Client to prevent actual network calls during test
# We want to check the payload that WOULD be sent.

class TestHackathonScoring(unittest.TestCase):
    
    def test_extracted_entities_email(self):
        text = "Contact me at scammer@fake.com for prize."
        entities = main.extract_entities(text)
        self.assertIn("scammer@fake.com", entities['emailAddresses'])

    @patch('httpx.AsyncClient.post')
    def test_callback_payload_structure(self, mock_post):
        # Setup Mock Response
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_post.return_value = mock_response

        # Data
        session_id = "test_sess_100"
        
        # Simulate History (Timestamps as Ints for this test, assuming Logic handles it)
        # Main.py logic I wrote: diff = last - first.
        t1 = 1700000000 # Start
        t2 = 1700000100 # End (+100 seconds)
        
        history = [
            main.Message(sender="scammer", text="Hello", timestamp=t1),
            main.Message(sender="agent", text="Hi", timestamp=t1+10),
            main.Message(sender="scammer", text="Give me otp", timestamp=t1+20)
        ]
        current_msg = main.Message(sender="agent", text="No", timestamp=t2) # 100s later
        
        analysis_result = {
            "scam_detected": True,
            "entities": {
                "emailAddresses": ["bad@actor.com"],
                "file": []
            } # Minimal entity to trigger "critical info" check
        }
        
        # Run the async function synchronously
        asyncio.run(main.check_and_send_callback(session_id, history, current_msg, analysis_result))
        
        # ASSERTIONS
        self.assertTrue(mock_post.called)
        args, kwargs = mock_post.call_args
        payload = kwargs['json']
        
        print("\n--- Payload Generated ---")
        print(payload)
        
        # 1. Check Root Fields (Scam Detection)
        self.assertTrue(payload['scamDetected'])
        self.assertEqual(payload['sessionId'], session_id)
        
        # 2. Check Engagement Metrics (20 points structure)
        self.assertIn('engagementMetrics', payload)
        metrics = payload['engagementMetrics']
        self.assertEqual(metrics['totalMessagesExchanged'], 4) # 3 history + 1 current = 4 (actually logic is len(history)+1 = 4. Wait. Current msg is Agent msg?)
        # My logic: len(history) + 1. History is 3. +1 = 4. Correct.
        
        # 3. Check Duration (Points for > 60s)
        duration = metrics['engagementDurationSeconds']
        self.assertEqual(duration, 100) # 1700000100 - 1700000000 = 100
        
        # 4. Check Intelligence Extraction
        self.assertIn('extractedIntelligence', payload)
        self.assertIn('bad@actor.com', payload['extractedIntelligence']['emailAddresses'])
        
        print("✅ Payload Structure Verified for 100/100 Criteria")

if __name__ == '__main__':
    unittest.main()
