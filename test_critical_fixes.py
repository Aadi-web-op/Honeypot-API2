import unittest
from unittest.mock import MagicMock, patch
import main
import asyncio
from pydantic import ValidationError

class TestCriticalFixes(unittest.TestCase):
    
    def test_timestamp_string_support(self):
        """Test that Message model accepts ISO string timestamp."""
        try:
            msg = main.Message(
                sender="scammer", 
                text="test", 
                timestamp="2025-02-16T12:00:00Z"
            )
            print("✅ Message model accepted string timestamp.")
        except ValidationError as e:
            self.fail(f"Message model raised ValidationError on string timestamp: {e}")

    @patch('httpx.AsyncClient.post')
    def test_callback_logic_spam_prevention(self, mock_post):
        """Test that callback is NOT sent for short conversation without critical info."""
        
        # Scenario 1: 5 messages, No critical info -> SHOULD NOT SEND
        session_id = "test_spam_prev"
        history = [main.Message(sender="s", text="x", timestamp=1)] * 4 # 4 history + 1 current = 5 total
        current_msg = main.Message(sender="a", text="y", timestamp=2)
        
        analysis_result = {
            "scam_detected": True,
            "entities": {} # Empty entities
        }
        
        asyncio.run(main.check_and_send_callback(session_id, history, current_msg, analysis_result))
        
        if mock_post.called:
            print("❌ Logic Failed: Callback sent for 5 messages without info.")
        else:
            print("✅ Logic Correct: No callback for 5 messages (Empty info).")
            
        self.assertFalse(mock_post.called)
        
        # Scenario 2: 8 messages -> SHOULD SEND
        history_long = [main.Message(sender="s", text="x", timestamp=1)] * 7 # 7 history + 1 current = 8 total
        mock_post.reset_mock()
        mock_post.return_value = MagicMock(status_code=200)
        
        asyncio.run(main.check_and_send_callback(session_id, history_long, current_msg, analysis_result))
        
        if mock_post.called:
            print("✅ Logic Correct: Callback sent for 8 messages.")
        else:
            print("❌ Logic Failed: No callback for 8 messages.")
            
        self.assertTrue(mock_post.called)

if __name__ == '__main__':
    unittest.main()
