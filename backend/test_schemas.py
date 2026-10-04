import pytest
from pydantic import ValidationError
from schemas import LogCreate

def test_log_create_max_lengths():
    valid_data = {
        "source_ip": "1.2.3.4",
        "event_type": "login_attempt",
        "severity": "medium",
        "raw_message": "test",
    }
    
    # Valid
    LogCreate(**valid_data)
    
    # Exceeding raw_message length
    with pytest.raises(ValidationError):
        invalid_data = valid_data.copy()
        invalid_data["raw_message"] = "a" * 4001
        LogCreate(**invalid_data)

    # Exceeding source_ip length
    with pytest.raises(ValidationError):
        invalid_data = valid_data.copy()
        invalid_data["source_ip"] = "1" * 129
        LogCreate(**invalid_data)
