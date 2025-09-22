import pytest
from password_checker import check_password_strength, verify_password, hash_password

# Fuzz payloads for testing
FUZZ_PAYLOADS = [
    "",  # empty input
    "A" * 5000,  # very long string
    "' OR 1=1 --",  # SQL injection style
    "<script>alert(1)</script>",  # XSS style input
    "😊😂🔥💯",  # unicode emojis
    "123456",  # weak common password
    "password",  # dictionary word
    "           ",  # spaces only
    "\x00\x01\x02test",  # null bytes + weird chars
    "Admin@123",  # strong password (control case)
]

@pytest.mark.parametrize("password", FUZZ_PAYLOADS)
def test_password_strength(password):
    """Test that password checker handles all fuzz payloads without crashing"""
    result = check_password_strength(password)
    assert "score" in result
    assert "entropy" in result
    assert "suggestions" in result

def test_verify_password_with_random():
    """Test hashing + verification with random strings"""
    pw = "Test@12345"
    hashed = hash_password(pw)
    assert verify_password(hashed, pw)  # correct password
    assert not verify_password(hashed, pw + "wrong")  # wrong password
