from fastapi.testclient import TestClient
from main import app

client = TestClient(app);

def test_home():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["message"] == "threat inteligence platform is running"

def test_invalid_ip():
    response = client.get("/analyze/hello") 
    assert response.status_code == 400
    assert response.json()["detail"] == "invalid IP address"

