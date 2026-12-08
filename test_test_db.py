from database import engine

def test_tests_run_against_test_database():
    assert engine.url.database.endswith("_test")
