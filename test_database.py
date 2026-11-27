from sqlmodel import Session, select
from database import engine
from models import User

def get_user_by_username(username:str):
    with Session(engine) as session:
        statement = select(User).where(User.username == username)
        user = session.exec(statement).first()
        return user

if __name__ == "__main__":
    user = User(username="testuser", email="test@example.com", hashed_password="example_hash")

    print("Before saving: ", user.id)

    with Session(engine) as session:
        print("Connected to database")
        session.add(user)
        session.commit()
        session.refresh(user)

        print("After saving: ", user.id)

    username = "testuser"

    existing_user = get_user_by_username(username)

    if existing_user:
        print("Username already taken")
    else:
        print("Username is already available")
