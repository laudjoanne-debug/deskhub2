from werkzeug.security import generate_password_hash
from app import app, db, User

NEW_PASSWORD = "newpassword12345"

with app.app_context():
    admin = User.query.filter_by(role='Admin').first()
    if admin:
        admin.password_hash = generate_password_hash(NEW_PASSWORD)
        db.session.commit()
        print('Admin password updated safely')
    else:
        print('Admin account not found')