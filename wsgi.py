from final_codio import app, db


with app.app_context():
    db.create_all()
