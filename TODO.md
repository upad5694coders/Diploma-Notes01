- [x] Convert app from SQLite/Flask-SQLAlchemy to MongoDB
- [x] Update requirements.txt: remove Flask-SQLAlchemy, add pymongo (and dnspython if needed)
- [x] Rewrite app.py: remove SQLAlchemy models, implement Mongo collections (users/notes/purchases)
- [x] Rewrite routes: replace .query calls with Mongo queries; handle ObjectId
- [x] Update Flask-Login user_loader to load user by ObjectId string
- [x] Update routes paths/templates that use <int:...> ids to use string ObjectId
- [ ] Update templates to ensure p.id/note.id links use ObjectId
- [x] Replace db.create_all() + owner bootstrap with Mongo-based initialization
- [x] Quick run: pip install -r requirements.txt and python app.py
- [ ] Smoke test key flows: register/login, owner add note, purchase/upload, owner approve/reject, download


