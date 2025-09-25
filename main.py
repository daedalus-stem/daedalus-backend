# main.py
import os
import shutil
from datetime import datetime, timedelta
from typing import Optional
import secrets

from fastapi import FastAPI, File, Form, Depends, UploadFile, HTTPException, Header
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, Column, Integer, String, Text, Float, DateTime
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from werkzeug.utils import secure_filename
import uvicorn
import jwt  # PyJWT

# ---------------- CONFIG ----------------
DATABASE_URL = "sqlite:///./daedalus.db"
JWT_SECRET = os.getenv("JWT_SECRET", "supersecretkey")
JWT_ALGORITHM = "HS256"
JWT_EXP_DELTA_MINUTES = 60

# ---------------- ADMIN TOKENS ----------------
# Both tokens are required together for admin access
ADMIN_TOKENS = [
    "superadminfixedtoken123",
    "backupadmintoken456"
]

# ---------------- DATABASE ----------------
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
Base = declarative_base()

class Message(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    email = Column(String, nullable=False)
    content = Column(Text, nullable=False)

class BlogPost(Base):
    __tablename__ = "blog_posts"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255))
    content = Column(Text)
    image_url = Column(String(255))
    timestamp = Column(DateTime, default=datetime.utcnow)

class ReactionScore(Base):
    __tablename__ = "reaction_scores"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    score = Column(Float, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

Base.metadata.create_all(bind=engine)

# ---------------- APP ----------------
app = FastAPI()

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)
app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # TODO: restrict in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------- DEPENDENCIES ----------------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ---------------- AUTH ----------------
def create_jwt():
    exp = datetime.utcnow() + timedelta(minutes=JWT_EXP_DELTA_MINUTES)
    payload = {"exp": exp}
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token

def verify_jwt(authorization: Optional[str] = Header(default=None)):
    """
    Require both admin tokens together for admin access.
    Public JWT works normally.
    """
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")

    scheme, _, param = authorization.partition(" ")
    if scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid auth scheme")

    # Split tokens by comma and strip whitespace
    provided_tokens = [t.strip() for t in param.split(",")]

    # If both admin tokens are present, allow access
    if all(token in provided_tokens for token in ADMIN_TOKENS):
        return True

    # Otherwise, try normal JWT
    try:
        jwt.decode(param, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")
    raise HTTPException(status_code=401, detail="Both admin tokens required")

@app.post("/admin/login")
def admin_login():
    """
    Returns both fixed admin tokens for use in the Authorization header.
    """
    return {"access_tokens": ADMIN_TOKENS}

# ---------------- PUBLIC ROUTES ----------------
@app.post("/messages")
def submit_message(
    name: str = Form(...),
    email: str = Form(...),
    message: str = Form(...),
    db: Session = Depends(get_db)
):
    msg = Message(name=name, email=email, content=message)
    db.add(msg)
    db.commit()
    db.refresh(msg)
    return {"success": True, "id": msg.id}

@app.get("/blogs")
def get_blogs(db: Session = Depends(get_db)):
    posts = db.query(BlogPost).order_by(BlogPost.timestamp.desc()).all()
    return [
        {"id": p.id, "title": p.title, "content": p.content, "image_url": p.image_url, "timestamp": p.timestamp.isoformat()}
        for p in posts
    ]

@app.post("/leaderboard")
def submit_score(name: str = Form(...), score: float = Form(...), db: Session = Depends(get_db)):
    new_score = ReactionScore(name=name, score=score)
    db.add(new_score)
    db.commit()
    db.refresh(new_score)
    return {"success": True, "id": new_score.id}

@app.get("/leaderboard")
def get_leaderboard(limit: int = 100, db: Session = Depends(get_db)):
    scores = db.query(ReactionScore).order_by(ReactionScore.score.asc()).limit(limit).all()
    return [{"id": s.id, "name": s.name, "score": s.score, "created_at": s.created_at.isoformat()} for s in scores]

# ---------------- ADMIN ROUTES ----------------
@app.get("/admin/messages")
def read_messages(db: Session = Depends(get_db), auth: bool = Depends(verify_jwt)):
    messages = db.query(Message).order_by(Message.id.desc()).all()
    return [{"id": m.id, "name": m.name, "email": m.email, "content": m.content} for m in messages]

@app.delete("/admin/messages/{message_id}")
def delete_message(message_id: int, db: Session = Depends(get_db), auth: bool = Depends(verify_jwt)):
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    db.delete(msg)
    db.commit()
    return {"success": True, "message": "Message deleted"}

@app.post("/admin/blogs")
def post_blog(
    title: str = Form(...),
    content: str = Form(...),
    image: Optional[UploadFile] = File(None),
    db: Session = Depends(get_db),
    auth: bool = Depends(verify_jwt)
):
    image_url = None
    if image:
        filename = secure_filename(image.filename)
        image_path = os.path.join(UPLOAD_DIR, filename)
        with open(image_path, "wb") as buffer:
            shutil.copyfileobj(image.file, buffer)
        image_url = f"/uploads/{filename}"

    post = BlogPost(title=title, content=content, image_url=image_url)
    db.add(post)
    db.commit()
    db.refresh(post)
    return {"success": True, "post_id": post.id}

# Other admin routes (update_blog, delete_blog, update_score, delete_score, clear_leaderboard)
# would use `auth: bool = Depends(verify_jwt)` similarly

# ---------------- MAIN ----------------
if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8001, reload=True)
