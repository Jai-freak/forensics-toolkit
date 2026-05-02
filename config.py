import os

class Config:
    SECRET_KEY = 'forensics_secret_key_2024_change_in_production'
    UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max upload
    DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database.db')
    ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'bmp', 'txt', 'log', 'csv'}
