import hashlib
import secrets
import sqlite3
from datetime import datetime

# Подключаемся к базе данных (файл users.db создастся автоматически)
conn = sqlite3.connect('users.db')
cursor = conn.cursor()

# Создаём таблицу с расширенной структурой
cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,  -- Уникальный ID, увеличивается автоматически
        username TEXT UNIQUE NOT NULL,          -- Имя пользователя (уникальное, обязательное)
        email TEXT UNIQUE,                      -- Email (уникальный, опциональный)
        salt TEXT NOT NULL,                     -- Соль для хэширования пароля
        hash TEXT NOT NULL,                     -- Хэш пароля (PBKDF2 + SHA256)
        created_at TEXT NOT NULL,               -- Дата регистрации (ISO формат)
        last_login TEXT,                        -- Дата последнего входа
    )
''')
conn.commit()

def register(username: str, password: str, email: str = None) -> bool:
    """Регистрация нового пользователя"""
    # Проверяем, нет ли уже такого пользователя
    cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
    if cursor.fetchone():
        return False  # Пользователь уже существует
    
    # Генерируем криптографически стойкую соль (16 байт = 128 бит энтропии)
    salt = secrets.token_hex(16)
    
    # Хэшируем пароль с солью используя PBKDF2 (100 000 итераций для замедления перебора)
    pwd_hash = hashlib.pbkdf2_hmac(
        'sha256', 
        password.encode('utf-8'), 
        salt.encode('utf-8'), 
        100_000
    ).hex()
    
    # Получаем текущую дату и время в ISO формате (например, "2026-11-21T15:30:45")
    now = datetime.now().isoformat()
    
    # Вставляем запись в БД (параметризованный запрос защищает от SQL injection)
    cursor.execute(
        'INSERT INTO users (username, email, salt, hash, created_at) VALUES (?, ?, ?, ?, ?)',
        (username, email, salt, pwd_hash, now)
    )
    conn.commit()
    return True

def authenticate(username: str, password: str) -> bool:
    """Аутентификация пользователя"""
    # Ищем пользователя в БД
    cursor.execute(
        'SELECT id, salt, hash, failed_attempts FROM users WHERE username = ?', 
        (username,)
    )
    user = cursor.fetchone()
    
    if not user:
        return False  # Пользователь не найден
    
    user_id, salt, stored_hash, failed_attempts = user
    
    # Защита от brute-force: если было 5 неудачных попыток, блокируем вход
    if failed_attempts >= 5:
        print("Аккаунт заблокирован из-за множества неудачных попыток")
        return False
    
    # Хэшируем введённый пароль с той же солью
    pwd_hash = hashlib.pbkdf2_hmac(
        'sha256', 
        password.encode('utf-8'), 
        salt.encode('utf-8'), 
        100_000
    ).hex()

# Пример использования:
register("sofa", "chessQueen2026!", "sofa@example.com")
register("ivan", "chessQueen2026!")  # Тот же пароль, но хэш другой из-за разной соли

# Проверяем, что данные сохранились
cursor.execute('SELECT username, email, created_at, failed_attempts FROM users')
print("\nЗарегистрированные пользователи:")
for row in cursor.fetchall():
    print(f"  {row[0]} | Email: {row[1] or 'не указан'} | Создан: {row[2]} | Неудачных попыток: {row[3]}")

# Тестируем аутентификацию
print("\nПопытки входа:")
print(f"  sofa (верный пароль): {authenticate('sofa', 'chessQueen2026!')}")
print(f"  sofa (неверный пароль): {authenticate('sofa', 'wrongpassword')}")
print(f"  ivan (верный пароль): {authenticate('ivan', 'chessQueen2026!')}")

conn.close()
