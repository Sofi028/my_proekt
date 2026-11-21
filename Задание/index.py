import hashlib
import secrets

# Наша "база данных" — обычный словарь (хэш-таблица)
db = {}

def register(username: str, password: str) -> bool:
    if username in db:
        return False  # Пользователь с таким именем уже есть

    # 1. Генерируем уникальную случайную соль для этого пользователя (16 байт)
    salt = secrets.token_hex(16)
    
    # 2. Хэшируем пароль вместе с солью. 
    # pbkdf2_hmac с 100 000 итераций — это стандарт, который замедляет взлом перебором
    pwd_hash = hashlib.pbkdf2_hmac(
        'sha256', 
        password.encode('utf-8'), 
        salt.encode('utf-8'), 
        100_000
    ).hex()
    
    # 3. Сохраняем имя, соль и хэш в нашу "БД"
    db[username] = {
        "salt": salt,
        "hash": pwd_hash
    }
    return True

# Пример использования:
register("sofa", "chessQueen2026!")
register("ivan", "chessQueen2026!") # Тот же пароль, но хэш будет другим из-за разной соли

console.log(db)
