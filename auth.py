import hashlib                      # тут живут хэш-функции
import secrets                      # генератор случайных чисел (надёжный)
from database import Database


class Auth:
    def __init__(self, db: Database):
        self.db = db                # запоминаем базу, с которой работаем

    def register(self, username, password, email=None):
        # РЕГИСТРАЦИЯ: пароль не храним, храним только его хэш
        salt = secrets.token_hex(16)        # случайная соль, у каждого своя
        pwd_hash = hashlib.pbkdf2_hmac(
            'sha256',                       # алгоритм хэширования
            password.encode('utf-8'),       # пароль в байты (иначе функция не примет)
            salt.encode('utf-8'),           # соль тоже в байты
            100_000                         # 100 тыс. повторов — чтобы взлом был медленным
        ).hex()                             # результат в виде строки
        return self.db.create_user(username, email, salt, pwd_hash)   # отдаём в базу

    def authenticate(self, username, password):
        # ВХОД: проверяем пароль
        user = self.db.get_user_by_username(username)
        if not user:
            return False                    # такого человека нет

        # хэшируем введённый пароль ТОЙ ЖЕ солью, что лежит в базе
        pwd_hash = hashlib.pbkdf2_hmac(
            'sha256', password.encode('utf-8'), user['salt'].encode('utf-8'), 100_000
        ).hex()

        # сравниваем хэши (compare_digest — сравнение без подсказок по времени)
        if secrets.compare_digest(pwd_hash, user['hash']):
            self.db.update_last_login(user['id'])   # записываем время входа
            return True                             # пароль верный
        return False                                # пароль неверный

    def delete_user(self, username):
        return self.db.delete_user(username)