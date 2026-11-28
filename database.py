import sqlite3                      # модуль для работы с базой-файлом
from datetime import datetime       # чтобы записывать дату и время


class Database:
    def __init__(self, db_path='users.db'):
        self.conn = sqlite3.connect(db_path)   # открываем файл базы (если нет — создастся)
        self.cursor = self.conn.cursor()       # "ручка", которой пишем в базу
        self._create_tables()                  # создаём таблицу при первом запуске

    def _create_tables(self):
        # Создаём таблицу users. "IF NOT EXISTS" = только если её ещё нет
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,  -- номер записи, ставится сам
                username TEXT UNIQUE NOT NULL,         -- имя, не может повторяться
                email TEXT UNIQUE,                     -- почта, можно не указывать
                salt TEXT NOT NULL,                    -- соль (случайная строка)
                hash TEXT NOT NULL,                    -- хэш пароля
                created_at TEXT NOT NULL,              -- когда зарегистрировался
                last_login TEXT                        -- когда последний раз входил
            )
        ''')
        self.conn.commit()          # сохраняем изменения в файл (без этого не запишется!)

    def create_user(self, username, email, salt, pwd_hash):
        # Записываем нового человека в таблицу
        try:
            self.cursor.execute(
                # знаки ? — это места для значений, так безопасно
                'INSERT INTO users (username, email, salt, hash, created_at) VALUES (?, ?, ?, ?, ?)',
                (username, email, salt, pwd_hash, datetime.now().isoformat())
            )
            self.conn.commit()      # сохраняем
            return True             # получилось
        except sqlite3.IntegrityError:
            return False            # такое имя уже занято

    def get_user_by_username(self, username):
        # Ищем человека по имени
        self.cursor.execute(
            'SELECT id, username, email, salt, hash, created_at, last_login FROM users WHERE username = ?',
            (username,)
        )
        row = self.cursor.fetchone()   # берём одну найденную строку (или None)
        if row:
            # превращаем строку в словарь, чтобы обращаться по именам: user['salt']
            keys = ['id', 'username', 'email', 'salt', 'hash', 'created_at', 'last_login']
            return dict(zip(keys, row))
        return None                    # никого не нашли

    def update_last_login(self, user_id):
        # Записываем время успешного входа
        self.cursor.execute(
            'UPDATE users SET last_login = ? WHERE id = ?',
            (datetime.now().isoformat(), user_id)
        )
        self.conn.commit()

    def delete_user(self, username):
        # Удаляем человека из таблицы
        self.cursor.execute('DELETE FROM users WHERE username = ?', (username,))
        self.conn.commit()
        return self.cursor.rowcount > 0   # True, если кто-то реально удалился

    def get_all_users(self):
        # Достаём всех, чтобы показать список
        self.cursor.execute('SELECT username, email, created_at FROM users')
        return [{'username': r[0], 'email': r[1], 'created_at': r[2]}
                for r in self.cursor.fetchall()]

    def close(self):
        self.conn.close()           # закрываем файл базы в конце работы