from database import Database
from auth import Auth


def main():
    db = Database()             # открыли базу
    auth = Auth(db)             # передали базу в модуль паролей

    # --- регистрация ---
    print("Регистрация:")
    print("  sofa:", auth.register('sofa', 'chessQueen2026!', 'sofa@example.com'))
    print("  ivan:", auth.register('ivan', 'chessQueen2026!'))   # тот же пароль, но хэш другой
    print("  sofa ещё раз:", auth.register('sofa', 'newpass'))   # False — имя занято

    # --- показываем, что лежит в базе ---
    print("\nПользователи:")
    for u in db.get_all_users():
        print(f"  {u['username']} | {u['email'] or 'нет'} | {u['created_at']}")

    # --- проверяем вход ---
    print("\nВход:")
    print("  sofa, верный пароль:", auth.authenticate('sofa', 'chessQueen2026!'))  # True
    print("  sofa, неверный пароль:", auth.authenticate('sofa', 'wrong'))          # False
    print("  несуществующий:", auth.authenticate('unknown', '123'))                # False

    # --- удаление ---
    auth.delete_user('ivan')
    print("\nПосле удаления ivan:")
    for u in db.get_all_users():
        print("  ", u['username'])

    db.close()                  # закрыли базу


if __name__ == "__main__":      # запускаем только если открыли этот файл напрямую
    main()