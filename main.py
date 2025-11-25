import base64
import hashlib
import argparse
from typing import Tuple, Optional

def calculate_hash(data: bytes) -> str:
    """Вычисляет SHA-256 хеш байтовых данных."""
    return hashlib.sha256(data).hexdigest()

def xor_crypt(data: bytes, key: bytes) -> bytes:
    """
    XOR-шифрование/дешифрование.
    Ключ повторяется циклически.
    """
    return bytes(data[i] ^ key[i % len(key)] for i in range(len(data)))

def is_base64(s: str) -> bool:
    """Проверяет, является ли строка валидным base64."""
    try:
        if not all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/' for c in s):
            return False
        base64.b64decode(s, validate=True)
        return True
    except Exception:
        return False

def split_encrypted_data(encrypted_str: str) -> Tuple[Optional[bytes], Optional[str]]:
    """
    Разделяет строку формата base64::hash на компоненты.
    Возвращает: (зашифрованные_байты, хеш) или (None, None) при ошибке.
    """
    if '::' not in encrypted_str:
        return None, None

    data_part, hash_part = encrypted_str.rsplit('::', 1)
    if not is_base64(data_part):
        return None, None

    try:
        data_bytes = base64.b64decode(data_part)
        return data_bytes, hash_part.lower()
    except Exception:
        return None, None

def try_decrypt(input_text: str, key: str) -> Tuple[bool, str]:
    """
    Пытается расшифровать input_text.
    Возвращает: (успех, результат или сообщение об ошибке)
    """
    encrypted_data, expected_hash = split_encrypted_data(input_text)
    if encrypted_data is None:
        return False, "Не распознан формат шифра (base64::hash)"

    key_bytes = key.encode('utf-8')
    
    try:
        # Дешифруем
        decrypted_bytes = xor_crypt(encrypted_data, key_bytes)
        
        # Проверяем хеш
        actual_hash = calculate_hash(decrypted_bytes)
        if actual_hash != expected_hash:
            return False, "Хеш не совпадает — неверный ключ или повреждённые данные"

        # Декодируем в текст
        plaintext = decrypted_bytes.decode('utf-8')
        return True, plaintext

    except UnicodeDecodeError:
        return False, "Дешифровано, но не удалось декодировать как UTF-8"
    except Exception as e:
        return False, f"Ошибка при расшифровке: {e}"

def encrypt_text(plaintext: str, key: str) -> str:
    """
    Шифрует текст, добавляет хеш, возвращает в формате base64::hash.
    """
    key_bytes = key.encode('utf-8')
    plaintext_bytes = plaintext.encode('utf-8')

    # Вычисляем хеш исходного текста
    text_hash = calculate_hash(plaintext_bytes)

    # Шифруем
    encrypted_bytes = xor_crypt(plaintext_bytes, key_bytes)

    # Кодируем в base64
    encrypted_b64 = base64.b64encode(encrypted_bytes).decode('utf-8')

    return f"{encrypted_b64}::{text_hash}"

def process_input(input_text: str, key: str) -> str:
    """
    Основная логика:
    1. Пытаемся расшифровать как шифр (base64::hash).
    2. Если не получилось — шифруем input_text как обычный текст.
    """
    success, result = try_decrypt(input_text, key)
    if success:
        return f"ДЕШИФРОВАНО: {result}"
    else:
        encrypted = encrypt_text(input_text, key)
        return f"ЗАШИФРОВАНО: {encrypted}"

def main():
    parser = argparse.ArgumentParser(
        description="XOR-шифрование/дешифрование с автоопределением типа ввода"
    )
    parser.add_argument('-k', '--key', type=str, required=True, help='Ключ шифрования/дешифрования')
    parser.add_argument('text', type=str, help='Текст или шифр для обработки')
    args = parser.parse_args()

    result = process_input(args.text, args.key)
    print(result)

if __name__ == "__main__":
    main()
