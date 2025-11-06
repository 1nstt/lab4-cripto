from Crypto.Cipher import DES, DES3, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import base64


def des_encrypt(iv: bytes, key: bytes, message: bytes):
    alerts = []

    if len(key) > 8:
        alerts.append("Clave demasiado larga, truncando a 8 bytes.")
        key = key[:8]
    elif len(key) < 8:
        alerts.append(f"Clave demasiado corta, generando {8 - len(key)} bytes aleatorios.")
        key += get_random_bytes(8 - len(key))

    if len(iv) > 8:
        alerts.append("IV demasiado largo, truncando a 8 bytes.")
        iv = iv[:8]
    elif len(iv) < 8:
        alerts.append(f"IV demasiado corto, generando {8 - len(iv)} bytes aleatorios.")
        iv += get_random_bytes(8 - len(iv))

    cipher = DES.new(key, DES.MODE_CBC, iv)
    padded_msg = pad(message, DES.block_size)
    ciphertext = cipher.encrypt(padded_msg)

    decipher = DES.new(key, DES.MODE_CBC, iv)
    decrypted_msg = unpad(decipher.decrypt(ciphertext), DES.block_size)
    
    return ciphertext, decrypted_msg, alerts, key


def triple_des_encrypt(iv: bytes, key: bytes, message: bytes):
    alerts = []

    if len(key) > 24:
        alerts.append("Clave demasiado larga, truncando a 24 bytes.")
        key = key[:24]
    elif len(key) < 24:
        alerts.append(f"Clave demasiado corta, generando {24 - len(key)} bytes aleatorios.")
        key += get_random_bytes(24 - len(key))

    while True:
        try:
            DES3.adjust_key_parity(key)
            break
        except ValueError:
            alerts.append("Corrigiendo paridad de clave inválida.")
            key = key[:-1] + get_random_bytes(1)

    if len(iv) > 8:
        alerts.append("IV demasiado largo, truncando a 8 bytes.")
        iv = iv[:8]
    elif len(iv) < 8:
        alerts.append(f"IV demasiado corto, generando {8 - len(iv)} bytes aleatorios.")
        iv += get_random_bytes(8 - len(iv))

    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    padded_msg = pad(message, DES3.block_size)
    ciphertext = cipher.encrypt(padded_msg)

    decipher = DES3.new(key, DES3.MODE_CBC, iv)
    decrypted_msg = unpad(decipher.decrypt(ciphertext), DES3.block_size)
    
    return ciphertext, decrypted_msg, alerts, key


def aes256_encrypt(iv: bytes, key: bytes, message: bytes):
    alerts = []

    if len(key) > 32:
        alerts.append("Clave demasiado larga, truncando a 32 bytes.")
        key = key[:32]
    elif len(key) < 32:
        alerts.append(f"Clave demasiado corta, generando {32 - len(key)} bytes aleatorios.")
        key += get_random_bytes(32 - len(key))

    if len(iv) > 16:
        alerts.append("IV demasiado largo, truncando a 16 bytes.")
        iv = iv[:16]
    elif len(iv) < 16:
        alerts.append(f"IV demasiado corto, generando {16 - len(iv)} bytes aleatorios.")
        iv += get_random_bytes(16 - len(iv))

    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_msg = pad(message, AES.block_size)
    ciphertext = cipher.encrypt(padded_msg)

    decipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_msg = unpad(decipher.decrypt(ciphertext), AES.block_size)
    
    return ciphertext, decrypted_msg, alerts, key


def main():
    message = input("Ingresa el mensaje a cifrar: ").encode()
    key_input = input("Ingresa la clave (se ajustará según el algoritmo): ").encode()
    iv_input = input("Ingresa el IV (se ajustará según el algoritmo): ").encode()
    print("Aplicando cifrados...")

    # DES
    des_ciphertext, des_decrypted, des_alerts, des_key = des_encrypt(iv_input, key_input, message)
    print("\nDES:")
    for a in des_alerts:
        print(f"  [!] {a}")
    print(f"Clave final utilizada: {des_key}")
    print(f"Cifrado HEX: {des_ciphertext.hex()}")
    print(f"Cifrado Base64: {base64.b64encode(des_ciphertext).decode()}")
    print(f"Descifrado: {des_decrypted.decode()}")

    # 3DES
    triple_des_ciphertext, triple_des_decrypted, triple_des_alerts, triple_des_key = triple_des_encrypt(iv_input, key_input, message)
    print("\n3DES:")
    for a in triple_des_alerts:
        print(f"  [!] {a}")
    print(f"Clave final utilizada: {triple_des_key}")
    print(f"Cifrado HEX: {triple_des_ciphertext.hex()}")
    print(f"Cifrado Base64: {base64.b64encode(triple_des_ciphertext).decode()}")
    print(f"Descifrado: {triple_des_decrypted.decode()}")

    # AES-256
    aes_ciphertext, aes_decrypted, aes_alerts, aes_key = aes256_encrypt(iv_input, key_input, message)
    print("\nAES-256:")
    for a in aes_alerts:
        print(f"  [!] {a}")
    print(f"Clave final utilizada: {aes_key}")
    print(f"Cifrado HEX: {aes_ciphertext.hex()}")
    print(f"Cifrado Base64: {base64.b64encode(aes_ciphertext).decode()}")
    print(f"Descifrado: {aes_decrypted.decode()}")


if __name__ == "__main__":
    main()
