import os
import time
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

CHUNK_SIZE = 64 * 1024 * 1024  # 64 MB - rozmiar porcji danych do przetwarzania w jednym kroku

# Funkcja do szyfrowania/deszyfrowania pliku w trybie ECB
def process_file_ecb(input_filepath, output_filepath, key, action='encrypt'):
    file_size = os.path.getsize(input_filepath)
    cipher = AES.new(key, AES.MODE_ECB)
    
    start_time = time.time()
    
    with open(input_filepath, 'rb') as f_in, open(output_filepath, 'wb') as f_out:
        bytes_processed = 0
        while True:
            chunk = f_in.read(CHUNK_SIZE)
            if len(chunk) == 0:
                break
                
            bytes_processed += len(chunk)
            is_last_chunk = (bytes_processed == file_size)

            if action == 'encrypt':
                # Padding tylko dla ostatniego bloku
                if is_last_chunk:
                    chunk = pad(chunk, AES.block_size)
                f_out.write(cipher.encrypt(chunk))
            else:
                decrypted_chunk = cipher.decrypt(chunk)
                # Usunięcie dopełnienia
                if is_last_chunk:
                    decrypted_chunk = unpad(decrypted_chunk, AES.block_size)
                f_out.write(decrypted_chunk)

    return time.time() - start_time

def run_ecb_test(input_file):
    key_sizes = [16, 24, 32] # 128, 192, 256 bitów
    file_size_gb = os.path.getsize(input_file) / (1024**3)
    
    print(f"Rozpoczecie testu AES-ECB na pliku: {input_file} (rozmiat: {file_size_gb:.2f} GB)\n")

    for key_size in key_sizes:
        print(f"--- Długość klucza: {key_size * 8} bitów ---")
        key = get_random_bytes(key_size)
        
        enc_file = f"plik_zaszyfrowany_{key_size * 8}_ecb.bin"
        dec_file = f"plik_deszyfrowany_{key_size * 8}_ecb.mp4"
        
        enc_time = process_file_ecb(input_file, enc_file, key, 'encrypt')
        dec_time = process_file_ecb(enc_file, dec_file, key, 'decrypt')
        
        print(f"Czas szyfrowania:   {enc_time:.2f} s")
        print(f"Czas deszyfrowania: {dec_time:.2f} s\n")
        
        # Opcjonalne usuwanie wygenerowanych plików
        #os.remove(enc_file)
        #os.remove(dec_file)

if __name__ == "__main__":
    run_ecb_test("film_do_testu.mp4")