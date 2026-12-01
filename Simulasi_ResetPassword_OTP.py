import hashlib
import hmac
import secrets


# Fungsi 1: Membuat kode OTP 6-digit acak (CSPRNG) dan menyimpannya dalam bentuk hash SHA-256
def buat_otp():
    otp = "".join(str(secrets.randbelow(10)) for _ in range(6))
    otp_hash = hashlib.sha256(otp.encode()).hexdigest()
    return otp, otp_hash


# Fungsi 2: Memverifikasi input OTP pengguna dengan aman (anti-timing & anti-replay)
def verifikasi_otp(input_user: str, data_db: dict) -> str:
    if data_db["sudah_dipakai"]:
        return "DITOLAK: Kode OTP sudah pernah dipakai (Replay dicegah)."

    if data_db["gagal"] >= 3:
        return "DIBLOKIR: Salah 3 kali (Brute-force dicegah)."

    hash_input = hashlib.sha256(input_user.encode()).hexdigest()

    if hmac.compare_digest(hash_input, data_db["otp_hash"]):
        data_db["sudah_dipakai"] = True
        return "SUKSES: Kode valid, silakan buat kata sandi baru."
    else:
        data_db["gagal"] += 1
        return f"SALAH: Kode tidak cocok (Percobaan gagal: {data_db['gagal']}/3)."


# --- EKSEKUSI PENGUJIAN ---
otp_asli, hash_tersimpan = buat_otp()
database = {"otp_hash": hash_tersimpan, "gagal": 0, "sudah_dipakai": False}

print(f"OTP dikirim ke email : {otp_asli}")
print(f"Hash di database     : {hash_tersimpan[:20]}...\n")

print("Uji 1 (Kode Salah)   ->", verifikasi_otp("000000", database))
print("Uji 2 (Kode Benar)   ->", verifikasi_otp(otp_asli, database))
print("Uji 3 (Dipakai Lagi) ->", verifikasi_otp(otp_asli, database))