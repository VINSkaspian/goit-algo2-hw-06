
import os, pandas as pd
from bloom_hll import (BloomFilter, check_password_uniqueness,
                       load_or_generate_ips, benchmark_unique_counters)

# ---------- Task 1 (example exactly as in the assignment) ----------
bloom = BloomFilter(size=1000, num_hashes=3)
existing_passwords = ["password123", "admin123", "qwerty123"]
for password in existing_passwords:
    bloom.add(password)

new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
results = check_password_uniqueness(bloom, new_passwords_to_check)

print("Приклад використання — Результат:")
for password, status in results.items():
    print(f"Пароль '{password}' — {status}.")

# ---------- Task 2 (HLL vs exact) ----------
# Try to load real log; otherwise synthesize
data_factory, is_synth = load_or_generate_ips("lms-stage-access.log")
bench = benchmark_unique_counters(data_factory, p=14)

rows = []
for b in bench:
    rows.append({
        "Метод": b.method,
        "Унікальні елементи": round(b.unique_elements, 1),
        "Час виконання (сек.)": round(b.elapsed_sec, 6),
        "Джерело": "синтетичний набір" if is_synth else "lms-stage-access.log",
    })

df = pd.DataFrame(rows)
print("\nРезультати порівняння:")
print(df.to_string(index=False))

# Save CSV for LMS
out_csv = os.path.join(os.path.dirname(__file__), "results.csv")
df.to_csv(out_csv, index=False, sep=";")
print(f"\nЗбережено таблицю: {out_csv}")
