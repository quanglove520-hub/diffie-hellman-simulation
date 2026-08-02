"""
===============================================================================
ĐỀ TÀI: MÔ PHỎNG GIAO THỨC TRAO ĐỔI KHÓA DIFFIE-HELLMAN (DH)
Môn học: Cơ sở lý thuyết mật mã phần mềm
Mục 4: Cài đặt chương trình minh họa
Mục 5: Thực hiện kiểm thử
===============================================================================
"""

import math
import random
import time

def power_mod(base: int, exp: int, mod: int) -> int:
    """
    Tính (base^exp) % mod bằng thuật toán bình phương và nhân (Modular Exponentiation).
    Tương đương với pow(base, exp, mod) trong Python.
    """
    res = 1
    base = base % mod
    while exp > 0:
        if exp % 2 == 1:
            res = (res * base) % mod
        base = (base * base) % mod
        exp //= 2
    return res

def is_prime(n: int) -> bool:
    """Kiểm tra số nguyên tố đơn giản cho mục đích mô phỏng."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    r = int(math.isqrt(n))
    for d in range(5, r + 1, 6):
        if n % d == 0 or n % (d + 2) == 0:
            return False
    return True

class DiffieHellmanParty:
    """Đại diện cho một bên tham gia trao đổi khóa (ví dụ: Alice hoặc Bob)."""
    def __init__(self, name: str, p: int, g: int, private_key: int = None):
        self.name = name
        self.p = p
        self.g = g
        # Nếu không truyền private_key, tự động chọn ngẫu nhiên trong (2, p-2)
        if private_key is None:
            self.private_key = random.randint(2, p - 2)
        else:
            self.private_key = private_key
            
        # Tính Khóa Công Khai (Public Key): Public = (g ^ private) mod p
        self.public_key = power_mod(self.g, self.private_key, self.p)
        self.shared_secret = None

    def compute_shared_secret(self, other_public_key: int) -> int:
        """Tính Khóa Bí Mật Chung: SharedSecret = (OtherPublic ^ private) mod p"""
        self.shared_secret = power_mod(other_public_key, self.private_key, self.p)
        return self.shared_secret


def run_single_simulation(p: int, g: int, a: int, b: int):
    """
    Chạy mô phỏng từng bước chi tiết của quá trình trao đổi khóa DH giữa Alice và Bob.
    """
    print("\n" + "="*75)
    print(f" MÔ PHỎNG QUÁ TRÌNH TRAO ĐỔI KHÓA DIFFIE-HELLMAN CHITIẾT")
    print("="*75)
    
    print("\n[BƯỚC 1: Cấu hình Tham số Công khai (Public Parameters)]")
    print(f"  - Số nguyên tố (p)           : {p}")
    print(f"  - Phần tử sinh / Căn nguyên (g): {g}")
    
    # Khởi tạo Alice và Bob
    alice = DiffieHellmanParty("Alice", p, g, private_key=a)
    bob = DiffieHellmanParty("Bob", p, g, private_key=b)
    
    print("\n[BƯỚC 2: Sinh Khóa Bí mật Cá nhân (Private Keys)]")
    print(f"  - Khóa bí mật của Alice (a)  : {alice.private_key}")
    print(f"  - Khóa bí mật của Bob (b)    : {bob.private_key}")
    
    print("\n[BƯỚC 3: Tính toán Khóa Công khai (Public Keys)]")
    print(f"  - Alice tính A = g^a mod p   : {g}^{alice.private_key} mod {p} = {alice.public_key}")
    print(f"  - Bob tính B = g^b mod p     : {g}^{bob.private_key} mod {p} = {bob.public_key}")
    
    print("\n[BƯỚC 4: Trao đổi Khóa Công khai trên Kênh Truyền]")
    print(f"  - Alice  --- ( Gửi A = {alice.public_key} ) --->  Bob")
    print(f"  - Bob    --- ( Gửi B = {bob.public_key} ) --->  Alice")
    
    print("\n[BƯỚC 5: Tính toán Khóa Bí mật Chung (Shared Secret Key)]")
    k_alice = alice.compute_shared_secret(bob.public_key)
    k_bob = bob.compute_shared_secret(alice.public_key)
    
    print(f"  - Alice tính K_A = B^a mod p : {bob.public_key}^{alice.private_key} mod {p} = {k_alice}")
    print(f"  - Bob tính K_B = A^b mod p   : {alice.public_key}^{bob.private_key} mod {p} = {k_bob}")
    
    print("\n[BƯỚC 6: Kết quả Nghiệm thu]")
    is_match = (k_alice == k_bob)
    print(f"  - Khóa chung của Alice (K_A) : {k_alice}")
    print(f"  - Khóa chung của Bob (K_B)   : {k_bob}")
    print(f"  - Trạng thái trùng khớp      : {'SUCCESS - Khóa trùng khớp 100%' if is_match else 'FAILED - Khóa không trùng'}")
    print("="*75)


def run_test_suite():
    """
    MỤC 5: THỰC HIỆN KIỂM THỬ VỚI NHIỀU BỘ DỮ LIỆU KHÁC NHAU.
    In ra Bảng kiểm thử dưới dạng Markdown phục vụ cho báo cáo tiểu luận.
    """
    print("\n\n" + "#"*75)
    print(" MỤC 5: THỰC HIỆN KIỂM THỬ VỚI NHIỀU BỘ DỮ LIỆU (TEST SUITE)")
    print("#"*75 + "\n")
    
    test_cases = [
        {"desc": "Số nhỏ (Tính tay kiểm tra)", "p": 23, "g": 5, "a": 6, "b": 15},
        {"desc": "Số nguyên tố vừa", "p": 997, "g": 7, "a": 123, "b": 456},
        {"desc": "Số nguyên tố 5 chữ số", "p": 10007, "g": 5, "a": 888, "b": 999},
        {"desc": "Số nguyên tố 6 chữ số", "p": 104729, "g": 3, "a": 54321, "b": 98765},
        {"desc": "Số nguyên tố siêu lớn (64-bit)", "p": 18446744073709551557, "g": 2, "a": 123456789, "b": 987654321},
    ]
    
    print("| STT | Mô tả bộ test | p (Số nguyên tố) | g (Căn nguyên) | a (Alice) | b (Bob) | A (Public Alice) | B (Public Bob) | Khóa chung K_A | Khóa chung K_B | Trạng thái |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    
    all_passed = True
    for idx, tc in enumerate(test_cases, 1):
        p, g, a, b = tc["p"], tc["g"], tc["a"], tc["b"]
        alice = DiffieHellmanParty("Alice", p, g, a)
        bob = DiffieHellmanParty("Bob", p, g, b)
        
        k_a = alice.compute_shared_secret(bob.public_key)
        k_b = bob.compute_shared_secret(alice.public_key)
        
        passed = (k_a == k_b)
        if not passed:
            all_passed = False
            
        status = "PASSED" if passed else "FAILED"
        print(f"| {idx} | {tc['desc']} | {p} | {g} | {a} | {b} | {alice.public_key} | {bob.public_key} | {k_a} | {k_b} | **{status}** |")
        
    print("\n-> ĐÁNH GIÁ TỔNG THỂ KIỂM THỬ: " + ("100% PASS - Tất cả các bộ số đều tạo ra cùng khóa chung K!" if all_passed else "CÓ LỖI TÍNH TOÁN"))


if __name__ == "__main__":
    # Chạy ví dụ minh họa từng bước cho bộ dữ liệu tiêu chuẩn p=23, g=5, a=6, b=15
    run_single_simulation(p=23, g=5, a=6, b=15)
    
    # Chạy Mục 5: Kiểm thử tự động xuất bảng dữ liệu cho tiểu luận
    run_test_suite()
