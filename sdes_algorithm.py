class SDesAlgorithm:
    # 密钥扩展相关置换（索引从0开始）
    # 列表中的值是原始位的索引
    # 代码中使用0-based索引，在算法描述中通常是1-based
    P10 = [2, 4, 1, 6, 3, 9, 0, 8, 7, 5]
    # 这里不用单独的LeftShift列表，直接在代码中实现左移
    P8 = [5, 2, 6, 3, 7, 4, 9, 8]

    # 初始/最终置换
    IP = [1, 5, 2, 0, 3, 7, 4, 6]
    IP_inv = [3, 0, 2, 4, 6, 1, 7, 5]

    # 轮函数F相关置换
    EP = [3, 0, 1, 2, 1, 2, 3, 0]
    SP = [1, 3, 2, 0]

    # S盒
    SBox1 = [
        [1, 0, 3, 2],
        [3, 2, 1, 0],
        [0, 2, 1, 3],
        [3, 1, 0, 2]
    ]
    SBox2 = [
        [0, 1, 2, 3],
        [2, 3, 1, 0],
        [3, 0, 1, 2],
        [2, 1, 0, 3]
    ]

    @staticmethod
    def generate_keys(key):
        """生成两个子密钥k1和k2"""
        # 确保输入密钥是列表形式
        key_list = list(key)

        # 1. P10置换
        p10_result = [key_list[i] for i in SDesAlgorithm.P10]
        left, right = p10_result[:5], p10_result[5:]

        # 生成 k1
        # 2. 左移1位
        left_shifted_1 = left[1:] + [left[0]]
        right_shifted_1 = right[1:] + [right[0]]
        # 3. 合并并应用P8置换
        combined_1 = left_shifted_1 + right_shifted_1
        k1 = ''.join([combined_1[i] for i in SDesAlgorithm.P8])

        # 生成 k2
        # 4. 再左移2位 (总共左移3位)
        left_shifted_2 = left_shifted_1[2:] + left_shifted_1[:2]
        right_shifted_2 = right_shifted_1[2:] + right_shifted_1[:2]

        # 5. 合并并应用P8置换
        combined_2 = left_shifted_2 + right_shifted_2
        k2 = ''.join([combined_2[i] for i in SDesAlgorithm.P8])

        return k1, k2

    @staticmethod
    def initial_permutation(plaintext):
        """初始置换IP"""
        return ''.join([plaintext[i] for i in SDesAlgorithm.IP])

    @staticmethod
    def final_permutation(ciphertext):
        """最终置换IP⁻¹"""
        return ''.join([ciphertext[i] for i in SDesAlgorithm.IP_inv])

    @staticmethod
    def f_function(right, key):
        """轮函数F：处理右4位，返回4位输出"""
        # EP扩展
        expanded = ''.join([right[i] for i in SDesAlgorithm.EP])
        # 异或
        xor_result = ''.join([str(int(a) ^ int(b)) for a, b in zip(expanded, key)])
        # S盒替换
        left4, right4 = xor_result[:4], xor_result[4:]
        # SBox1
        row1 = int(left4[0] + left4[3], 2)
        col1 = int(left4[1] + left4[2], 2)
        s1 = bin(SDesAlgorithm.SBox1[row1][col1])[2:].zfill(2)
        # SBox2
        row2 = int(right4[0] + right4[3], 2)
        col2 = int(right4[1] + right4[2], 2)
        s2 = bin(SDesAlgorithm.SBox2[row2][col2])[2:].zfill(2)
        # SP置换
        sp = ''.join([s1[1], s2[1], s2[0], s1[0]])
        return sp

    @staticmethod
    def encrypt(plaintext, key):
        """加密流程：明文→IP→轮1→交换→轮2→IP⁻¹→密文"""
        ip = SDesAlgorithm.initial_permutation(plaintext)
        left, right = ip[:4], ip[4:]
        k1, k2 = SDesAlgorithm.generate_keys(key)
        # 第一轮
        # 将右半部分(right)和子密钥k1送入轮函数F
        f1 = SDesAlgorithm.f_function(right, k1)
        # 将轮函数的输出与左半部分(left)进行异或，生成新的右半部分
        new_left = ''.join([str(int(a) ^ int(b)) for a, b in zip(left, f1)])
        left, right = right, new_left
        # 第二轮
        f2 = SDesAlgorithm.f_function(right, k2)
        new_left = ''.join([str(int(a) ^ int(b)) for a, b in zip(left, f2)])  # 第二轮迭代后不进行左右交换
        ciphertext = new_left + right
        return SDesAlgorithm.final_permutation(ciphertext)

    @staticmethod
    def decrypt(ciphertext, key):
        """解密流程：密文→IP→轮1（k2）→交换→轮2（k1）→IP⁻¹→明文"""
        ip = SDesAlgorithm.initial_permutation(ciphertext)
        left, right = ip[:4], ip[4:]
        k1, k2 = SDesAlgorithm.generate_keys(key)
        # 第一轮（k2）
        f1 = SDesAlgorithm.f_function(right, k2)
        new_left = ''.join([str(int(a) ^ int(b)) for a, b in zip(left, f1)])
        left, right = right, new_left
        # 第二轮（k1）
        f2 = SDesAlgorithm.f_function(right, k1)
        new_left = ''.join([str(int(a) ^ int(b)) for a, b in zip(left, f2)])
        plaintext = new_left + right
        return SDesAlgorithm.final_permutation(plaintext)

    @staticmethod
    def str_to_bin(s):
        """字符串转8位二进制分组"""
        return ''.join([bin(ord(c))[2:].zfill(8) for c in s])

    @staticmethod
    def bin_to_str(b):
        """二进制分组转字符串"""
        return ''.join([chr(int(b[i:i + 8], 2)) for i in range(0, len(b), 8)])

    @staticmethod
    def encrypt_str(text, key):
        """ASCII字符串加密"""
        bin_text = SDesAlgorithm.str_to_bin(text)
        cipher_bin = ''
        for i in range(0, len(bin_text), 8):
            block = bin_text[i:i + 8]
            cipher_bin += SDesAlgorithm.encrypt(block, key)
        return SDesAlgorithm.bin_to_str(cipher_bin)

    @staticmethod
    def decrypt_str(text, key):
        """ASCII字符串解密"""
        bin_text = SDesAlgorithm.str_to_bin(text)
        plain_bin = ''
        for i in range(0, len(bin_text), 8):
            block = bin_text[i:i + 8]
            plain_bin += SDesAlgorithm.decrypt(block, key)
        return SDesAlgorithm.bin_to_str(plain_bin)

    @staticmethod
    def brute_force(plaintext, ciphertext):
        """暴力破解密钥，返回所有可能的密钥及耗时"""
        import time
        start_time = time.time()
        keys = []
        for i in range(1024):
            key = bin(i)[2:].zfill(10)
            if SDesAlgorithm.encrypt(plaintext, key) == ciphertext:
                keys.append(key)
        end_time = time.time()
        elapsed = end_time - start_time
        return keys, elapsed

    @staticmethod
    def check_collision(plaintext):
        """封闭测试：检测同一明文是否有多个密钥生成相同密文"""
        cipher_map = {}
        for i in range(1024):
            key = bin(i)[2:].zfill(10)
            cipher = SDesAlgorithm.encrypt(plaintext, key)
            if cipher in cipher_map:
                cipher_map[cipher].append(key)
            else:
                cipher_map[cipher] = [key]
        # 筛选有多个密钥的密文
        collisions = {c: ks for c, ks in cipher_map.items() if len(ks) > 1}
        return collisions
