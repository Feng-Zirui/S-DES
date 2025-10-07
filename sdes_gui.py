import sys
from PyQt5.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QTextEdit, QTabWidget)
from PyQt5.QtCore import Qt
from sdes_algorithm import SDesAlgorithm


class SDesGUI(QWidget):
    def __init__(self):
        super().__init__()
        self.initUI()

    def initUI(self):
        self.setWindowTitle('S-DES加密解密工具')
        self.setGeometry(300, 300, 600, 500)

        # 标签页控件
        tab_widget = QTabWidget()

        # 标签页1：基本测试
        tab_basic = QWidget()
        layout_basic = QVBoxLayout(tab_basic)

        layout_basic.addWidget(QLabel('明文/密文（8位二进制）:'))
        self.edit_basic_input = QLineEdit()
        layout_basic.addWidget(self.edit_basic_input)

        layout_basic.addWidget(QLabel('密钥（10位二进制）:'))
        self.edit_basic_key = QLineEdit()
        layout_basic.addWidget(self.edit_basic_key)

        layout_btn_basic = QHBoxLayout()
        self.btn_encrypt_basic = QPushButton('加密')
        self.btn_decrypt_basic = QPushButton('解密')
        layout_btn_basic.addWidget(self.btn_encrypt_basic)
        layout_btn_basic.addWidget(self.btn_decrypt_basic)
        layout_basic.addLayout(layout_btn_basic)

        layout_basic.addWidget(QLabel('结果:'))
        self.text_basic_result = QTextEdit()
        self.text_basic_result.setReadOnly(True)
        layout_basic.addWidget(self.text_basic_result)

        # 标签页2：ASCII扩展
        tab_ascii = QWidget()
        layout_ascii = QVBoxLayout(tab_ascii)

        layout_ascii.addWidget(QLabel('ASCII字符串:'))
        self.edit_ascii_input = QLineEdit()
        layout_ascii.addWidget(self.edit_ascii_input)

        layout_ascii.addWidget(QLabel('密钥（10位二进制）:'))
        self.edit_ascii_key = QLineEdit()
        layout_ascii.addWidget(self.edit_ascii_key)

        layout_btn_ascii = QHBoxLayout()
        self.btn_encrypt_ascii = QPushButton('加密字符串')
        self.btn_decrypt_ascii = QPushButton('解密字符串')
        layout_btn_ascii.addWidget(self.btn_encrypt_ascii)
        layout_btn_ascii.addWidget(self.btn_decrypt_ascii)
        layout_ascii.addLayout(layout_btn_ascii)

        layout_ascii.addWidget(QLabel('结果:'))
        self.text_ascii_result = QTextEdit()
        self.text_ascii_result.setReadOnly(True)
        layout_ascii.addWidget(self.text_ascii_result)

        # 标签页3：暴力破解
        tab_brute = QWidget()
        layout_brute = QVBoxLayout(tab_brute)

        layout_brute.addWidget(QLabel('已知明文（8位二进制）:'))
        self.edit_brute_plain = QLineEdit()
        layout_brute.addWidget(self.edit_brute_plain)

        layout_brute.addWidget(QLabel('已知密文（8位二进制）:'))
        self.edit_brute_cipher = QLineEdit()
        layout_brute.addWidget(self.edit_brute_cipher)

        self.btn_brute = QPushButton('开始暴力破解')
        layout_brute.addWidget(self.btn_brute)

        layout_brute.addWidget(QLabel('破解结果（密钥+耗时）:'))
        self.text_brute_result = QTextEdit()
        self.text_brute_result.setReadOnly(True)
        layout_brute.addWidget(self.text_brute_result)

        # 标签页4：封闭测试
        tab_collision = QWidget()
        layout_collision = QVBoxLayout(tab_collision)

        layout_collision.addWidget(QLabel('明文（8位二进制）:'))
        self.edit_collision_plain = QLineEdit()
        layout_collision.addWidget(self.edit_collision_plain)

        self.btn_collision = QPushButton('检测密钥碰撞')
        layout_collision.addWidget(self.btn_collision)

        layout_collision.addWidget(QLabel('碰撞结果（密文→多个密钥）:'))
        self.text_collision_result = QTextEdit()
        self.text_collision_result.setReadOnly(True)
        layout_collision.addWidget(self.text_collision_result)

        # 将标签页加入控件
        tab_widget.addTab(tab_basic, '基本测试')
        tab_widget.addTab(tab_ascii, 'ASCII扩展')
        tab_widget.addTab(tab_brute, '暴力破解')
        tab_widget.addTab(tab_collision, '封闭测试')

        # 主布局
        main_layout = QVBoxLayout()
        main_layout.addWidget(tab_widget)
        self.setLayout(main_layout)

        # 绑定信号与槽
        self.btn_encrypt_basic.clicked.connect(self.basic_encrypt)
        self.btn_decrypt_basic.clicked.connect(self.basic_decrypt)
        self.btn_encrypt_ascii.clicked.connect(self.ascii_encrypt)
        self.btn_decrypt_ascii.clicked.connect(self.ascii_decrypt)
        self.btn_brute.clicked.connect(self.run_brute_force)
        self.btn_collision.clicked.connect(self.run_collision_check)

    def basic_encrypt(self):
        """处理“基本测试”标签页的加密请求"""
        # 获取用户输入
        plaintext = self.edit_basic_input.text().strip()
        key = self.edit_basic_key.text().strip()
        # 输入验证
        if len(plaintext) != 8 or not all(c in '01' for c in plaintext):
            self.text_basic_result.setText('输入有误：明文必须是8位二进制')
            return
        if len(key) != 10 or not all(c in '01' for c in key):
            self.text_basic_result.setText('输入有误：密钥必须是10位二进制')
            return
        # 调用算法、显示
        ciphertext = SDesAlgorithm.encrypt(plaintext, key)
        self.text_basic_result.setText(f'密文：{ciphertext}')

    def basic_decrypt(self):
        """
        处理“暴力破解”标签页的请求
        遍历所有2^10=1024种可能的密钥，直到找到能将明文加密为密文的密钥。
        """
        ciphertext = self.edit_basic_input.text().strip()
        key = self.edit_basic_key.text().strip()
        if len(ciphertext) != 8 or not all(c in '01' for c in ciphertext):
            self.text_basic_result.setText('输入有误：密文必须是8位二进制')
            return
        if len(key) != 10 or not all(c in '01' for c in key):
            self.text_basic_result.setText('输入有误：密钥必须是10位二进制')
            return
        plaintext = SDesAlgorithm.decrypt(ciphertext, key)
        self.text_basic_result.setText(f'明文：{plaintext}')

    def ascii_encrypt(self):
        """处理“ASCII扩展”标签页的字符串加密请求"""
        text = self.edit_ascii_input.text().strip()
        key = self.edit_ascii_key.text().strip()
        if len(key) != 10 or not all(c in '01' for c in key):
            self.text_ascii_result.setText('输入有误：密钥必须是10位二进制')
            return
        ciphertext = SDesAlgorithm.encrypt_str(text, key)
        self.text_ascii_result.setText(f'加密字符串：{ciphertext}')

    def ascii_decrypt(self):
        """字符串解密"""
        text = self.edit_ascii_input.text().strip()
        key = self.edit_ascii_key.text().strip()
        if len(key) != 10 or not all(c in '01' for c in key):
            self.text_ascii_result.setText('输入有误：密钥必须是10位二进制')
            return
        plaintext = SDesAlgorithm.decrypt_str(text, key)
        self.text_ascii_result.setText(f'解密字符串：{plaintext}')

    def run_brute_force(self):
        """暴力破解"""
        plaintext = self.edit_brute_plain.text().strip()
        ciphertext = self.edit_brute_cipher.text().strip()
        if len(plaintext) != 8 or not all(c in '01' for c in plaintext):
            self.text_brute_result.setText('输入有误：明文必须是8位二进制')
            return
        if len(ciphertext) != 8 or not all(c in '01' for c in ciphertext):
            self.text_brute_result.setText('输入有误：密文必须是8位二进制')
            return
        keys, elapsed = SDesAlgorithm.brute_force(plaintext, ciphertext)
        result = f'找到密钥：{keys}\n耗时：{elapsed:.4f}秒'
        self.text_brute_result.setText(result)

    def run_collision_check(self):
        """
        处理“封闭测试”标签页的请求
        分析对于给定明文，是否存在多个密钥产生相同密文的情况
        """
        plaintext = self.edit_collision_plain.text().strip()
        if len(plaintext) != 8 or not all(c in '01' for c in plaintext):
            self.text_collision_result.setText('错误：明文必须是8位二进制！')
            return
        collisions = SDesAlgorithm.check_collision(plaintext)
        result = ''
        for cipher, keys in collisions.items():
            result += f'密文 {cipher} 对应的密钥：{keys}\n'
        if not result:
            result = '未发现密钥碰撞'
        self.text_collision_result.setText(result)


if __name__ == '__main__':
    app = QApplication(sys.argv)
    gui = SDesGUI()
    gui.show()
    sys.exit(app.exec_())
