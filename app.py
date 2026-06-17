from flask import Flask, render_template, request, Response
from werkzeug.utils import secure_filename
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import PBKDF2
import os, io

app = Flask(__name__)
app.secret_key = os.urandom(16)  # Generate a random secret key for session management

# Fungsi untuk menghasilkan kunci AES dari password
def generate_key(password):
    salt = b'\x00' * 16  # Salt tetap (tidak aman untuk produksi, gunakan salt acak)
    key = PBKDF2(password, salt, dkLen=32, count=1000000)
    return key

def encrypt_pdf(data, password):
    key = generate_key(password)
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct_bytes = cipher.encrypt(pad(data, AES.block_size))
    encrypted_data = iv + ct_bytes
    return encrypted_data

def decrypt_pdf(data, password):
    key = generate_key(password)
    iv = data[:16]
    ct = data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    return pt

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        file = request.files['file']
        password = request.form['password']
        operation = request.form['operation']
        
        filename = secure_filename(file.filename)
        file_content = file.read()

        try:
            if operation == 'Encrypt':
                result = encrypt_pdf(file_content, password)
                filename = 'encrypted_' + filename
            elif operation == 'Decrypt':
                result = decrypt_pdf(file_content, password)
                filename = 'decrypted_' + filename
            else:
                return "Invalid operation", 400

            return Response(
                io.BytesIO(result),
                mimetype='application/pdf' if operation == 'Decrypt' else 'application/octet-stream',
                headers={"Content-Disposition": f"attachment;filename={filename}"}
            )
        except Exception as e:
            return str(e), 500

    return render_template('index.html')

if __name__ == '__main__':
    app.run(debug=True)
