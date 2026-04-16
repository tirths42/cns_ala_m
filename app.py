import os
import hashlib
import hmac
import rsa
from flask import Flask, render_template, request

app = Flask(__name__)

# Keys for ALA 1 (Generate 512-bit RSA key pair on startup)
public_key, private_key = rsa.newkeys(512)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/ala1', methods=['GET', 'POST'])
def ala1():
    result = None
    if request.method == 'POST':
        action = request.form.get('action')
        message = request.form.get('message', '').encode('utf8')
        
        if action == 'sign':
            # Create a SHA-256 hash
            hash_val = hashlib.sha256(message).digest()
            # Sign the message using private key (RSA with SHA-256)
            signature = rsa.sign(message, private_key, 'SHA-256')
            result = {
                'type': 'sign',
                'message': message.decode('utf8'),
                'signature': signature.hex(),
                'public_key': public_key.save_pkcs1().decode('utf8')
            }
        elif action == 'verify':
            signature_hex = request.form.get('signature', '')
            try:
                signature = bytes.fromhex(signature_hex)
                rsa.verify(message, signature, public_key)
                result = {
                    'type': 'verify',
                    'status': 'Success',
                    'msg': 'Signature is valid. Data integrity and authenticity confirmed!'
                }
            except rsa.VerificationError:
                result = {
                    'type': 'verify',
                    'status': 'Failed',
                    'msg': 'Invalid signature or tampered data!'
                }
            except Exception as e:
                result = {
                    'type': 'verify',
                    'status': 'Error',
                    'msg': f'Error occurred: {str(e)}'
                }
    return render_template('ala1.html', result=result)

@app.route('/ala2', methods=['GET', 'POST'])
def ala2():
    result = None
    if request.method == 'POST':
        msg1 = request.form.get('msg1', '').encode('utf8')
        msg2 = request.form.get('msg2', '').encode('utf8')
        
        hashes = {
            'SHA-1': (hashlib.sha1(msg1).hexdigest(), hashlib.sha1(msg2).hexdigest()),
            'SHA-256': (hashlib.sha256(msg1).hexdigest(), hashlib.sha256(msg2).hexdigest()),
            'SHA-512': (hashlib.sha512(msg1).hexdigest(), hashlib.sha512(msg2).hexdigest()),
        }
        
        result = {
            'msg1': msg1.decode('utf8'),
            'msg2': msg2.decode('utf8'),
            'hashes': hashes
        }
    return render_template('ala2.html', result=result)

@app.route('/ala3', methods=['GET', 'POST'])
def ala3():
    result = None
    if request.method == 'POST':
        action = request.form.get('action')
        secret_key = request.form.get('secret_key', '').encode('utf8')
        message = request.form.get('message', '').encode('utf8')
        
        if action == 'generate':
            mac = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
            result = {'type': 'generate', 'mac': mac}
        elif action == 'verify':
            mac_to_verify = request.form.get('mac_to_verify', '')
            expected_mac = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
            
            if hmac.compare_digest(mac_to_verify, expected_mac):
                 result = {'type': 'verify', 'status': 'Success', 'msg': 'MAC is valid. Message is authentic!'}
            else:
                 result = {'type': 'verify', 'status': 'Failed', 'msg': 'Invalid MAC. Message or Key tampered!'}
                 
    return render_template('ala3.html', result=result)

import os

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))