# app.py - Main Flask Application
from flask import Flask, render_template, request, jsonify, send_file
from flask_cors import CORS
import os
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet
from PIL import Image
import io
import base64
import hashlib
from datetime import datetime
import json

app = Flask(__name__)
CORS(app)

# Configuration
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size
app.config['SECRET_KEY'] = 'your-secret-key-here'

# Ensure upload folder exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs('encoded_images', exist_ok=True)
os.makedirs('decoded_messages', exist_ok=True)

# In-memory storage (replace with database in production)
users = {}
activities = []

# =====================================================
# Helper Functions
# =====================================================

def encrypt_message(message, password):
    """Encrypt message using Fernet (AES-128) with password-derived key"""
    key = hashlib.sha256(password.encode()).digest()
    fernet = Fernet(base64.urlsafe_b64encode(key[:32]))
    return fernet.encrypt(message.encode())

def decrypt_message(encrypted_data, password):
    """Decrypt message using Fernet (AES-128) with password-derived key"""
    try:
        key = hashlib.sha256(password.encode()).digest()
        fernet = Fernet(base64.urlsafe_b64encode(key[:32]))
        return fernet.decrypt(encrypted_data).decode()
    except:
        raise Exception("Invalid password or corrupted data")

def text_to_binary(text):
    """Convert text to binary string"""
    binary = ''
    for char in text:
        binary += format(ord(char), '08b')
    return binary

def binary_to_text(binary):
    """Convert binary string to text"""
    text = ''
    for i in range(0, len(binary), 8):
        byte = binary[i:i+8]
        if len(byte) == 8:
            char_code = int(byte, 2)
            if char_code == 0:
                break
            text += chr(char_code)
    return text

def embed_data_in_image(image_path, encrypted_data):
    """Embed encrypted data in image using LSB steganography"""
    # Open image
    img = Image.open(image_path)
    img = img.convert('RGB')
    pixels = img.load()
    width, height = img.size
    
    # Convert encrypted data to base64 for safe embedding
    encrypted_base64 = base64.b64encode(encrypted_data).decode()
    data_to_embed = encrypted_base64 + '<<END>>'
    binary_data = text_to_binary(data_to_embed)
    
    # Calculate capacity
    max_bytes = (width * height * 3) // 8
    if len(binary_data) > max_bytes:
        raise Exception("Message too large for this image")
    
    # Embed data
    data_index = 0
    for y in range(height):
        for x in range(width):
            if data_index >= len(binary_data):
                break
            r, g, b = pixels[x, y]
            
            # Modify LSB of each channel
            if data_index < len(binary_data):
                r = (r & 0xFE) | int(binary_data[data_index])
                data_index += 1
            if data_index < len(binary_data):
                g = (g & 0xFE) | int(binary_data[data_index])
                data_index += 1
            if data_index < len(binary_data):
                b = (b & 0xFE) | int(binary_data[data_index])
                data_index += 1
            
            pixels[x, y] = (r, g, b)
    
    # Save encoded image
    output_path = f"encoded_images/encoded_{datetime.now().timestamp()}.png"
    img.save(output_path, 'PNG')
    return output_path

def extract_data_from_image(image_path):
    """Extract hidden data from image"""
    img = Image.open(image_path)
    img = img.convert('RGB')
    pixels = img.load()
    width, height = img.size
    
    # Extract LSBs
    binary_data = ''
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            binary_data += str(r & 1)
            binary_data += str(g & 1)
            binary_data += str(b & 1)
    
    # Convert to text
    extracted_text = binary_to_text(binary_data)
    
    # Find end marker
    end_marker = '<<END>>'
    end_index = extracted_text.find(end_marker)
    if end_index == -1:
        raise Exception("No hidden message found in this image")
    
    # Extract base64 data
    base64_data = extracted_text[:end_index]
    return base64.b64decode(base64_data)

# =====================================================
# Routes
# =====================================================

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/health')
def health():
    return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()})

# =====================================================
# Authentication Routes
# =====================================================

@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    email = data.get('email')
    name = data.get('name')
    
    if username in users:
        return jsonify({'success': False, 'message': 'Username already exists'}), 400
    
    users[username] = {
        'username': username,
        'password': hashlib.sha256(password.encode()).hexdigest(),
        'email': email,
        'name': name,
        'joined': datetime.now().isoformat()
    }
    
    return jsonify({'success': True, 'user': users[username]})

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    
    user = users.get(username)
    if not user or user['password'] != hashlib.sha256(password.encode()).hexdigest():
        return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
    
    return jsonify({'success': True, 'user': user})

# =====================================================
# Steganography Routes
# =====================================================

@app.route('/api/encode', methods=['POST'])
def encode():
    try:
        # Get form data
        message = request.form.get('message')
        password = request.form.get('password')
        image = request.files.get('image')
        username = request.form.get('username')
        
        if not all([message, password, image]):
            return jsonify({'success': False, 'message': 'Missing required fields'}), 400
        
        # Save uploaded image temporarily
        filename = secure_filename(image.filename)
        temp_path = os.path.join(app.config['UPLOAD_FOLDER'], f"temp_{filename}")
        image.save(temp_path)
        
        # Encrypt message
        encrypted_data = encrypt_message(message, password)
        
        # Embed in image
        output_path = embed_data_in_image(temp_path, encrypted_data)
        
        # Log activity
        if username:
            activities.append({
                'type': 'encode',
                'filename': filename,
                'timestamp': datetime.now().isoformat(),
                'status': 'success',
                'user': username
            })
        
        # Clean up temp file
        os.remove(temp_path)
        
        # Return encoded image
        return send_file(output_path, as_attachment=True, download_name=f"encoded_{filename}")
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/decode', methods=['POST'])
def decode():
    try:
        # Get form data
        password = request.form.get('password')
        image = request.files.get('image')
        username = request.form.get('username')
        
        if not all([password, image]):
            return jsonify({'success': False, 'message': 'Missing required fields'}), 400
        
        # Save uploaded image temporarily
        filename = secure_filename(image.filename)
        temp_path = os.path.join(app.config['UPLOAD_FOLDER'], f"temp_decode_{filename}")
        image.save(temp_path)
        
        # Extract encrypted data
        encrypted_data = extract_data_from_image(temp_path)
        
        # Decrypt message
        decrypted_message = decrypt_message(encrypted_data, password)
        
        # Log activity
        if username:
            activities.append({
                'type': 'decode',
                'filename': filename,
                'timestamp': datetime.now().isoformat(),
                'status': 'success',
                'user': username
            })
        
        # Clean up temp file
        os.remove(temp_path)
        
        return jsonify({
            'success': True,
            'message': decrypted_message
        })
        
    except Exception as e:
        if username:
            activities.append({
                'type': 'decode',
                'filename': request.files.get('image').filename if request.files.get('image') else 'unknown',
                'timestamp': datetime.now().isoformat(),
                'status': 'failed',
                'user': username
            })
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/activities', methods=['GET'])
def get_activities():
    username = request.args.get('username')
    if username:
        user_activities = [a for a in activities if a.get('user') == username]
        return jsonify({'success': True, 'activities': user_activities})
    return jsonify({'success': True, 'activities': activities})

@app.route('/api/clear-activities', methods=['POST'])
def clear_activities():
    username = request.json.get('username')
    global activities
    if username:
        activities = [a for a in activities if a.get('user') != username]
    else:
        activities = []
    return jsonify({'success': True})

# =====================================================
# Run Application
# =====================================================

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)