from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
import socket
import json
import threading
import time
from datetime import datetime
import logging
import random

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config['SECRET_KEY'] = 'cyber_sentinel_secret_2024'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

class SocketClient:
    def __init__(self, host='localhost', port=9999):
        self.host = host
        self.port = port
        self.socket = None
        self.connect()
    
    def connect(self):
        """Connect to the model server"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.settimeout(5)  # 5 second timeout
            self.socket.connect((self.host, self.port))
            logger.info("✅ Connected to model server")
            return True
        except Exception as e:
            logger.error(f"❌ Failed to connect to model server: {e}")
            self.socket = None
            return False
    
    def send_network_data(self, network_data):
        """Send network data to model server and get response"""
        if not self.socket:
            if not self.connect():
                return {"error": "Cannot connect to model server"}
        
        try:
            # Send data
            json_data = json.dumps(network_data)
            self.socket.send(json_data.encode('utf-8'))
            
            # Receive response
            response = self.socket.recv(8192).decode('utf-8')  # Increased buffer size
            return json.loads(response)
            
        except socket.timeout:
            logger.error("Socket timeout")
            self.socket = None
            return {"error": "Model server timeout"}
        except Exception as e:
            logger.error(f"Error communicating with model server: {e}")
            self.socket = None
            return {"error": str(e)}

# Global socket client
socket_client = SocketClient()

# Store detection history
detection_history = []

@app.route('/')
def index():
    """Main dashboard"""
    return render_template('index.html')

@app.route('/detection')
def detection():
    """Real-time detection page"""
    return render_template('detection.html')

@app.route('/history')
def history():
    """Detection history page"""
    return render_template('history.html')

@app.route('/api/detect', methods=['POST'])
def api_detect():
    """API endpoint for threat detection"""
    try:
        network_data = request.json
        
        # Add timestamp
        network_data['timestamp'] = datetime.now().isoformat()
        
        # Send to model server via socket
        result = socket_client.send_network_data(network_data)
        
        # Store in history
        if 'error' not in result:
            detection_history.append({
                'timestamp': network_data['timestamp'],
                'source_ip': network_data.get('srcip', 'unknown'),
                'destination_ip': network_data.get('dstip', 'unknown'),
                'protocol': network_data.get('protocol', 'unknown'),
                'result': result
            })
            
            # Keep only last 1000 entries
            if len(detection_history) > 1000:
                detection_history.pop(0)
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"API error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/stats')
def api_stats():
    """Get system statistics"""
    threats_detected = sum(1 for d in detection_history if d['result'].get('threat_detected', False))
    
    stats = {
        'total_detections': len(detection_history),
        'threats_detected': threats_detected,
        'normal_traffic': len(detection_history) - threats_detected,
        'system_status': 'operational' if socket_client.socket else 'disconnected',
        'recent_activity': detection_history[-10:] if detection_history else []
    }
    return jsonify(stats)

@app.route('/api/history')
def api_history():
    """Get detection history"""
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 20))
    
    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page
    
    history_page = detection_history[::-1][start_idx:end_idx]  # Reverse for newest first
    
    return jsonify({
        'history': history_page,
        'total_pages': (len(detection_history) + per_page - 1) // per_page,
        'current_page': page,
        'total_detections': len(detection_history)
    })

# HTTP endpoint to submit labeled feedback to the model server (triggers online update queue)
@app.route('/api/feedback', methods=['POST'])
def api_feedback():
    """Submit labeled sample for online learning (expects JSON with at least 'label' and network fields)"""
    try:
        payload = request.json
        if not payload:
            return jsonify({"error": "No JSON payload"}), 400
        if 'label' not in payload:
            return jsonify({"error": "Missing 'label' field"}), 400

        payload['timestamp'] = datetime.now().isoformat()
        result = socket_client.send_network_data(payload)

        # record feedback in history if accepted
        if 'error' not in result:
            detection_history.append({
                'timestamp': payload['timestamp'],
                'source_ip': payload.get('srcip', 'unknown'),
                'destination_ip': payload.get('dstip', 'unknown'),
                'protocol': payload.get('protocol', 'unknown'),
                'result': result,
                'feedback': True
            })
            if len(detection_history) > 1000:
                detection_history.pop(0)

        return jsonify(result)
    except Exception as e:
        logger.error(f"Feedback API error: {e}")
        return jsonify({"error": str(e)}), 500

@socketio.on('connect')
def handle_connect():
    """Handle WebSocket connection"""
    logger.info('Client connected via WebSocket')
    emit('status', {'message': 'Connected to Cyber Sentinel', 'status': 'connected'})

@socketio.on('disconnect')
def handle_disconnect():
    """Handle WebSocket disconnection"""
    logger.info('Client disconnected')

@socketio.on('realtime_detection')
def handle_realtime_detection(data):
    """Handle real-time detection via WebSocket"""
    try:
        # Send to model server
        result = socket_client.send_network_data(data)
        
        # Broadcast to all connected clients
        emit('threat_update', {
            'timestamp': datetime.now().isoformat(),
            'data': data,
            'result': result
        }, broadcast=True)
        
        # Store in history
        if 'error' not in result:
            detection_history.append({
                'timestamp': datetime.now().isoformat(),
                'source_ip': data.get('srcip', 'unknown'),
                'destination_ip': data.get('dstip', 'unknown'),
                'protocol': data.get('protocol', 'unknown'),
                'result': result
            })
            
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        emit('error', {'message': str(e)})

# Socket.IO event for sending labeled feedback from the web UI in real time
@socketio.on('label_feedback')
def handle_label_feedback(data):
    """Receive labeled sample via WebSocket and forward to model server"""
    try:
        data['timestamp'] = datetime.now().isoformat()
        result = socket_client.send_network_data(data)

        # acknowledge back to sender
        emit('feedback_ack', {'result': result})

        # store in history if accepted
        if 'error' not in result:
            detection_history.append({
                'timestamp': data['timestamp'],
                'source_ip': data.get('srcip', 'unknown'),
                'destination_ip': data.get('dstip', 'unknown'),
                'protocol': data.get('protocol', 'unknown'),
                'result': result,
                'feedback': True
            })
            if len(detection_history) > 1000:
                detection_history.pop(0)

    except Exception as e:
        logger.error(f"WebSocket feedback error: {e}")
        emit('error', {'message': str(e)})

def generate_sample_traffic():
    """Generate sample network traffic for demonstration"""
    protocols = ['tcp', 'udp', 'icmp']
    attack_types = ['normal', 'dos', 'exploit', 'reconnaissance']
    
    while True:
        time.sleep(3)  # Generate every 3 seconds
        
        # Create realistic sample data
        sample_data = {
            'srcip': f"192.168.1.{random.randint(1, 255)}",
            'dstip': f"10.0.0.{random.randint(1, 255)}",
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443, 22, 53, 3389]),
            'protocol': random.choice(protocols),
            'packet_size': random.randint(64, 1500),
            'duration': random.uniform(0.1, 10.0),
            'flags': random.randint(1, 255)
        }
        
        # Occasionally generate attack-like patterns (30% chance)
        if random.random() < 0.3:
            sample_data['packet_size'] = random.randint(1000, 1500)
            sample_data['duration'] = random.uniform(5.0, 10.0)
            sample_data['flags'] = random.choice([2, 4, 8])  # Suspicious flags
        
        # Send via WebSocket
        socketio.emit('sample_traffic', sample_data)

if __name__ == '__main__':
    # Start sample traffic generator in background
    traffic_thread = threading.Thread(target=generate_sample_traffic, daemon=True)
    traffic_thread.start()
    
    logger.info("🚀 Starting Cyber Sentinel Web Application...")
    logger.info("📊 Dashboard: http://localhost:5000")
    logger.info("🔍 Real-time Detection: http://localhost:5000/detection")
    logger.info("📈 History: http://localhost:5000/history")
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)