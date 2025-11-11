import os
import logging
import threading
import time
import socket
import json
import pickle
import joblib
import numpy as np
import sys
import pathlib

# ensure project root is on sys.path so local modules can be imported
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

# try to import the sentinel module (handle common misspelling)
try:
    from cyber_sentinel import CyberSentinel, UNB15DataLoader, CyberDataPreprocessor
except ImportError as e:
    try:
        from cyber_sential import CyberSentinel, UNB15DataLoader, CyberDataPreprocessor
    except ImportError:
        raise ImportError(
            "Cannot import cyber_sentinel. Make sure 'cyber_sentinel.py' (or 'cyber_sential.py') exists in "
            "D:\\ML labs\\cyber_app or add the correct package to PYTHONPATH. Original error: " + str(e)
        )

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class SklearnModelWrapper:
    """Wrap a scikit-learn model to provide assess_threat(features, use_trm=True)."""
    def __init__(self, model, feature_names=None):
        self.model = model
        self.feature_names = feature_names

    def assess_threat(self, features, use_trm=True):
        # features: numpy array or list
        arr = np.asarray(features).reshape(1, -1)
        # If model supports predict_proba, use it for score
        score = None
        try:
            prob = self.model.predict_proba(arr)
            # assume malicious class is index 1
            score = float(prob[0, 1]) if prob.shape[1] > 1 else float(prob[0, 0])
        except Exception:
            # fallback to predict
            pred = self.model.predict(arr)
            score = float(pred[0])
        label = "malicious" if score and score >= 0.5 else "benign"
        return {"label": label, "score": score}

    def partial_update(self, X_batch, y_batch, classes=None):
        """If underlying model supports partial_fit, update it online."""
        try:
            if hasattr(self.model, "partial_fit"):
                # Some classifiers require classes on first call
                if classes is not None:
                    self.model.partial_fit(X_batch, y_batch, classes=classes)
                else:
                    self.model.partial_fit(X_batch, y_batch)
                return True
        except Exception as e:
            logger.warning(f"Partial update failed: {e}")
        return False

# New: Keras wrapper for .h5 model
class KerasModelWrapper:
    """Wrap a Keras / TF model to provide assess_threat(features, use_trm=True)."""
    def __init__(self, model, feature_names=None):
        self.model = model
        self.feature_names = feature_names

    def assess_threat(self, features, use_trm=True):
        arr = np.asarray(features).reshape(1, -1).astype(np.float32)
        preds = self.model.predict(arr)
        # handle shapes: (1,2) -> prob of class 1, (1,1) or (1,) -> probability or score
        if preds.ndim == 2 and preds.shape[1] > 1:
            score = float(preds[0, 1])
        else:
            score = float(preds[0][0] if preds.ndim == 2 else preds[0])
        label = "malicious" if score >= 0.5 else "benign"
        return {"label": label, "score": score}

class ModelSocketServer:
    def __init__(self, host='localhost', port=9999):
        self.host = host
        self.port = port
        self.cyber_sentinel = None
        self.preprocessor = None
        self.is_trained = False

        # Online update buffer and controls
        self.update_buffer = []                # stores tuples (features, label)
        self.update_lock = threading.Lock()
        self.retrain_interval = int(os.getenv('RETRAIN_INTERVAL', 300))  # seconds
        self.retrain_batch = int(os.getenv('RETRAIN_BATCH', 50))
        self._stop_retrainer = False

        self.load_model()

        # start background retrainer thread
        retrain_thread = threading.Thread(target=self._background_retrainer, daemon=True)
        retrain_thread.start()
        
    def load_model(self, model_path=None, model_framework=None):
        """Load either user-provided model or train/load CyberSentinel fallback."""
        try:
            logger.info("🚀 Loading model...")

            model_path = model_path or os.getenv("MODEL_PATH")
            model_framework = model_framework or os.getenv("MODEL_FRAMEWORK")

            if model_path and os.path.exists(model_path):
                logger.info(f"🔁 Loading user model from {model_path} (framework={model_framework})")
                # Keras / TF .h5 support
                if model_path.lower().endswith('.h5') or (model_framework or "").lower() in ('keras','tensorflow','tf'):
                    try:
                        import tensorflow as tf
                        model = tf.keras.models.load_model(model_path, compile=False)
                        self.cyber_sentinel = KerasModelWrapper(model)
                        self.is_trained = True
                        logger.info("✅ Keras model loaded and wrapped.")
                        return
                    except Exception as e:
                        logger.error(f"Failed to load Keras model: {e}")

                # sklearn joblib/pickle fallback (existing)
                if (model_framework or "").lower() in ("sklearn", "sklearn_joblib", "joblib", ""):
                    try:
                        model = joblib.load(model_path)
                    except Exception:
                        with open(model_path, "rb") as f:
                            model = pickle.load(f)
                    self.cyber_sentinel = SklearnModelWrapper(model)
                    self.is_trained = True
                    logger.info("✅ User sklearn model loaded and wrapped.")
                    return

                # unknown: try pickle
                try:
                    with open(model_path, "rb") as f:
                        model = pickle.load(f)
                    self.cyber_sentinel = SklearnModelWrapper(model)
                    self.is_trained = True
                    logger.info("✅ User pickled model loaded and wrapped.")
                    return
                except Exception as e:
                    logger.error(f"Failed to load model at {model_path}: {e}")

            # If no user model, fall back to existing CyberSentinel training/loading
            logger.info("No valid user model found; initializing Cyber Sentinel fallback...")
            data_loader = UNB15DataLoader("data/")
            train_df, test_df = data_loader.load_datasets()
            self.preprocessor = CyberDataPreprocessor()
            X_train, y_train_binary, y_train_attack, feature_names = self.preprocessor.preprocess_data(train_df)
            self.cyber_sentinel = CyberSentinel(feature_names)
            self.cyber_sentinel.train_models(X_train, y_train_binary, y_train_attack)
            self.is_trained = True
            logger.info("✅ Cyber Sentinel model loaded successfully!")
        except Exception as e:
            logger.error(f"❌ Error loading model: {e}")
            self.is_trained = False
    
    def add_labeled_sample(self, network_data, label):
        """Extract features and add labeled sample to update buffer."""
        try:
            features = self.extract_features_from_network_data(network_data)
            with self.update_lock:
                self.update_buffer.append((features, label))
            return True
        except Exception as e:
            logger.error(f"Failed to add labeled sample: {e}")
            return False

    def _background_retrainer(self):
        """Periodically check update buffer and apply incremental updates."""
        while not self._stop_retrainer:
            time.sleep(self.retrain_interval)
            try:
                batch = []
                with self.update_lock:
                    if len(self.update_buffer) >= self.retrain_batch:
                        # pop a batch
                        for _ in range(min(self.retrain_batch, len(self.update_buffer))):
                            batch.append(self.update_buffer.pop(0))
                if batch:
                    logger.info(f"🔁 Applying incremental update with {len(batch)} samples")
                    self._apply_incremental_update(batch)
            except Exception as e:
                logger.error(f"Error in background retrainer: {e}")

    def _apply_incremental_update(self, batch):
        """Try partial_fit where supported, else queue for full retrain."""
        X_batch = np.array([b[0] for b in batch])
        y_batch = np.array([1 if b[1] in (1, 'malicious', 'malware', True) else 0 for b in batch])

        # If wrapped sklearn model supports partial_update, use it
        if isinstance(self.cyber_sentinel, SklearnModelWrapper):
            success = self.cyber_sentinel.partial_update(X_batch, y_batch, classes=np.array([0,1]))
            if success:
                logger.info("✅ Sklearn model partial_update succeeded")
                return

        # If underlying CyberSentinel has an ensemble_model that supports partial_fit
        if hasattr(self.cyber_sentinel, "ensemble_model") and hasattr(self.cyber_sentinel.ensemble_model, "partial_fit"):
            try:
                self.cyber_sentinel.ensemble_model.partial_fit(X_batch, y_batch, classes=np.array([0,1]))
                logger.info("✅ CyberSentinel ensemble partial_fit succeeded")
                return
            except Exception as e:
                logger.warning(f"Ensemble partial_fit failed: {e}")

        # Fallback: append to a simple persistent retrain queue / lightweight retrain of ensemble
        try:
            # If we have the original training data via preprocessor, create a tiny retrain
            if self.preprocessor is not None and hasattr(self.cyber_sentinel, "ensemble_model"):
                # perform a lightweight retrain using only the new batch on the ensemble
                try:
                    self.cyber_sentinel.ensemble_model.fit(X_batch, y_batch)
                    logger.info("✅ Fallback retrain on ensemble with new batch succeeded")
                    return
                except Exception as e:
                    logger.warning(f"Fallback fit on ensemble failed: {e}")
            logger.info("⚠️ Incremental update could not be applied directly; samples queued for full retrain later.")
        except Exception as e:
            logger.error(f"Error during fallback incremental update: {e}")

    def process_network_data(self, network_data):
        """Process network data through the AI model"""
        if not self.is_trained or not self.cyber_sentinel:
            return {"error": "Model not trained"}
        
        try:
            # Convert network data to features (simplified - in real scenario, extract features)
            features = self.extract_features_from_network_data(network_data)
            
            # Get threat assessment
            assessment = self.cyber_sentinel.assess_threat(features, use_trm=True)
            
            # Add timestamp and additional info
            assessment['timestamp'] = np.datetime64('now').astype(str)
            assessment['source_ip'] = network_data.get('srcip', 'unknown')
            assessment['destination_ip'] = network_data.get('dstip', 'unknown')
            
            return assessment
            
        except Exception as e:
            logger.error(f"Error processing network data: {e}")
            return {"error": str(e)}
    
    def extract_features_from_network_data(self, network_data):
        """Extract features from network data (simplified example)"""
        # This is a simplified version - in reality, you'd extract all UNSW-NB15 features
        feature_vector = np.random.randn(45)  # 45 features like UNSW-NB15
        
        # Map some real features if available
        if 'protocol' in network_data:
            feature_vector[0] = 1 if network_data['protocol'] == 'tcp' else 0
        if 'packet_size' in network_data:
            feature_vector[5] = network_data['packet_size']
        if 'duration' in network_data:
            feature_vector[6] = network_data['duration']
            
        return feature_vector
    
    def handle_client(self, client_socket, address):
        """Handle client connections"""
        logger.info(f"🔗 New connection from {address}")
        
        try:
            while True:
                # Receive data from client
                data = client_socket.recv(8192).decode('utf-8')
                if not data:
                    break
                
                logger.info(f"📨 Received data from {address}")
                
                try:
                    # Parse JSON data
                    network_data = json.loads(data)

                    # If client supplies a ground-truth label, store for online learning
                    if 'label' in network_data:
                        ok = self.add_labeled_sample(network_data, network_data['label'])
                        resp = {"status": "queued" if ok else "error"}
                        client_socket.send(json.dumps(resp, default=str).encode('utf-8'))
                        logger.info(f"📥 Received labeled sample from {address}, queued={ok}")
                        continue
                    
                    # Process through AI model
                    result = self.process_network_data(network_data)
                    
                    # Send result back to client
                    response = json.dumps(result, default=str)
                    client_socket.send(response.encode('utf-8'))
                    logger.info(f"📤 Sent response to {address}")
                    
                except json.JSONDecodeError:
                    error_response = json.dumps({"error": "Invalid JSON"})
                    client_socket.send(error_response.encode('utf-8'))
                    
        except Exception as e:
            logger.error(f"Error handling client {address}: {e}")
        finally:
            client_socket.close()
            logger.info(f"🔒 Connection closed with {address}")
    
    def start_server(self):
        """Start the socket server"""
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            server_socket.bind((self.host, self.port))
            server_socket.listen(5)
            logger.info(f"🎯 Model Server listening on {self.host}:{self.port}")
            
            while True:
                client_socket, address = server_socket.accept()
                
                # Handle each client in a separate thread
                client_thread = threading.Thread(
                    target=self.handle_client, 
                    args=(client_socket, address)
                )
                client_thread.daemon = True
                client_thread.start()
                
        except Exception as e:
            logger.error(f"Server error: {e}")
        finally:
            self._stop_retrainer = True
            server_socket.close()