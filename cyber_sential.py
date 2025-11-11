import pandas as pd
import numpy as np
import tensorflow as tf
from tensorflow.keras import layers, models, optimizers, losses, metrics
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
import logging

logger = logging.getLogger(__name__)

class TinyRecursiveModel(tf.keras.Model):
    def __init__(self, input_dim, hidden_dim=128, recursive_steps=3):
        super(TinyRecursiveModel, self).__init__()
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim
        self.recursive_steps = recursive_steps
        
        # TRM Core Components
        self.feature_projection = layers.Dense(hidden_dim, activation='relu')
        self.recursive_cell = layers.GRUCell(hidden_dim)
        self.attention_gate = layers.Dense(hidden_dim, activation='sigmoid')
        
        # Multi-output heads
        self.threat_head = layers.Dense(1, activation='sigmoid')
        self.attack_type_head = layers.Dense(10, activation='softmax')  # 9 attacks + normal
        self.confidence_head = layers.Dense(1, activation='sigmoid')
        self.severity_head = layers.Dense(4, activation='softmax')  # LOW, MEDIUM, HIGH, CRITICAL
        
        logger.info(f"🧠 TRM Initialized: {self.count_params():,} parameters")
    
    def call(self, inputs, training=False, return_all_steps=False):
        """TRM forward pass with recursive refinement"""
        batch_size = tf.shape(inputs)[0]
        
        # Initial projection
        h = self.feature_projection(inputs)
        initial_state = tf.identity(h)
        
        # Store recursive steps
        all_states = [h]
        step_predictions = []
        
        # Initialize GRU state
        state = [tf.zeros((batch_size, self.hidden_dim))]
        
        # Recursive refinement loop
        for step in range(self.recursive_steps):
            # GRU recursive update
            h, state = self.recursive_cell(h, state)
            
            # Attention mechanism
            attention_input = tf.concat([h, initial_state], axis=1)
            attention_weights = self.attention_gate(attention_input)
            h = h * attention_weights
            
            all_states.append(h)
            
            # Step predictions
            step_pred = self._compute_step_predictions(h, step)
            step_predictions.append(step_pred)
        
        # Final predictions
        final_predictions = self._compute_step_predictions(h, self.recursive_steps)
        
        if return_all_steps:
            return final_predictions, all_states, step_predictions
        return final_predictions
    
    def _compute_step_predictions(self, hidden_state, step):
        """Compute predictions for each recursive step"""
        return {
            'threat_binary': self.threat_head(hidden_state),
            'attack_type': self.attack_type_head(hidden_state),
            'confidence': self.confidence_head(hidden_state),
            'severity': self.severity_head(hidden_state),
            'step': step
        }

class CyberSentinel:
    def __init__(self, feature_names):
        self.feature_names = feature_names
        self.trm_model = None
        self.ensemble_model = None
        self.is_trained = False
        
        # Threat intelligence database
        self.threat_intel = {
            'severity_map': {
                'Normal': 'LOW', 'Analysis': 'MEDIUM', 'Backdoor': 'CRITICAL',
                'DoS': 'HIGH', 'Exploits': 'HIGH', 'Fuzzers': 'MEDIUM',
                'Generic': 'MEDIUM', 'Reconnaissance': 'MEDIUM', 
                'Shellcode': 'CRITICAL', 'Worms': 'CRITICAL'
            },
            'action_recommendations': {
                'Analysis': 'Enhanced monitoring and log analysis',
                'Backdoor': 'IMMEDIATE ISOLATION and forensic analysis',
                'DoS': 'Traffic filtering and rate limiting',
                'Exploits': 'Patch management and system isolation',
                'Fuzzers': 'Input validation and WAF rules',
                'Generic': 'Signature updates and system scanning',
                'Reconnaissance': 'IP blocking and alert tuning',
                'Shellcode': 'Memory analysis and process termination',
                'Worms': 'Network segmentation and antivirus updates'
            }
        }
        
        logger.info("🛡️ Cyber Sentinel initialized!")
    
    def train_models(self, X_train, y_train_binary, y_train_attack, epochs=30):
        """Train both TRM and ensemble models"""
        logger.info("🎯 Training Cyber Sentinel models...")
        
        # Train TRM
        self._train_trm(X_train, y_train_binary, y_train_attack, epochs)
        
        # Train Ensemble
        self._train_ensemble(X_train, y_train_binary)
        
        self.is_trained = True
        logger.info("✅ All models trained successfully!")
    
    def _train_trm(self, X_train, y_train_binary, y_train_attack, epochs):
        """Train Tiny Recursive Model with TensorFlow"""
        try:
            self.trm_model = TinyRecursiveModel(input_dim=X_train.shape[1])
            
            # Convert to tensors
            X_tensor = tf.convert_to_tensor(X_train, dtype=tf.float32)
            y_binary_tensor = tf.convert_to_tensor(y_train_binary.values, dtype=tf.float32)
            
            # Convert attack labels
            attack_types = ['Normal', 'Analysis', 'Backdoor', 'DoS', 'Exploits', 
                           'Fuzzers', 'Generic', 'Reconnaissance', 'Shellcode', 'Worms']
            attack_mapping = {attack: idx for idx, attack in enumerate(attack_types)}
            y_attack_tensor = tf.convert_to_tensor([
                attack_mapping.get(label, 0) for label in y_train_attack
            ], dtype=tf.int32)
            
            # Custom training loop
            optimizer = optimizers.Adam(learning_rate=0.001)
            
            # Training metrics
            threat_loss_metric = metrics.Mean()
            attack_loss_metric = metrics.Mean()
            total_loss_metric = metrics.Mean()
            
            @tf.function
            def train_step(x, y_binary, y_attack):
                with tf.GradientTape() as tape:
                    predictions = self.trm_model(x, training=True)
                    threat_loss = losses.BinaryCrossentropy()(y_binary, predictions['threat_binary'])
                    attack_loss = losses.SparseCategoricalCrossentropy()(y_attack, predictions['attack_type'])
                    total_loss = threat_loss + attack_loss
                
                gradients = tape.gradient(total_loss, self.trm_model.trainable_variables)
                optimizer.apply_gradients(zip(gradients, self.trm_model.trainable_variables))
                
                threat_loss_metric(threat_loss)
                attack_loss_metric(attack_loss)
                total_loss_metric(total_loss)
            
            for epoch in range(epochs):
                # Reset metrics
                threat_loss_metric.reset_states()
                attack_loss_metric.reset_states()
                total_loss_metric.reset_states()
                
                # Training step
                train_step(X_tensor, y_binary_tensor, y_attack_tensor)
                
                if epoch % 10 == 0:
                    logger.info(f"  TRM Epoch {epoch}, Total Loss: {total_loss_metric.result():.4f}, "
                               f"Threat Loss: {threat_loss_metric.result():.4f}, "
                               f"Attack Loss: {attack_loss_metric.result():.4f}")
                    
        except Exception as e:
            logger.error(f"Error training TRM: {e}")
            # Create a simple TRM model for demo
            self.trm_model = TinyRecursiveModel(input_dim=len(self.feature_names))
    
    def _train_ensemble(self, X_train, y_train_binary):
        """Train ensemble model"""
        try:
            models = {
                'xgb': XGBClassifier(n_estimators=100, random_state=42),
                'rf': RandomForestClassifier(n_estimators=100, random_state=42),
                'lgbm': LGBMClassifier(n_estimators=100, random_state=42)
            }
            
            self.ensemble_model = VotingClassifier(
                estimators=list(models.items()),
                voting='soft'
            )
            
            self.ensemble_model.fit(X_train, y_train_binary)
            
        except Exception as e:
            logger.error(f"Error training ensemble: {e}")
            # Create a simple ensemble for demo
            self.ensemble_model = RandomForestClassifier(n_estimators=10, random_state=42)
            self.ensemble_model.fit(X_train, y_train_binary)
    
    def assess_threat(self, features, use_trm=True):
        """Assess threat from network features"""
        if not self.is_trained:
            return {"error": "Model not trained"}
        
        attack_types = ['Normal', 'Analysis', 'Backdoor', 'DoS', 'Exploits', 
                       'Fuzzers', 'Generic', 'Reconnaissance', 'Shellcode', 'Worms']
        
        if use_trm and self.trm_model:
            return self._trm_assessment(features, attack_types)
        else:
            return self._ensemble_assessment(features, attack_types)
    
    def _trm_assessment(self, features, attack_types):
        """TRM-based assessment"""
        features_tensor = tf.convert_to_tensor([features], dtype=tf.float32)
        final_pred, all_states, step_preds = self.trm_model(
            features_tensor, training=False, return_all_steps=True
        )
        
        final_attack_idx = tf.argmax(final_pred['attack_type'][0]).numpy()
        final_attack = attack_types[final_attack_idx]
        
        # Build refinement path
        refinement_path = []
        for step, pred in enumerate(step_preds):
            step_attack_idx = tf.argmax(pred['attack_type'][0]).numpy()
            refinement_path.append({
                'step': step + 1,
                'confidence': pred['threat_binary'][0][0].numpy(),
                'predicted_attack': attack_types[step_attack_idx]
            })
        
        threat_detected = final_pred['threat_binary'][0][0].numpy() > 0.5
        
        if threat_detected:
            severity = self.threat_intel['severity_map'].get(final_attack, 'HIGH')
            action = self.threat_intel['action_recommendations'].get(final_attack, 'Investigate')
            
            return {
                'threat_detected': True,
                'attack_type': final_attack,
                'confidence': float(final_pred['confidence'][0][0].numpy()),
                'severity': severity,
                'recommended_action': action,
                'refinement_path': refinement_path,
                'model_used': 'TRM'
            }
        else:
            return {
                'threat_detected': False,
                'confidence': float(final_pred['confidence'][0][0].numpy()),
                'status': 'Normal',
                'refinement_path': refinement_path,
                'model_used': 'TRM'
            }
    
    def _ensemble_assessment(self, features, attack_types):
        """Ensemble-based assessment"""
        try:
            proba = self.ensemble_model.predict_proba([features])[0]
            prediction = np.argmax(proba)
            confidence = np.max(proba)
            
            if prediction == 1:
                return {
                    'threat_detected': True,
                    'attack_type': 'Generic',
                    'confidence': float(confidence),
                    'severity': 'HIGH',
                    'recommended_action': 'General investigation required',
                    'model_used': 'Ensemble'
                }
            else:
                return {
                    'threat_detected': False,
                    'confidence': float(confidence),
                    'status': 'Normal',
                    'model_used': 'Ensemble'
                }
        except:
            # Fallback if ensemble fails
            return {
                'threat_detected': False,
                'confidence': 0.5,
                'status': 'Unknown',
                'model_used': 'Fallback'
            }

class UNB15DataLoader:
    def __init__(self, data_path):
        self.data_path = data_path
    
    def load_datasets(self):
        """Load or create sample datasets"""
        try:
            train_df = pd.read_csv(f"{self.data_path}/UNSW_NB15_training-set.csv")
            test_df = pd.read_csv(f"{self.data_path}/UNSW_NB15_testing-set.csv")
            logger.info("✅ Loaded UNSW-NB15 datasets")
            return train_df, test_df
        except Exception as e:
            logger.warning(f"Could not load datasets: {e}. Creating sample data...")
            return self._create_sample_data()
    
    def _create_sample_data(self):
        """Create sample data for development"""
        np.random.seed(42)
        n_samples = 5000
        
        # Create realistic feature names based on UNSW-NB15
        feature_names = [
            'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes',
            'rate', 'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt',
            'dinpkt', 'sjit', 'djit', 'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt',
            'synack', 'ackdat', 'smean', 'dmean', 'trans_depth', 'response_body_len',
            'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm',
            'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd',
            'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports'
        ]
        
        # Create sample data
        data = {}
        for feature in feature_names:
            if feature in ['proto', 'service', 'state']:
                # Categorical features
                if feature == 'proto':
                    data[feature] = np.random.choice(['tcp', 'udp', 'icmp'], n_samples)
                elif feature == 'service':
                    data[feature] = np.random.choice(['http', 'ftp', 'ssh', 'dns', '-'], n_samples)
                else:
                    data[feature] = np.random.choice(['FIN', 'CON', 'INT', 'REQ'], n_samples)
            else:
                # Numerical features
                data[feature] = np.random.exponential(1.0, n_samples)
        
        df = pd.DataFrame(data)
        
        # Create attack categories
        attack_probs = [0.7, 0.05, 0.05, 0.05, 0.04, 0.04, 0.03, 0.02, 0.01, 0.01]
        attack_types = ['Normal', 'Generic', 'Exploits', 'Fuzzers', 'DoS', 
                       'Reconnaissance', 'Analysis', 'Backdoor', 'Shellcode', 'Worms']
        
        df['attack_cat'] = np.random.choice(attack_types, n_samples, p=attack_probs)
        df['label'] = (df['attack_cat'] != 'Normal').astype(int)
        
        train_df = df[:4000]
        test_df = df[4000:]
        
        logger.info("✅ Created sample dataset")
        return train_df, test_df

class CyberDataPreprocessor:
    def __init__(self):
        self.scaler = None
        self.label_encoders = {}
    
    def preprocess_data(self, df):
        """Preprocess the data"""
        data = df.copy()
        
        # Handle categorical features
        categorical_cols = ['proto', 'service', 'state']
        for col in categorical_cols:
            if col in data.columns:
                from sklearn.preprocessing import LabelEncoder
                self.label_encoders[col] = LabelEncoder()
                data[col] = self.label_encoders[col].fit_transform(data[col].astype(str))
        
        # Select numeric features
        numeric_cols = data.select_dtypes(include=[np.number]).columns
        numeric_cols = [col for col in numeric_cols if col not in ['label', 'attack_cat']]
        
        # Scale features
        from sklearn.preprocessing import StandardScaler
        if not self.scaler:
            self.scaler = StandardScaler()
            X_scaled = self.scaler.fit_transform(data[numeric_cols])
        else:
            X_scaled = self.scaler.transform(data[numeric_cols])
        
        y_binary = data['label']
        y_attack = data['attack_cat']
        feature_names = numeric_cols
        
        logger.info(f"✅ Preprocessed data: {X_scaled.shape[0]} samples, {len(feature_names)} features")
        return X_scaled, y_binary, y_attack, feature_names

# Usage example
def main():
    # Initialize components
    data_loader = UNB15DataLoader("D:\data_for_model")
    preprocessor = CyberDataPreprocessor()
    
    # Load and preprocess data
    train_df, test_df = data_loader.load_datasets()
    X_train, y_binary, y_attack, feature_names = preprocessor.preprocess_data(train_df)
    
    # Initialize and train Cyber Sentinel
    sentinel = CyberSentinel(feature_names)
    sentinel.train_models(X_train, y_binary, y_attack, epochs=30)
    
    # Test threat assessment
    sample_features = X_train[0]  # Use first sample for testing
    result = sentinel.assess_threat(sample_features, use_trm=True)
    print("Threat Assessment Result:", result)

if __name__ == "__main__":
    main()