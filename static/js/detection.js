// Detection page specific functionality
let isMonitoring = false;
let trafficCount = 0;
let threatCount = 0;

// Initialize detection page
document.addEventListener('DOMContentLoaded', function() {
    console.log('Detection page initialized');
});

// Start monitoring
function startMonitoring() {
    isMonitoring = true;
    document.getElementById('startMonitoring').disabled = true;
    document.getElementById('stopMonitoring').disabled = false;
    
    addTrafficMessage('Monitoring started - listening for network traffic...', 'info');
    addThreatMessage('Threat detection activated. Analyzing incoming traffic...', 'info');
}

// Stop monitoring
function stopMonitoring() {
    isMonitoring = false;
    document.getElementById('startMonitoring').disabled = false;
    document.getElementById('stopMonitoring').disabled = true;
    
    addTrafficMessage('Monitoring stopped.', 'info');
    addThreatMessage('Threat detection paused.', 'info');
}

// Test threat detection
function testThreat() {
    if (!isMonitoring) {
        alert('Please start monitoring first');
        return;
    }
    
    // Generate a test threat
    const testThreatData = {
        srcip: '192.168.1.666', // Suspicious IP
        dstip: '10.0.1.100',
        src_port: 6666, // Suspicious port
        dst_port: 22, // SSH port
        protocol: 'tcp',
        packet_size: 1500, // Large packets
        duration: 8.5, // Long duration
        flags: 2 // SYN flood
    };
    
    // Send via WebSocket
    if (socket) {
        socket.emit('realtime_detection', testThreatData);
    }
}

// Handle sample traffic from WebSocket
function handleSampleTrafficDetection(data) {
    if (!isMonitoring) return;
    
    trafficCount++;
    addTrafficItem(data);
}

// Handle threat update from WebSocket
function handleThreatUpdateDetection(data) {
    if (!isMonitoring) return;
    
    const result = data.result;
    
    if (result.error) {
        addThreatMessage(`Error: ${result.error}`, 'error');
        return;
    }
    
    if (result.threat_detected) {
        threatCount++;
        addThreatItem(data);
        
        // Show reasoning panel for threats
        if (result.refinement_path) {
            showReasoningPanel(result);
        }
    } else {
        addThreatMessage(`Normal traffic from ${data.data.srcip} to ${data.data.dstip}`, 'normal');
    }
}

// Add traffic item to feed
function addTrafficItem(trafficData) {
    const trafficFeed = document.getElementById('trafficFeed');
    
    // Remove empty state if present
    const emptyState = trafficFeed.querySelector('.empty-state');
    if (emptyState) {
        emptyState.remove();
    }
    
    const trafficItem = document.createElement('div');
    trafficItem.className = 'traffic-item';
    
    // Check for suspicious patterns
    const isSuspicious = trafficData.packet_size > 1000 || trafficData.duration > 5;
    if (isSuspicious) {
        trafficItem.classList.add('suspicious');
    }
    
    trafficItem.innerHTML = `
        <div class="traffic-header">
            <span class="traffic-ip">${trafficData.srcip} → ${trafficData.dstip}</span>
            <span class="traffic-protocol">${trafficData.protocol.toUpperCase()}</span>
        </div>
        <div class="traffic-details">
            <div>Ports: ${trafficData.src_port} → ${trafficData.dst_port}</div>
            <div>Size: ${trafficData.packet_size} bytes</div>
            <div>Duration: ${trafficData.duration.toFixed(2)}s</div>
            <div>Flags: 0x${trafficData.flags.toString(16)}</div>
        </div>
    `;
    
    trafficFeed.appendChild(trafficItem);
    trafficFeed.scrollTop = trafficFeed.scrollHeight;
    
    // Keep only last 50 items
    const items = trafficFeed.querySelectorAll('.traffic-item');
    if (items.length > 50) {
        items[0].remove();
    }
}

// Add threat item to analysis
function addThreatItem(threatData) {
    const threatAnalysis = document.getElementById('threatAnalysis');
    const result = threatData.result;
    
    // Remove empty state if present
    const emptyState = threatAnalysis.querySelector('.empty-state');
    if (emptyState) {
        emptyState.remove();
    }
    
    const threatItem = document.createElement('div');
    threatItem.className = `threat-item ${result.threat_detected ? '' : 'normal'}`;
    
    const severityClass = `severity-${result.severity.toLowerCase()}`;
    
    threatItem.innerHTML = `
        <div class="threat-header">
            <span class="threat-type">${result.attack_type}</span>
            <span class="threat-confidence">${formatConfidence(result.confidence)}</span>
        </div>
        <div class="threat-details">
            <span class="threat-severity ${severityClass}">${result.severity}</span>
            <span>From: ${threatData.data.srcip} → ${threatData.data.dstip}</span>
        </div>
        <div class="threat-recommendation">
            <strong>Action:</strong> ${result.recommended_action}
        </div>
        <div class="threat-actions">
            <button class="btn btn-secondary" onclick="viewThreatDetails(this)">
                <i class="fas fa-search"></i> Details
            </button>
            <button class="btn btn-primary" onclick="takeAction('${result.attack_type}')">
                <i class="fas fa-shield-alt"></i> Mitigate
            </button>
        </div>
    `;
    
    // Store the full data for details view
    threatItem.dataset.threatData = JSON.stringify(threatData);
    
    threatAnalysis.appendChild(threatItem);
    threatAnalysis.scrollTop = threatAnalysis.scrollHeight;
    
    // Keep only last 20 items
    const items = threatAnalysis.querySelectorAll('.threat-item');
    if (items.length > 20) {
        items[0].remove();
    }
}

// Add message to traffic feed
function addTrafficMessage(message, type = 'info') {
    const trafficFeed = document.getElementById('trafficFeed');
    
    const messageItem = document.createElement('div');
    messageItem.className = `traffic-item ${type === 'info' ? '' : 'suspicious'}`;
    messageItem.innerHTML = `
        <div class="traffic-header">
            <span><i class="fas fa-${type === 'info' ? 'info-circle' : 'exclamation-triangle'}"></i> ${message}</span>
        </div>
    `;
    
    trafficFeed.appendChild(messageItem);
    trafficFeed.scrollTop = trafficFeed.scrollHeight;
}

// Add message to threat analysis
function addThreatMessage(message, type = 'info') {
    const threatAnalysis = document.getElementById('threatAnalysis');
    
    // Remove empty state if present
    const emptyState = threatAnalysis.querySelector('.empty-state');
    if (emptyState) {
        emptyState.remove();
    }
    
    const messageItem = document.createElement('div');
    messageItem.className = `threat-item ${type === 'normal' ? 'normal' : ''}`;
    messageItem.innerHTML = `
        <div class="threat-header">
            <span><i class="fas fa-${type === 'info' ? 'info-circle' : 
                                  type === 'normal' ? 'check-circle' : 
                                  'exclamation-triangle'}"></i> ${message}</span>
        </div>
    `;
    
    threatAnalysis.appendChild(messageItem);
    threatAnalysis.scrollTop = threatAnalysis.scrollHeight;
}

// Show TRM reasoning panel
function showReasoningPanel(threatResult) {
    const reasoningPanel = document.getElementById('reasoningPanel');
    const reasoningContent = document.getElementById('reasoningContent');
    
    reasoningPanel.style.display = 'block';
    reasoningContent.innerHTML = '';
    
    if (!threatResult.refinement_path) {
        reasoningContent.innerHTML = '<p>No reasoning data available.</p>';
        return;
    }
    
    threatResult.refinement_path.forEach(step => {
        const stepElement = document.createElement('div');
        stepElement.className = 'reasoning-step';
        
        stepElement.innerHTML = `
            <div class="step-header">
                <span class="step-number">Step ${step.step}</span>
                <span class="step-confidence">${formatConfidence(step.confidence)}</span>
            </div>
            <div class="step-prediction">
                <strong>Prediction:</strong> ${step.predicted_attack}
            </div>
        `;
        
        reasoningContent.appendChild(stepElement);
    });
    
    // Add final decision
    const finalStep = document.createElement('div');
    finalStep.className = 'reasoning-step';
    finalStep.style.background = 'rgba(0, 212, 255, 0.1)';
    finalStep.style.borderLeftColor = '#00ff88';
    
    finalStep.innerHTML = `
        <div class="step-header">
            <span class="step-number">🎯 Final Decision</span>
            <span class="step-confidence">${formatConfidence(threatResult.confidence)}</span>
        </div>
        <div class="step-prediction">
            <strong>Attack Type:</strong> ${threatResult.attack_type}<br>
            <strong>Severity:</strong> ${threatResult.severity}<br>
            <strong>Model:</strong> ${threatResult.model_used}
        </div>
    `;
    
    reasoningContent.appendChild(finalStep);
}

// View threat details
function viewThreatDetails(button) {
    const threatItem = button.closest('.threat-item');
    const threatData = JSON.parse(threatItem.dataset.threatData);
    
    // For now, just log the data
    console.log('Threat details:', threatData);
    alert(`Threat Details:\nAttack: ${threatData.result.attack_type}\nSeverity: ${threatData.result.severity}\nConfidence: ${formatConfidence(threatData.result.confidence)}`);
}

// Take mitigation action
function takeAction(attackType) {
    const actions = {
        'DoS': 'Blocking source IP and enabling rate limiting...',
        'Backdoor': 'Isolating system and initiating forensic analysis...',
        'Exploits': 'Patching vulnerable services and blocking exploit patterns...',
        'Reconnaissance': 'Blocking scanning IPs and implementing honeypot...',
        'Generic': 'Executing general threat mitigation procedures...'
    };
    
    const action = actions[attackType] || 'Executing standard mitigation procedures...';
    
    addThreatMessage(`🛡️ Mitigation: ${action}`, 'info');
    
    // Simulate action completion
    setTimeout(() => {
        addThreatMessage(`✅ Mitigation completed for ${attackType}`, 'normal');
    }, 2000);
}