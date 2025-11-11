// Global variables
let socket = null;
let isConnected = false;

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    initializeSocket();
    loadDashboardStats();
    setInterval(loadDashboardStats, 5000); // Update stats every 5 seconds
});

// Socket.IO initialization
function initializeSocket() {
    socket = io();
    
    socket.on('connect', function() {
        console.log('Connected to server');
        isConnected = true;
        updateConnectionStatus(true);
        addActivity('Connected to Cyber Sentinel', 'info');
    });
    
    socket.on('disconnect', function() {
        console.log('Disconnected from server');
        isConnected = false;
        updateConnectionStatus(false);
        addActivity('Disconnected from server', 'info');
    });
    
    socket.on('status', function(data) {
        console.log('Status:', data);
        addActivity(data.message, 'info');
    });
    
    socket.on('threat_update', function(data) {
        console.log('Threat update:', data);
        handleThreatUpdate(data);
    });
    
    socket.on('sample_traffic', function(data) {
        console.log('Sample traffic:', data);
        handleSampleTraffic(data);
    });
    
    socket.on('error', function(data) {
        console.error('Socket error:', data);
        addActivity(`Error: ${data.message}`, 'threat');
    });
}

// Update connection status indicator
function updateConnectionStatus(connected) {
    const statusIndicator = document.getElementById('statusIndicator');
    const statusText = document.getElementById('statusText');
    const statusDot = statusIndicator.querySelector('.status-dot');
    
    if (connected) {
        statusDot.classList.add('connected');
        statusText.textContent = 'Connected';
        statusIndicator.style.background = 'rgba(0, 255, 136, 0.1)';
    } else {
        statusDot.classList.remove('connected');
        statusText.textContent = 'Disconnected';
        statusIndicator.style.background = 'rgba(255, 68, 68, 0.1)';
    }
}

// Load dashboard statistics
async function loadDashboardStats() {
    try {
        const response = await fetch('/api/stats');
        const stats = await response.json();
        
        // Update stats cards
        document.getElementById('totalDetections').textContent = stats.total_detections;
        document.getElementById('threatsDetected').textContent = stats.threats_detected;
        document.getElementById('normalTraffic').textContent = stats.normal_traffic;
        
        // Update system status
        const socketStatus = document.getElementById('socketStatus');
        const modelStatus = document.getElementById('modelStatus');
        
        if (stats.system_status === 'operational') {
            socketStatus.textContent = 'Connected';
            socketStatus.className = 'status-active';
            modelStatus.textContent = 'Active';
            modelStatus.className = 'status-active';
        } else {
            socketStatus.textContent = 'Disconnected';
            socketStatus.className = 'status-inactive';
            modelStatus.textContent = 'Inactive';
            modelStatus.className = 'status-inactive';
        }
        
        // Update recent activity
        updateRecentActivity(stats.recent_activity);
        
    } catch (error) {
        console.error('Error loading stats:', error);
    }
}

// Update recent activity feed
function updateRecentActivity(activities) {
    const activityFeed = document.getElementById('activityFeed');
    
    // Clear existing activities (keep the first info message if no activities)
    if (activities.length > 0) {
        activityFeed.innerHTML = '';
    }
    
    // Add new activities (show latest 5)
    activities.slice(-5).reverse().forEach(activity => {
        addActivityFromHistory(activity);
    });
}

// Add activity from history
function addActivityFromHistory(activity) {
    const result = activity.result;
    let message = '';
    let type = 'info';
    
    if (result.error) {
        message = `Error: ${result.error}`;
        type = 'threat';
    } else if (result.threat_detected) {
        message = `Threat detected: ${result.attack_type} from ${activity.source_ip}`;
        type = 'threat';
    } else {
        message = `Normal traffic from ${activity.source_ip} to ${activity.destination_ip}`;
        type = 'normal';
    }
    
    addActivity(message, type);
}

// Add activity message
function addActivity(message, type = 'info') {
    const activityFeed = document.getElementById('activityFeed');
    
    // Remove the initial placeholder if it exists
    const placeholder = activityFeed.querySelector('.empty-state');
    if (placeholder) {
        placeholder.remove();
    }
    
    const activityItem = document.createElement('div');
    activityItem.className = `activity-item ${type}`;
    
    const icon = type === 'threat' ? 'exclamation-triangle' : 
                 type === 'normal' ? 'check-circle' : 'info-circle';
    
    activityItem.innerHTML = `
        <i class="fas fa-${icon}"></i>
        <span>${message}</span>
    `;
    
    activityFeed.appendChild(activityItem);
    activityFeed.scrollTop = activityFeed.scrollHeight;
}

// Test threat detection
async function testDetection() {
    try {
        const testData = {
            srcip: '192.168.1.100',
            dstip: '10.0.1.50',
            src_port: 54321,
            dst_port: 80,
            protocol: 'tcp',
            packet_size: 1500,
            duration: 5.5,
            flags: 24
        };
        
        const response = await fetch('/api/detect', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(testData)
        });
        
        const result = await response.json();
        
        if (result.error) {
            alert(`Error: ${result.error}`);
        } else {
            addActivity(`Test detection: ${result.threat_detected ? 'THREAT' : 'NORMAL'} - ${result.attack_type || 'Normal'}`, 
                       result.threat_detected ? 'threat' : 'normal');
        }
        
    } catch (error) {
        console.error('Error testing detection:', error);
        alert('Error testing detection');
    }
}

// Show system info modal
function showSystemInfo() {
    document.getElementById('systemModal').style.display = 'block';
    document.getElementById('lastUpdate').textContent = new Date().toLocaleString();
}

// Close modal
function closeModal(modalId) {
    document.getElementById(modalId).style.display = 'none';
}

// Handle threat update from WebSocket
function handleThreatUpdate(data) {
    // This will be implemented in detection.js
    if (typeof handleThreatUpdateDetection === 'function') {
        handleThreatUpdateDetection(data);
    }
}

// Handle sample traffic from WebSocket
function handleSampleTraffic(data) {
    // This will be implemented in detection.js
    if (typeof handleSampleTrafficDetection === 'function') {
        handleSampleTrafficDetection(data);
    }
}

// Close modals when clicking outside
window.onclick = function(event) {
    const modals = document.getElementsByClassName('modal');
    for (let modal of modals) {
        if (event.target == modal) {
            modal.style.display = 'none';
        }
    }
}

// Utility function to format timestamp
function formatTimestamp(timestamp) {
    const date = new Date(timestamp);
    return date.toLocaleString();
}

// Utility function to format confidence
function formatConfidence(confidence) {
    return (confidence * 100).toFixed(1) + '%';
}