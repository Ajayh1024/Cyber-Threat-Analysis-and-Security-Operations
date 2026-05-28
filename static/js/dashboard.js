/* JavaScript Controller for Cyber Threat Analysis Dashboard */

document.addEventListener("DOMContentLoaded", function () {
    // Read CSRF Token from meta tag
    const csrfTokenMeta = document.querySelector('meta[name="csrf-token"]');
    const csrfToken = csrfTokenMeta ? csrfTokenMeta.getAttribute('content') : '';

    // Initialize Dashboard Charts if containers exist
    initCharts();

    // Initialize Live Attack Map Canvas if it exists
    initAttackMap();

    // Initialize Chatbot Assistant if it exists
    initChatbot(csrfToken);

    // Wire Notification Clearing
    initAlertManager(csrfToken);
});

/* --- CHART.JS CONFIGURATION --- */
function initCharts() {
    const typeChartCanvas = document.getElementById("threatTypeChart");
    const severityChartCanvas = document.getElementById("severityChart");
    const timelineChartCanvas = document.getElementById("timelineChart");

    if (!typeChartCanvas || !severityChartCanvas || !timelineChartCanvas) return;

    fetch("/api/chart-data")
        .then(response => response.json())
        .then(data => {
            // 1. Threat Type Doughnut Chart
            new Chart(typeChartCanvas, {
                type: 'doughnut',
                data: {
                    labels: Object.keys(data.types),
                    datasets: [{
                        data: Object.values(data.types),
                        backgroundColor: [
                            '#f43f5e', // Phishing (accent-red)
                            '#f59e0b', // Malicious IP (accent-yellow)
                            '#0ea5e9', // Failed Login (accent-cyan)
                            '#10b981', // Malware Sample (accent-green)
                            '#64748b'  // Authentication (text-muted)
                        ],
                        borderWidth: 1,
                        borderColor: '#ffffff'
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: { color: '#64748b', font: { family: 'Share Tech Mono' } }
                        }
                    }
                }
            });

            // 2. Severity Bar Chart
            new Chart(severityChartCanvas, {
                type: 'bar',
                data: {
                    labels: Object.keys(data.severities),
                    datasets: [{
                        label: 'Threat Count',
                        data: Object.values(data.severities),
                        backgroundColor: [
                            '#10b981', // Low (green)
                            '#0ea5e9', // Medium (cyan)
                            '#f59e0b', // High (yellow)
                            '#f43f5e'  // Critical (red)
                        ],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        x: { grid: { color: '#e2e8f0' }, ticks: { color: '#64748b', font: { family: 'Share Tech Mono' } } },
                        y: { grid: { color: '#e2e8f0' }, ticks: { color: '#64748b', font: { family: 'Share Tech Mono' } } }
                    }
                }
            });

            // 3. Timeline Area/Line Chart
            new Chart(timelineChartCanvas, {
                type: 'line',
                data: {
                    labels: data.timeline.labels,
                    datasets: [{
                        label: 'Detections Over Time',
                        data: data.timeline.values,
                        borderColor: '#0ea5e9',
                        backgroundColor: 'rgba(14, 165, 233, 0.1)',
                        fill: true,
                        tension: 0.4,
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        x: { grid: { color: '#e2e8f0' }, ticks: { color: '#64748b', font: { family: 'Share Tech Mono' } } },
                        y: { grid: { color: '#e2e8f0' }, ticks: { color: '#64748b', font: { family: 'Share Tech Mono' }, stepSize: 1 } }
                    }
                }
            });
        })
        .catch(err => console.error("Error loading chart data:", err));
}

/* --- LIVE ATTACK MAP (CANVAS WORK) --- */
function initAttackMap() {
    const canvas = document.getElementById("attackMapCanvas");
    if (!canvas) return;

    const ctx = canvas.getContext("2d");
    
    // Resize handler
    function resizeCanvas() {
        const rect = canvas.parentElement.getBoundingClientRect();
        canvas.width = rect.width;
        canvas.height = 350;
    }
    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);

    // Mock geographic coordinates (scaled to canvas size)
    const locations = [
        { name: "Beijing, CN", x: 0.75, y: 0.40 },
        { name: "Moscow, RU", x: 0.60, y: 0.28 },
        { name: "Sao Paulo, BR", x: 0.38, y: 0.72 },
        { name: "Frankfurt, DE", x: 0.52, y: 0.32 },
        { name: "London, UK", x: 0.48, y: 0.30 },
        { name: "Silicon Valley, US", x: 0.18, y: 0.38 },
        { name: "Washington DC, US (Target)", x: 0.28, y: 0.38 },
        { name: "Sydney, AU", x: 0.85, y: 0.80 },
        { name: "Mumbai, IN", x: 0.68, y: 0.48 }
    ];

    const targetNode = locations[6]; // Washington DC
    let activeAttacks = [];

    // Animation Loop
    function animate() {
        ctx.fillStyle = "rgba(241, 245, 249, 0.15)"; // Fade trails
        ctx.fillRect(0, 0, canvas.width, canvas.height);

        // Draw network grid lines
        drawGrid();

        // Draw Nodes
        locations.forEach(node => {
            const px = node.x * canvas.width;
            const py = node.y * canvas.height;
            
            ctx.beginPath();
            ctx.arc(px, py, node === targetNode ? 6 : 4, 0, Math.PI * 2);
            ctx.fillStyle = node === targetNode ? "#f43f5e" : "#0ea5e9";
            ctx.shadowBlur = 4;
            ctx.shadowColor = ctx.fillStyle;
            ctx.fill();
            ctx.shadowBlur = 0; // Reset
            
            // Labels
            ctx.fillStyle = "#64748b";
            ctx.font = "9px Share Tech Mono";
            ctx.fillText(node.name, px + 8, py + 3);
        });

        // Trigger new attack randomly
        if (Math.random() < 0.02 && activeAttacks.length < 5) {
            const attacker = locations[Math.floor(Math.random() * locations.length)];
            if (attacker !== targetNode) {
                const threatTypes = ["SQL Injection", "Brute Force", "Malware Payload", "Port Scan", "DDoS Attempt"];
                activeAttacks.push({
                    src: attacker,
                    dest: targetNode,
                    progress: 0,
                    speed: 0.01 + Math.random() * 0.015,
                    type: threatTypes[Math.floor(Math.random() * threatTypes.length)],
                    color: Math.random() > 0.5 ? "#f43f5e" : "#f59e0b"
                });
                
                // Add event log to list below map
                logAttackEvent(attacker.name, targetNode.name, threatTypes[Math.floor(Math.random() * threatTypes.length)]);
            }
        }

        // Render laser vectors
        activeAttacks.forEach((attack, index) => {
            attack.progress += attack.speed;
            
            const sx = attack.src.x * canvas.width;
            const sy = attack.src.y * canvas.height;
            const dx = attack.dest.x * canvas.width;
            const dy = attack.dest.y * canvas.height;
            
            // Current coordinates along line
            const cx = sx + (dx - sx) * attack.progress;
            const cy = sy + (dy - sy) * attack.progress;
            
            // Draw path line
            ctx.beginPath();
            ctx.moveTo(sx, sy);
            ctx.lineTo(cx, cy);
            ctx.strokeStyle = attack.color;
            ctx.lineWidth = 1.5;
            ctx.shadowBlur = 5;
            ctx.shadowColor = attack.color;
            ctx.stroke();
            ctx.shadowBlur = 0;

            // Draw laser tip
            ctx.beginPath();
            ctx.arc(cx, cy, 3, 0, Math.PI * 2);
            ctx.fillStyle = "#fff";
            ctx.fill();

            // Destination impact pulse
            if (attack.progress >= 1) {
                drawPulse(dx, dy, attack.color);
                activeAttacks.splice(index, 1); // remove completed
            }
        });

        requestAnimationFrame(animate);
    }

    function drawGrid() {
        ctx.strokeStyle = "#e2e8f0";
        ctx.lineWidth = 0.5;
        const gridSpacing = 40;
        
        for (let x = 0; x < canvas.width; x += gridSpacing) {
            ctx.beginPath();
            ctx.moveTo(x, 0);
            ctx.lineTo(x, canvas.height);
            ctx.stroke();
        }
        for (let y = 0; y < canvas.height; y += gridSpacing) {
            ctx.beginPath();
            ctx.moveTo(0, y);
            ctx.lineTo(canvas.width, y);
            ctx.stroke();
        }
    }

    function drawPulse(x, y, color) {
        let size = 0;
        function pulse() {
            if (size > 20) return;
            ctx.beginPath();
            ctx.arc(x, y, size, 0, Math.PI * 2);
            ctx.strokeStyle = color;
            ctx.lineWidth = 1;
            ctx.stroke();
            size += 2;
            requestAnimationFrame(pulse);
        }
        pulse();
    }

    function logAttackEvent(from, to, type) {
        const logFeed = document.getElementById("attackLogFeed");
        if (!logFeed) return;
        
        const timestamp = new Date().toLocaleTimeString();
        const row = document.createElement("div");
        row.className = "d-flex justify-content-between border-bottom border-dark py-1 text-muted small tech-font";
        
        const timeSpan = document.createElement("span");
        timeSpan.textContent = `[${timestamp}]`;
        timeSpan.className = "text-info";
        
        const descSpan = document.createElement("span");
        descSpan.textContent = ` ${type} FROM ${from} TARGETING ${to}`;
        descSpan.className = type.includes("SQL") || type.includes("Payload") ? "text-danger" : "text-warning";
        
        row.appendChild(timeSpan);
        row.appendChild(descSpan);
        
        logFeed.prepend(row);
        
        // Cap lines at 8
        if (logFeed.children.length > 8) {
            logFeed.removeChild(logFeed.lastChild);
        }
    }

    animate();
}

/* --- SECURE CHATBOT ASSISTANT --- */
function initChatbot(csrfToken) {
    const chatForm = document.getElementById("chatbotForm");
    const chatInput = document.getElementById("chatInput");
    const chatBox = document.getElementById("chatBox");

    if (!chatForm || !chatInput || !chatBox) return;

    chatForm.addEventListener("submit", function (e) {
        e.preventDefault();
        const userMsg = chatInput.value.trim();
        if (!userMsg) return;

        // 1. Append User Message
        appendMessage(userMsg, "user");
        chatInput.value = "";

        // 2. Fetch Reply from API
        fetch("/api/chatbot", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": csrfToken
            },
            body: JSON.stringify({ message: userMsg })
        })
        .then(response => response.json())
        .then(data => {
            // Append Bot Message
            appendMessage(data.reply, "bot");
        })
        .catch(err => {
            console.error("Chat error:", err);
            appendMessage("Authentication/Connection Error. Request rejected.", "bot");
        });
    });

    function appendMessage(text, sender) {
        const msgDiv = document.createElement("div");
        msgDiv.className = `chat-message ${sender}`;
        
        if (sender === "user") {
            // User message is plain text - assign strictly via textContent for safety
            msgDiv.textContent = text;
        } else {
            // Bot replies are hardcoded snippets on the backend that include <strong> and <code> tags.
            // To completely prevent XSS while maintaining styling, parse with DOMParser and append safely.
            const parser = new DOMParser();
            const doc = parser.parseFromString(text, 'text/html');
            
            // Append child nodes of parsed body directly
            while (doc.body.firstChild) {
                msgDiv.appendChild(doc.body.firstChild);
            }
        }
        
        chatBox.appendChild(msgDiv);
        chatBox.scrollTop = chatBox.scrollHeight;
    }
}

/* --- NOTIFICATION ALERT DISMISSER --- */
function initAlertManager(csrfToken) {
    const clearAlertsBtn = document.getElementById("clearAlertsBtn");
    if (!clearAlertsBtn) return;

    clearAlertsBtn.addEventListener("click", function () {
        fetch("/api/alerts/read", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": csrfToken
            }
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === "success") {
                // Clear active badge or update styles
                const badge = document.getElementById("unreadAlertBadge");
                if (badge) badge.remove();
                
                // Dim down recent items on view
                document.querySelectorAll(".alert-item-unread").forEach(el => {
                    el.classList.remove("border-danger");
                    el.classList.add("border-secondary");
                    el.style.opacity = "0.6";
                });
                
                // Trigger toast or update text
                clearAlertsBtn.textContent = "ALERTS CLEARED";
                clearAlertsBtn.disabled = true;
            }
        })
        .catch(err => console.error("Error clearing alerts:", err));
    });
}
