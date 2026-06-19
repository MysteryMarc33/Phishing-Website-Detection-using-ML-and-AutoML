document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("analysis-form");
    const urlInput = document.getElementById("url-input");
    const submitBtn = document.getElementById("submit-btn");
    const btnText = submitBtn.querySelector(".btn-text");
    const spinner = submitBtn.querySelector(".spinner");
    
    const resultsCard = document.getElementById("results-card");
    const displayUrl = document.getElementById("display-url");
    const statusBadge = document.getElementById("result-status-badge");
    const confidencePercentage = document.getElementById("confidence-percentage");
    const gaugeFill = document.getElementById("gauge-fill");
    const featuresList = document.getElementById("features-list");
    
    // Feature metadata for user-friendly UI display
    const featureMeta = {
        "Have_IP": {
            name: "IP Address Check",
            safeDesc: "Standard domain name used",
            warnDesc: "Raw IP address used in domain",
            invert: false
        },
        "Have_At": {
            name: "@ Symbol Check",
            safeDesc: "No @ symbol found",
            warnDesc: "@ symbol detected in URL",
            invert: false
        },
        "URL_Length": {
            name: "URL Length Check",
            safeDesc: "URL length is normal",
            warnDesc: "Unusually long URL (>= 54 chars)",
            invert: false
        },
        "URL_Depth": {
            name: "Folder Depth",
            safeDesc: "Standard folder structure",
            warnDesc: "Deep directory path",
            customDesc: (val) => `Directory depth: ${val} levels`,
            isNumeric: true,
            threshold: 4
        },
        "Redirection": {
            name: "Redirect Token Check",
            safeDesc: "No redirection tokens present",
            warnDesc: "Redirection token (//) found in path",
            invert: false
        },
        "https_Domain": {
            name: "HTTPS Protocol Mimic",
            safeDesc: "Protocol name not in domain",
            warnDesc: "'https' keyword found inside domain",
            invert: false
        },
        "TinyURL": {
            name: "Shortener Service Check",
            safeDesc: "Standard domain used",
            warnDesc: "URL shortening service detected",
            invert: false
        },
        "Prefix/Suffix": {
            name: "Domain hyphen check",
            safeDesc: "No prefix/suffix hyphens",
            warnDesc: "Hyphen (-) found in domain name",
            invert: false
        },
        "DNS_Record": {
            name: "DNS Resolution",
            safeDesc: "Domain successfully resolved",
            warnDesc: "No valid DNS record found",
            invert: false
        },
        "Web_Traffic": {
            name: "Web Traffic Check",
            safeDesc: "Ranked in top website databases",
            warnDesc: "Very low or unranked traffic profile",
            invert: false
        },
        "Domain_Age": {
            name: "Domain Registration Age",
            safeDesc: "Domain registered >= 6 months ago",
            warnDesc: "Newly registered domain (< 6 months)",
            invert: false
        },
        "Domain_End": {
            name: "Domain Expiration Age",
            safeDesc: "Domain active for >= 6 months",
            warnDesc: "Domain expiring soon (< 6 months)",
            invert: false
        },
        "iFrame": {
            name: "Hidden Frames Check",
            safeDesc: "No frame injection tags",
            warnDesc: "iframe HTML tags found in code",
            invert: false
        },
        "Mouse_Over": {
            name: "Status Bar Override",
            safeDesc: "No status bar overrides",
            warnDesc: "MouseOver scripts manipulate status bar",
            invert: false
        },
        "Right_Click": {
            name: "Right-Click Restrictions",
            safeDesc: "Standard right-click actions allowed",
            warnDesc: "Right-click disabled by page scripts",
            invert: true // 1 is safe (normal), 0 is warning (disabled)
        },
        "Web_Forwards": {
            name: "Redirect Traversal",
            safeDesc: "Direct or low redirect routing",
            warnDesc: "Multiple redirects (> 4 hops)",
            invert: false
        }
    };

    // Form submit handler
    form.addEventListener("submit", (e) => {
        e.preventDefault();
        analyzeUrl(urlInput.value);
    });

    // Example buttons handler
    document.querySelectorAll(".example-link").forEach(btn => {
        btn.addEventListener("click", () => {
            const url = btn.getAttribute("data-url");
            urlInput.value = url;
            analyzeUrl(url);
        });
    });

    function analyzeUrl(url) {
        // Toggle loading UI
        submitBtn.disabled = true;
        btnText.classList.add("hidden");
        spinner.classList.remove("hidden");
        resultsCard.classList.add("hidden");
        
        fetch("/predict", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url: url })
        })
        .then(response => {
            if (!response.ok) {
                return response.json().then(err => { throw new Error(err.error || "Server error"); });
            }
            return response.json();
        })
        .then(data => {
            renderResults(data);
        })
        .catch(err => {
            alert(`Error: ${err.message}`);
        })
        .finally(() => {
            // Restore button UI
            submitBtn.disabled = false;
            btnText.classList.remove("hidden");
            spinner.classList.add("hidden");
        });
    }

    function renderResults(data) {
        // 1. Show results block
        resultsCard.classList.remove("hidden");
        
        // 2. Set displayed URL
        displayUrl.textContent = data.url;
        
        // 3. Set badge class and content
        statusBadge.className = "badge " + data.result.toLowerCase();
        statusBadge.textContent = data.result;
        
        // 4. Update circular gauge
        const conf = data.confidence;
        confidencePercentage.textContent = `${Math.round(conf)}%`;
        
        // Gauge circumference is ~283 (2 * pi * r where r=45)
        const offset = 283 - (283 * conf) / 100;
        gaugeFill.style.strokeDashoffset = offset;
        
        // Update gauge container class for coloring
        const gaugeContainer = document.querySelector(".gauge-wrapper").parentNode.parentNode;
        gaugeContainer.className = "confidence-container " + data.result.toLowerCase();
        
        // 5. Render extracted features checklist
        featuresList.innerHTML = "";
        
        Object.keys(data.features).forEach(featureKey => {
            const val = data.features[featureKey];
            const meta = featureMeta[featureKey];
            if (!meta) return;
            
            let isWarning = false;
            let description = "";
            
            if (meta.isNumeric) {
                isWarning = val >= meta.threshold;
                description = meta.customDesc(val);
            } else {
                if (meta.invert) {
                    isWarning = val === 0;
                } else {
                    isWarning = val === 1;
                }
                description = isWarning ? meta.warnDesc : meta.safeDesc;
            }
            
            const itemClass = isWarning ? "status-warning" : "status-safe";
            const icon = isWarning ? "⚠️" : "✓";
            
            const featureElement = document.createElement("div");
            featureElement.className = `feature-item ${itemClass}`;
            featureElement.innerHTML = `
                <div class="feature-indicator">${icon}</div>
                <div class="feature-info">
                    <div class="feature-name">${meta.name}</div>
                    <div class="feature-desc">${description}</div>
                </div>
            `;
            
            featuresList.appendChild(featureElement);
        });
        
        // Scroll to results card
        resultsCard.scrollIntoView({ behavior: "smooth" });
    }
});
