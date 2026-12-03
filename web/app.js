// ── Tab Switching ─────────────────────────────────────────────────────────────
function showTab(name) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  event.currentTarget.classList.add('active');
  if (name === 'dashboard') {
    loadDashboard();
    clearInterval(_dashInterval);
    _dashInterval = setInterval(loadDashboard, 10000);
  } else {
    clearInterval(_dashInterval);
    _dashInterval = null;
  }
}

// ── Security Level Selection ──────────────────────────────────────────────────
document.querySelectorAll('.security-option').forEach(opt => {
  opt.addEventListener('click', () => {
    document.querySelectorAll('.security-option').forEach(o => o.classList.remove('selected'));
    opt.classList.add('selected');
  });
});

// ── KM Status Polling ─────────────────────────────────────────────────────────
async function checkKMStatus() {
  try {
    const res = await fetch('/api/v1/km/status');
    const data = await res.json();
    const dot = document.getElementById('kmDot');
    const text = document.getElementById('kmText');
    if (data.status === 'operational') {
      dot.className = 'km-dot online';
      text.textContent = `KM Online · ${data.available_keys} keys`;
    } else {
      dot.className = 'km-dot offline';
      text.textContent = 'KM Offline';
    }
  } catch {
    document.getElementById('kmDot').className = 'km-dot offline';
    document.getElementById('kmText').textContent = 'KM Error';
  }
}
checkKMStatus();
setInterval(checkKMStatus, 10000);

// ── Send Email ────────────────────────────────────────────────────────────────
async function sendEmail() {
  const senderEmail = document.getElementById('senderEmail').value.trim();
  const appPassword = document.getElementById('appPassword').value.trim();
  const recipient = document.getElementById('recipient').value.trim();
  const subject = document.getElementById('subject').value.trim();
  const message = document.getElementById('message').value.trim();
  const secLevel = document.querySelector('input[name="secLevel"]:checked').value;

  if (!senderEmail || !appPassword || !recipient || !subject || !message) {
    showResult('error', ' Please fill in all fields.');
    return;
  }

  const btn = document.getElementById('sendBtn');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Encrypting & Sending...';

  try {
    const res = await fetch('/api/v1/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sender_email: senderEmail, app_password: appPassword, recipient, subject, message, security_level: secLevel }),
    });
    const data = await res.json();

    if (data.success) {
      showResult('success', buildSuccessHTML(data));
    } else {
      showResult('error', `<p class="result-title"> Error</p><p>${escHtml(data.message)}</p>`);
    }
  } catch (e) {
    showToast('🔌 Server unreachable. Is the web server running? (' + e.message + ')', 'error', 6000);
  } finally {
    btn.disabled = false;
    btn.innerHTML = 'Send Secure Email';
  }
}

function buildSuccessHTML(data) {
  return `
    <p class="result-title"> Email Sent Successfully!</p>
    <p style="font-size:0.85rem;color:var(--text-muted);margin-bottom:14px;">${escHtml(data.message)}</p>
    <div class="detail-row"><span class="detail-label">Security Level:</span><span>${escHtml(data.security_level)}</span></div>
    <div class="detail-row"><span class="detail-label">Algorithm:</span><span>${escHtml(data.algorithm)}</span></div>
    <div class="detail-row"><span class="detail-label">Key ID:</span><span style="font-family:monospace;font-size:0.78rem">${escHtml(data.key_id)}</span></div>
    <p style="margin-top:14px;font-size:0.82rem;font-weight:600;color:var(--primary-light);"> Encryption Key (click to copy — save this!):</p>
    <div class="key-box" onclick="copyKey(this, '${escHtml(data.key_hex)}')">${escHtml(data.key_hex)}</div>
    <p class="copy-hint"> Share this key securely with your recipient to allow decryption.</p>
  `;
}

async function copyKey(el, key) {
  try {
    await navigator.clipboard.writeText(key);
    const orig = el.textContent;
    el.textContent = ' Copied!';
    setTimeout(() => el.textContent = orig, 2000);
  } catch {
    el.textContent = 'Copy manually';
  }
}

function showResult(type, html) {
  const panel = document.getElementById('resultPanel');
  panel.style.display = 'block';
  panel.className = 'result-panel ' + type;
  document.getElementById('resultContent').innerHTML = html;
  panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ── Decrypt ───────────────────────────────────────────────────────────────────
async function decryptEmail() {
  const body = document.getElementById('encryptedBody').value.trim();
  const keyHex = document.getElementById('decryptKey').value.trim();

  if (!body || !keyHex) {
    showDecryptResult('error', ' Please provide both the email body and encryption key.');
    return;
  }

  try {
    const res = await fetch('/api/v1/decrypt', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email_body: body, key_hex: keyHex }),
    });
    const data = await res.json();

    if (data.success) {
      showDecryptResult('success', `
        <p class="result-title"> Decryption Successful!</p>
        <div class="detail-row"><span class="detail-label">Security Level:</span><span>${escHtml(data.security_level)}</span></div>
        <p style="margin-top:12px;font-size:0.82rem;font-weight:600;color:var(--primary-light);">📧 Decrypted Message:</p>
        <div class="key-box" style="color:var(--text);font-family:inherit;word-break:normal;white-space:pre-wrap">${escHtml(data.plaintext)}</div>
      `);
    } else {
      showDecryptResult('error', `<p class="result-title">❌ Decryption Failed</p><p>${escHtml(data.message)}</p>`);
    }
  } catch (e) {
    showToast('🔌 Server unreachable. Is the web server running? (' + e.message + ')', 'error', 6000);
  }
}

function showDecryptResult(type, html) {
  const panel = document.getElementById('decryptResult');
  panel.style.display = 'block';
  panel.className = 'result-panel ' + type;
  document.getElementById('decryptContent').innerHTML = html;
}

// ── Inbox ─────────────────────────────────────────────────────────────────────
async function fetchInbox() {
  const email = document.getElementById('inboxEmail').value.trim();
  const password = document.getElementById('inboxPassword').value.trim();

  if (!email || !password) {
    showToast('Please enter your Gmail address and App Password.', 'error');
    return;
  }

  const list = document.getElementById('inboxList');
  list.innerHTML = '<div class="loading"><span class="spinner"></span> Fetching inbox...</div>';

  try {
    const res = await fetch('/api/v1/inbox', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, app_password: password }),
    });
    const data = await res.json();

    if (!data.success) {
      list.innerHTML = `<div class="result-panel error"><p>${escHtml(data.message)}</p></div>`;
      showToast(data.message, 'error');
      return;
    }

    if (!data.emails.length) {
      list.innerHTML = '<div class="loading">No emails found.</div>';
      return;
    }

    list.innerHTML = data.emails.map(em => `
      <div class="inbox-item ${em.is_qumail ? 'qumail' : ''}">
        <div class="inbox-subject">
          ${escHtml(em.subject)}
          ${em.is_qumail ? '<span class="inbox-badge"> QuMail</span>' : ''}
        </div>
        <div class="inbox-from">From: ${escHtml(em.from)}</div>
      </div>
    `).join('');
  } catch (e) {
    list.innerHTML = `<div class="result-panel error"><p>${e.message}</p></div>`;
  }
}

// ── Util ──────────────────────────────────────────────────────────────────────
function escHtml(str) {
  if (!str) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// ── Toast Notification System ─────────────────────────────────────────────────
function showToast(message, type = 'info', duration = 4000) {
  const container = document.getElementById('toast-container') || _createToastContainer();
  const toast = document.createElement('div');
  const icons = { success: '✅', error: '🔴', warning: '⚠️', info: 'ℹ️' };
  toast.className = `toast toast-${type}`;
  toast.innerHTML = `<span class="toast-icon">${icons[type] || 'ℹ️'}</span><span class="toast-msg">${escHtml(message)}</span><button class="toast-close" onclick="this.parentElement.remove()">✕</button>`;
  container.appendChild(toast);
  // Trigger animation
  requestAnimationFrame(() => toast.classList.add('toast-visible'));
  // Auto-dismiss
  setTimeout(() => {
    toast.classList.remove('toast-visible');
    setTimeout(() => toast.remove(), 350);
  }, duration);
}

function _createToastContainer() {
  const el = document.createElement('div');
  el.id = 'toast-container';
  document.body.appendChild(el);
  return el;
}

// ── Enhanced error display helpers ────────────────────────────────────────────
function showStructuredError(panelFn, title, lines) {
  const listItems = lines.map(l => `<li>${escHtml(l)}</li>`).join('');
  panelFn('error', `
    <p class="result-title">${escHtml(title)}</p>
    <ul style="margin-top:10px;padding-left:18px;font-size:0.84rem;color:var(--text-muted);line-height:1.8">${listItems}</ul>
  `);
}

// ── Dashboard ─────────────────────────────────────────────────────────────────
let _dashInterval = null;

async function loadDashboard() {
  try {
    const res = await fetch('/api/v1/stats');
    const d = await res.json();

    // Uptime
    document.getElementById('dashUptime').textContent = `⏱ Server Uptime: ${d.uptime}`;

    // Helper: update a stat card
    function updateCard(pctEl, subEl, barEl, stats, label) {
      const pct = stats.error_pct;
      const isDanger = pct >= 50;
      pctEl.textContent = stats.total === 0 ? '—' : `${pct}%`;
      pctEl.className = 'dash-value' + (isDanger ? ' danger' : '');
      subEl.textContent = `${stats.success} ok / ${stats.failure} failed (${stats.total} total)`;
      barEl.style.width = `${Math.min(pct, 100)}%`;
      barEl.className = 'dash-bar-fill' + (isDanger ? ' danger' : '');
    }

    updateCard(
      document.getElementById('dashSendPct'),
      document.getElementById('dashSendSub'),
      document.getElementById('dashSendBar'),
      d.sends, 'Send'
    );
    updateCard(
      document.getElementById('dashDecryptPct'),
      document.getElementById('dashDecryptSub'),
      document.getElementById('dashDecryptBar'),
      d.decrypts, 'Decrypt'
    );
    updateCard(
      document.getElementById('dashOverallPct'),
      document.getElementById('dashOverallSub'),
      document.getElementById('dashOverallBar'),
      d.overall, 'Overall'
    );

    // Error log
    const log = document.getElementById('dashErrorLog');
    if (!d.recent_errors || d.recent_errors.length === 0) {
      log.innerHTML = '<div class="dash-no-errors">✅ No errors yet — looking good!</div>';
    } else {
      log.innerHTML = d.recent_errors.map(e => `
        <div class="dash-error-row">
          <span class="dash-error-time">${escHtml(e.timestamp)}</span>
          <span class="dash-error-op">${escHtml(e.op)}</span>
          <span class="dash-error-msg">${escHtml(e.message)}</span>
        </div>
      `).join('');
    }
  } catch (err) {
    document.getElementById('dashUptime').textContent = ' Could not reach server: ' + err.message;
  }
}

// ── Quantum UI Enhancements ───────────────────────────────────────────────────

function initParticles() {
  const canvas = document.createElement('canvas');
  canvas.id = 'quantum-particles';
  Object.assign(canvas.style, {
    position: 'fixed',
    top: '0', left: '0',
    width: '100vw', height: '100vh',
    pointerEvents: 'none',
    zIndex: '0',
    opacity: '0.6'
  });
  document.body.prepend(canvas);

  const ctx = canvas.getContext('2d');
  let width, height, particles;

  function resize() {
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
  }
  window.addEventListener('resize', resize);
  resize();

  class Particle {
    constructor() {
      this.x = Math.random() * width;
      this.y = Math.random() * height;
      this.vx = (Math.random() - 0.5) * 0.5;
      this.vy = (Math.random() - 0.5) * 0.5;
      this.radius = Math.random() * 1.5 + 0.5;
    }
    update() {
      this.x += this.vx;
      this.y += this.vy;
      if (this.x < 0 || this.x > width) this.vx *= -1;
      if (this.y < 0 || this.y > height) this.vy *= -1;
    }
    draw() {
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(167, 139, 250, 0.5)';
      ctx.fill();
    }
  }

  particles = Array.from({ length: 60 }, () => new Particle());

  function animate() {
    ctx.clearRect(0, 0, width, height);

    // Update & draw particles
    particles.forEach(p => { p.update(); p.draw(); });

    // Draw connecting lines
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 120) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(167, 139, 250, ${0.15 - dist / 800})`;
          ctx.lineWidth = 0.5;
          ctx.stroke();
        }
      }
    }
    requestAnimationFrame(animate);
  }
  animate();
}

function initInteractions() {
  // Global Mouse Glow
  const glow = document.createElement('div');
  glow.className = 'mouse-glow';
  Object.assign(glow.style, {
    position: 'fixed',
    width: '500px',
    height: '500px',
    background: 'radial-gradient(circle, rgba(63, 10, 155, 0.12) 0%, transparent 60%)',
    borderRadius: '50%',
    pointerEvents: 'none',
    transform: 'translate(-50%, -50%)',
    zIndex: '1',
    transition: 'opacity 0.4s ease',
    opacity: '0'
  });
  document.body.appendChild(glow);

  let targetX = window.innerWidth / 2, targetY = window.innerHeight / 2;
  let glowX = targetX, glowY = targetY;

  document.addEventListener('mousemove', (e) => {
    targetX = e.clientX;
    targetY = e.clientY;
    glow.style.opacity = '1';
  });
  document.addEventListener('mouseleave', () => { glow.style.opacity = '0'; });

  function smoothGlow() {
    glowX += (targetX - glowX) * 0.15;
    glowY += (targetY - glowY) * 0.15;
    glow.style.left = `${glowX}px`;
    glow.style.top = `${glowY}px`;
    requestAnimationFrame(smoothGlow);
  }
  smoothGlow();

  // Button Ripple Effect
  document.querySelectorAll('.btn-primary, .tab, .security-option').forEach(btn => {
    if (getComputedStyle(btn).position === 'static') {
      btn.style.position = 'relative';
    }
    btn.style.overflow = 'hidden';
    btn.addEventListener('click', function (e) {
      const rect = this.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;

      const circle = document.createElement('span');
      circle.style.position = 'absolute';
      circle.style.background = 'rgba(255, 255, 255, 0.25)';
      circle.style.borderRadius = '50%';
      circle.style.transform = 'translate(-50%, -50%) scale(0)';
      circle.style.animation = 'qumailRipple 0.6s ease-out';
      const size = Math.max(rect.width, rect.height);
      circle.style.width = circle.style.height = `${size * 2.5}px`;
      circle.style.left = `${x}px`;
      circle.style.top = `${y}px`;
      circle.style.pointerEvents = 'none';

      this.appendChild(circle);
      setTimeout(() => circle.remove(), 600);
    });
  });

  // Inject Custom Animations CSS
  const style = document.createElement('style');
  style.innerHTML = `
    @keyframes qumailRipple {
      to { transform: translate(-50%, -50%) scale(1); opacity: 0; }
    }
    .tab-content.active {
      animation: tabFadeIn 0.4s cubic-bezier(0.16, 1, 0.3, 1) forwards;
    }
    @keyframes tabFadeIn {
      from { opacity: 0; transform: translateY(10px) scale(0.98); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }
    .result-panel {
      animation: panelSlideDown 0.4s ease-out forwards;
      transform-origin: top center;
    }
    @keyframes panelSlideDown {
      from { opacity: 0; transform: translateY(-10px) scaleY(0.95); }
      to { opacity: 1; transform: translateY(0) scaleY(1); }
    }
    .key-box {
      transition: transform 0.2s ease, background 0.2s ease;
    }
    .key-box:active {
      transform: scale(0.98);
      background: rgba(124, 58, 237, 0.25);
    }
  `;
  document.head.appendChild(style);
}

// Initialize the Quantum Visual Enhancements
initParticles();
initInteractions();
