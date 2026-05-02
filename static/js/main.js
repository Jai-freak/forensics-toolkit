// ─── File Upload Label Update ────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', function () {

  // Update file upload label with selected filename
  document.querySelectorAll('.file-upload input[type="file"]').forEach(function (input) {
    input.addEventListener('change', function () {
      const label = this.closest('.file-upload').querySelector('.file-upload-label span');
      if (label) {
        if (this.files.length > 0) {
          const name = this.files[0].name;
          const size = (this.files[0].size / 1024).toFixed(1);
          label.textContent = `📎 ${name} (${size} KB)`;
        } else {
          label.textContent = 'Click to browse or drag & drop file here';
        }
      }
    });
  });

  // Auto-dismiss alerts after 5 seconds
  document.querySelectorAll('.alert').forEach(function (alert) {
    setTimeout(function () {
      alert.style.opacity = '0';
      alert.style.transition = 'opacity 0.5s';
      setTimeout(function () { alert.remove(); }, 500);
    }, 5000);
  });

  // Copy hash value to clipboard
  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const text = this.dataset.copy;
      navigator.clipboard.writeText(text).then(function () {
        btn.textContent = '✅ Copied!';
        setTimeout(function () { btn.textContent = '📋 Copy'; }, 2000);
      });
    });
  });

  // Password toggle visibility
  const toggleBtns = document.querySelectorAll('.toggle-password');
  toggleBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const inputId = this.dataset.target;
      const input = document.getElementById(inputId);
      if (input) {
        input.type = input.type === 'password' ? 'text' : 'password';
        this.textContent = input.type === 'password' ? '👁️' : '🙈';
      }
    });
  });

  // Live password strength indicator on password tool page
  const pwdInput = document.getElementById('live-password');
  if (pwdInput) {
    pwdInput.addEventListener('input', function () {
      updateLiveStrength(this.value);
    });
  }

});

function updateLiveStrength(pwd) {
  const bar = document.getElementById('live-strength-bar');
  const label = document.getElementById('live-strength-label');
  if (!bar || !label) return;

  let score = 0;
  if (pwd.length >= 8)  score++;
  if (pwd.length >= 12) score++;
  if (/[A-Z]/.test(pwd)) score++;
  if (/[a-z]/.test(pwd)) score++;
  if (/\d/.test(pwd)) score++;
  if (/[^a-zA-Z0-9]/.test(pwd)) score++;

  const percent = Math.min(100, (score / 6) * 100);
  const colors = ['#e74c3c','#e67e22','#f1c40f','#2ecc71','#27ae60','#27ae60'];
  const labels = ['Very Weak','Weak','Moderate','Strong','Strong','Very Strong'];

  bar.style.width = percent + '%';
  bar.style.background = colors[score] || '#e74c3c';
  label.textContent = labels[score] || 'Very Weak';
  label.style.color = colors[score] || '#e74c3c';
}
