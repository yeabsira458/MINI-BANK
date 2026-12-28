document.querySelectorAll('[data-toggle-password]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const input = document.getElementById(btn.dataset.togglePassword);
    if (!input) return;
    const isHidden = input.type === 'password';
    input.type = isHidden ? 'text' : 'password';
    btn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
  });
});

document.querySelectorAll('[data-copy-target]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const el = document.getElementById(btn.dataset.copyTarget);
    if (!el) return;
    try {
      await navigator.clipboard.writeText(el.textContent.trim());
      btn.textContent = 'Copied to clipboard!';
    } catch {
      btn.textContent = 'Select & copy key above';
    }
  });
});

document.querySelectorAll('[data-countdown]').forEach((el) => {
  let seconds = parseInt(el.dataset.countdown, 10);
  if (Number.isNaN(seconds) || seconds < 0) return;

  const render = () => {
    const mins = String(Math.floor(seconds / 60)).padStart(2, '0');
    const secs = String(seconds % 60).padStart(2, '0');
    el.textContent = `${mins}:${secs}`;
  };

  render();
  const timer = setInterval(() => {
    seconds = Math.max(0, seconds - 1);
    render();
    if (seconds <= 0) clearInterval(timer);
  }, 1000);
});
