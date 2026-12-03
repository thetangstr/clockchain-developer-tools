export const SITE_THEME_LINKS = `<script src="/assets/clockchain-theme-v1.js"></script>
<link rel="stylesheet" href="/assets/clockchain-theme-v1.css">`;

export const SITE_LOGO = `<img src="/assets/clockchain-logo-full.png" width="1613" height="286" alt="Clockchain">`;

const links = `<a href="https://clockchain.network/about">About</a>
    <a href="https://clockchain.network/services">Services</a>
    <a href="https://clockchain.network/#agents">AI &amp; Agents</a>
    <a href="https://clockchain.network/newsroom">News</a>
    <a href="https://clockchain.network/docs">Docs</a>
    <a href="/">API/MCP</a>`;

const themeButton = `<button type="button" class="cc-theme" data-clockchain-theme aria-label="Switch to dark mode" aria-pressed="false">
    <svg class="cc-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>
    <svg class="cc-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>
  </button>`;

export const SITE_NAV = `<header class="cc-global">
  <a class="cc-brand" href="https://clockchain.network/">${SITE_LOGO}</a>
  <nav class="cc-global-links" aria-label="Clockchain">${links}</nav>
  <div class="cc-nav-controls">
    <nav class="cc-social" aria-label="Clockchain on social media">
      <a href="https://x.com/clockchain_time" target="_blank" rel="noopener" aria-label="Clockchain on X"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24h-6.66l-5.214-6.817-5.967 6.817H1.677l7.73-8.835L1.254 2.25h6.829l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg></a>
      <a href="https://discord.com/invite/daHCN5qMtN" target="_blank" rel="noopener" aria-label="Clockchain on Discord"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M20.317 4.37a19.79 19.79 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028c.462-.63.874-1.295 1.226-1.994.021-.041.001-.09-.041-.106a13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.363 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.03zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.956-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z"/></svg></a>
      <a href="https://t.me/ClockchainTime" target="_blank" rel="noopener" aria-label="Clockchain on Telegram"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M9.04 15.4 8.9 19.2c.4 0 .57-.17.77-.37l1.86-1.78 3.86 2.83c.71.39 1.21.18 1.4-.65l2.53-11.85c.23-1.04-.38-1.45-1.06-1.2L3.5 10.18c-1 .39-.99.94-.18 1.19l3.66 1.14 8.5-5.36c.4-.25.77-.11.47.14"/></svg></a>
    </nav>
    ${themeButton}
    <button type="button" class="cc-menu" aria-expanded="false" aria-controls="cc-mobile-menu" aria-label="Open menu"><span></span><span></span><span></span></button>
  </div>
  <nav id="cc-mobile-menu" class="cc-mobile" aria-label="Mobile navigation" hidden>
    ${links}${themeButton}
  </nav>
</header>`;
