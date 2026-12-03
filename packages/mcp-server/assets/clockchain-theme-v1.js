(() => {
  const root = document.documentElement;
  const requested = new URLSearchParams(location.search).get("theme");
  try {
    const saved = localStorage.getItem("cc-theme");
    if (saved === "daylight" || saved === "eclipse") root.dataset.variant = saved;
  } catch {}
  if (requested === "light" || requested === "dark") {
    root.dataset.variant = requested === "dark" ? "eclipse" : "daylight";
  }

  document.addEventListener("DOMContentLoaded", () => {
    const header = document.querySelector(".cc-global");
    const buttons = document.querySelectorAll("[data-clockchain-theme]");
    const updateTheme = () => {
      const dark = root.dataset.variant === "eclipse";
      for (const button of buttons) {
        button.setAttribute("aria-pressed", String(dark));
        button.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
        button.title = dark ? "Light mode" : "Dark mode";
      }
    };
    for (const button of buttons) {
      button.addEventListener("click", () => {
        const variant = root.dataset.variant === "eclipse" ? "daylight" : "eclipse";
        root.dataset.variant = variant;
        try { localStorage.setItem("cc-theme", variant); } catch {}
        updateTheme();
      });
    }
    updateTheme();

    const updateHeader = () => header.classList.toggle("scrolled", window.scrollY > 24);
    window.addEventListener("scroll", updateHeader, { passive: true });
    updateHeader();

    const menu = document.querySelector("#cc-mobile-menu");
    const toggle = document.querySelector(".cc-menu");
    const local = document.querySelector(".cc-product-links");
    if (local?.children.length) {
      const links = document.createElement("div");
      links.className = "cc-mobile-local";
      for (const link of local.children) links.append(link.cloneNode(true));
      menu.append(links);
    }
    const setMenu = (open) => {
      menu.hidden = !open;
      toggle.setAttribute("aria-expanded", String(open));
      toggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
      document.body.style.overflow = open ? "hidden" : "";
    };
    toggle.addEventListener("click", () => setMenu(menu.hidden));
    menu.addEventListener("click", (event) => {
      if (event.target.closest("a")) setMenu(false);
    });
    document.addEventListener("focusin", (event) => {
      if (!menu.hidden && !header.contains(event.target)) setMenu(false);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !menu.hidden) {
        setMenu(false);
        toggle.focus();
      }
    });
    matchMedia("(max-width: 860px)").addEventListener("change", (event) => {
      if (!event.matches) setMenu(false);
    });
  });
})();
